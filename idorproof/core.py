"""Core engine for idorproof.

The idea, in one line: a request that returns another user's data to you is a
broken-object-level-authorization (BOLA / IDOR) bug. Everything here exists to
PROVE that, not guess it.

How it works:
  1. Read two captures (HAR), one per logged-in user (the "owner" of their data).
     Browser noise is dropped: static assets, other hosts, preflights, HTTP/2
     pseudo-headers. base64-encoded bodies are decoded.
  2. Group requests into endpoint templates, e.g. GET /api/users/{id}/profile,
     by replacing id-like path segments and query values with {id}.
  3. Build a data fingerprint per user: the identifying leaf values from their own
     responses (their email, name, record contents), minus the other user's values
     and minus the id tokens themselves, so echoed ids never cause a false hit.
  4. Check each session still works by replaying the user's own request unchanged.
     A dead session is reported as such, never as "blocked".
  5. Replay one user's request with the OTHER user's id, using the first user's
     own session (and optionally with no credentials at all). Then classify:
       CONFIRMED  the victim's fingerprint leaked into the attacker's response
                  (we print the exact field that leaked as evidence)
       SUSPECTED  access was granted (2xx) but no victim data was proven to leak
       BLOCKED    the server denied it (401/403/404, or a 2xx "forbidden" body)
       ERROR      the request itself failed, so nothing was learned
No status-code or response-length guessing: a finding is CONFIRMED only with the
leaked value in hand. Only GET and HEAD are replayed unless writes are allowed.
"""
import base64
import collections
import http.client
import json
import re
import ssl
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
HEX_RE = re.compile(r"^[0-9a-fA-F]{16,}$")
# headers we never replay verbatim (recomputed, connection-scoped, or they turn answers into 304s)
SKIP_HEADERS = {"content-length", "host", "connection", "accept-encoding", "transfer-encoding", "keep-alive",
                "if-none-match", "if-modified-since", "if-match", "if-unmodified-since", "upgrade", "te", "proxy-connection"}
# headers that carry the session; stripped for the anonymous replay
AUTH_HEADER_RE = re.compile(r"^(authorization|cookie|x-api-key|api-key|apikey|x-auth-token|x-access-token|x-csrf-token|x-xsrf-token|token|x-session-id)$", re.I)
SAFE_METHODS = {"GET", "HEAD"}
STATIC_EXT = re.compile(r"\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|otf|eot|mp4|webm|mp3|pdf|txt)$", re.I)
STATIC_MIME = ("image/", "font/", "text/css", "javascript", "video/", "audio/")
DENY_TEXT = re.compile(r"forbidden|not\s+allowed|unauthori[sz]ed|access\s+denied|permission|not\s+permitted|not\s+your", re.I)


def id_like(value):
    """Is this path segment / query value an object id we might tamper with?"""
    if value is None:
        return False
    v = str(value)
    return bool(v.isdigit() or UUID_RE.match(v) or HEX_RE.match(v))


# ----- captures -------------------------------------------------------------
class Req:
    __slots__ = ("method", "url", "headers", "body", "status", "resp_text")

    def __init__(self, method, url, headers, body, status, resp_text):
        self.method = method.upper()
        self.url = url
        self.headers = headers        # dict, original-case keys
        self.body = body              # str or None
        self.status = status          # int or None (from capture)
        self.resp_text = resp_text    # str (captured response body)


def _body_text(content):
    text = content.get("text") or ""
    if content.get("encoding") == "base64" and text:
        try:
            return base64.b64decode(text).decode("utf-8", "replace")
        except (ValueError, TypeError):
            return ""
    return text


def _is_noise(rq, rs, url):
    path = urlsplit(url).path
    mime = ((rs.get("content") or {}).get("mimeType") or "").lower()
    return (rq.get("method", "GET").upper() == "OPTIONS" or not rs.get("status")
            or STATIC_EXT.search(path) is not None or any(m in mime for m in STATIC_MIME))


def parse_har(path, scope=None):
    """Read a HAR file into Req objects.

    Drops what a browser export is full of and idorproof cannot use: static assets, CORS
    preflights, failed entries, requests to other hosts (scope=host, or the capture's most
    common host when scope is None), and HTTP/2 pseudo-headers like :authority."""
    with open(path, encoding="utf-8") as f:
        har = json.load(f)
    entries = har.get("log", {}).get("entries", []) if isinstance(har, dict) else []
    rows = []
    for entry in entries:
        rq, rs = entry.get("request", {}), entry.get("response", {})
        url = rq.get("url")
        if not url or not url.startswith(("http://", "https://")) or _is_noise(rq, rs, url):
            continue
        rows.append((rq, rs, url))
    if not rows:
        return []
    hosts = collections.Counter(urlsplit(u).netloc.lower() for _, _, u in rows)
    keep = (scope or hosts.most_common(1)[0][0]).lower()
    keep = urlsplit(keep).netloc.lower() if "://" in keep else keep
    reqs = []
    for rq, rs, url in rows:
        if urlsplit(url).netloc.lower() != keep:
            continue
        headers = {h["name"]: h["value"] for h in rq.get("headers", []) if h.get("name") and not h["name"].startswith(":")}
        if not any(k.lower() == "cookie" for k in headers) and rq.get("cookies"):
            headers["Cookie"] = "; ".join(f"{c['name']}={c.get('value', '')}" for c in rq["cookies"] if c.get("name"))
        body = (rq.get("postData") or {}).get("text")
        reqs.append(Req(rq.get("method", "GET"), url, headers, body, rs.get("status"), _body_text(rs.get("content") or {})))
    return reqs


# ----- templating + ids -----------------------------------------------------
def _parts(url):
    s = urlsplit(url)
    segs = s.path.split("/")                 # keeps leading '' so indexes are stable
    query = parse_qsl(s.query, keep_blank_values=True)
    return s, segs, query


def positions(url):
    """Return the id-bearing positions in a URL: ('p', i) path seg, ('q', j) query."""
    _, segs, query = _parts(url)
    pos = [("p", i) for i, seg in enumerate(segs) if id_like(seg)]
    pos += [("q", j) for j, (_, v) in enumerate(query) if id_like(v)]
    return pos


def template(url):
    """A stable key for the endpoint: method-agnostic path+query with ids blanked."""
    _, segs, query = _parts(url)
    tsegs = ["{id}" if id_like(s) else s for s in segs]
    tq = sorted(f"{k}={{id}}" if id_like(v) else f"{k}={v}" for k, v in query)
    return "/".join(tsegs) + ("?" + "&".join(tq) if tq else "")


def id_at(url, pos):
    _, segs, query = _parts(url)
    return segs[pos[1]] if pos[0] == "p" else query[pos[1]][1]


def with_id(url, pos, new_id):
    """Return url with the id at `pos` replaced by new_id."""
    s, segs, query = _parts(url)
    if pos[0] == "p":
        segs = list(segs); segs[pos[1]] = str(new_id)
        path, q = "/".join(segs), s.query
    else:
        query = list(query); k = query[pos[1]][0]; query[pos[1]] = (k, str(new_id))
        path, q = s.path, urlencode(query)
    return urlunsplit((s.scheme, s.netloc, path, q, s.fragment))


# ----- fingerprints ---------------------------------------------------------
def leaf_pairs(text):
    """(field_name, string_value) for every leaf in a JSON body. [] if not JSON."""
    try:
        obj = json.loads(text)
    except (ValueError, TypeError):
        return []
    out = []

    def walk(node, key):
        if isinstance(node, dict):
            for k, v in node.items():
                walk(v, k)
        elif isinstance(node, list):
            for v in node:
                walk(v, key)
        elif isinstance(node, bool) or node is None:
            return
        else:
            out.append((key or "value", str(node)))
    walk(obj, None)
    return out


def _identifying(values):
    """Keep values distinctive enough to be real evidence (len>=4, not a bare id)."""
    return {v for v in values if len(v) >= 4 and not id_like(v)}


def fingerprint(owner_reqs, other_reqs):
    """Values that identify the owner's data and NOT the other user's."""
    own = _identifying(v for r in owner_reqs for _, v in leaf_pairs(r.resp_text))
    other = _identifying(v for r in other_reqs for _, v in leaf_pairs(r.resp_text))
    return own - other


def owned_ids(reqs):
    """{template: {pos: set(id values this user used there)}}."""
    table = {}
    for r in reqs:
        t = template(r.url)
        for pos in positions(r.url):
            table.setdefault(t, {}).setdefault(pos, set()).add(id_at(r.url, pos))
    return table


def object_index(reqs):
    """{(template, pos, id): response_text}: what each user saw for each object
    they legitimately accessed. Used to confirm a leak by matching the replayed
    response against the victim's own captured object, even when the distinguishing
    value is numeric (a card number, an amount) that the fingerprint would skip."""
    idx = {}
    for r in reqs:
        t = template(r.url)
        for pos in positions(r.url):
            idx[(t, pos, id_at(r.url, pos))] = r.resp_text
    return idx


# ----- sending --------------------------------------------------------------
class Sender:
    """Replays requests. Holds the options every request shares (proxy, TLS, delay)."""

    def __init__(self, timeout=10, insecure=False, proxy=None, delay=0.0):
        self.timeout, self.delay, self.sent = timeout, delay, 0
        handlers = []
        if proxy:
            handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
        else:
            handlers.append(urllib.request.ProxyHandler({}))
        if insecure:
            handlers.append(urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
        self.opener = urllib.request.build_opener(*handlers)

    def __call__(self, req, url, strip_auth=False):
        headers = {k: v for k, v in req.headers.items()
                   if k.lower() not in SKIP_HEADERS and not (strip_auth and AUTH_HEADER_RE.match(k))}
        data = req.body.encode() if req.body and req.method not in SAFE_METHODS else None
        r = urllib.request.Request(url, data=data, headers=headers, method=req.method)
        if self.delay and self.sent:
            time.sleep(self.delay)
        self.sent += 1
        try:
            with self.opener.open(r, timeout=self.timeout) as resp:
                return resp.status, resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8", "replace")
        except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException) as e:
            return None, f"__error__ {e}"


def send(req, url, timeout, insecure):
    """Kept for compatibility with older callers."""
    return Sender(timeout, insecure)(req, url)


# ----- audit ----------------------------------------------------------------
def retarget(url, target):
    if not target:
        return url
    s, t = urlsplit(url), urlsplit(target)
    return urlunsplit((t.scheme or s.scheme, t.netloc or s.netloc, s.path, s.query, s.fragment))


def _soft_denied(resp_text):
    """A 2xx whose body is just an error message ('forbidden', 'not allowed')."""
    try:
        obj = json.loads(resp_text)
    except (ValueError, TypeError):
        return bool(resp_text) and len(resp_text) < 300 and bool(DENY_TEXT.search(resp_text))
    if isinstance(obj, dict) and obj and set(k.lower() for k in obj) <= {"error", "errors", "message", "detail", "status", "code", "success", "ok"}:
        return bool(DENY_TEXT.search(json.dumps(obj)))
    return False


def classify(status, resp_text, victim_fp, victim_obj=None, attacker_obj=None, vid=None, mine=None):
    """Return (verdict, evidence). Two independent ways to CONFIRM:
      1. fingerprint: a value that uniquely identifies the victim's data (their
         email, name, record text) shows up in the response;
      2. object match: the response carries values from the victim's OWN captured
         object that the attacker's own object does not have (catches numeric-only
         leaks like a card number), excluding the ids themselves."""
    if status is None:
        return "ERROR", []
    if status < 200 or status >= 300:
        return "BLOCKED", []
    pairs = leaf_pairs(resp_text)
    resp_vals = {v for _, v in pairs}
    leaked = set(resp_vals & victim_fp)
    if victim_obj:
        vobj = {v for _, v in leaf_pairs(victim_obj)}
        aobj = {v for _, v in leaf_pairs(attacker_obj)} if attacker_obj else set()
        ids = {str(vid), str(mine)}
        distinguishing = {v for v in (vobj - aobj) if len(v) >= 3 and v not in ids}
        leaked |= (resp_vals & distinguishing)
    if not leaked:
        return ("BLOCKED" if _soft_denied(resp_text) else "SUSPECTED"), []
    seen, uniq = set(), []
    for k, v in pairs:
        if v in leaked and (k, v) not in seen:
            seen.add((k, v)); uniq.append((k, v))
    return "CONFIRMED", uniq[:4]


ORDER = {"CONFIRMED": 0, "SUSPECTED": 1, "SESSION": 2, "ERROR": 3, "BLOCKED": 4}


def audit(cap_a, cap_b, label_a="A", label_b="B", target=None, timeout=10, insecure=False,
          allow_writes=False, check_unauth=False, proxy=None, delay=0.0, sender=None):
    """Run both directions and return a list of finding dicts."""
    send_ = sender or Sender(timeout, insecure, proxy, delay)
    fp = {label_a: fingerprint(cap_a, cap_b), label_b: fingerprint(cap_b, cap_a)}
    owned = {label_a: owned_ids(cap_a), label_b: owned_ids(cap_b)}
    objs = {label_a: object_index(cap_a), label_b: object_index(cap_b)}
    caps = {label_a: cap_a, label_b: cap_b}
    findings, done, baseline = [], set(), {}

    def base_ok(attacker, r):
        """Replay the attacker's own request unchanged: proves the session still works."""
        key = (attacker, r.method, r.url)
        if key not in baseline:
            baseline[key] = send_(r, retarget(r.url, target))[0]
        st = baseline[key]
        return st is not None and 200 <= st < 300, st

    for attacker, victim in ((label_a, label_b), (label_b, label_a)):
        for r in caps[attacker]:
            if r.method not in SAFE_METHODS and not allow_writes:
                continue
            t = template(r.url)
            vowned = owned[victim].get(t, {})
            for pos in positions(r.url):
                mine = id_at(r.url, pos)
                for vid in sorted(vowned.get(pos, set())):
                    if str(vid) == str(mine):
                        continue
                    key = (attacker, r.method, t, pos, str(vid))
                    if key in done:
                        continue
                    done.add(key)
                    url = retarget(with_id(r.url, pos, vid), target)
                    common = {"attacker": attacker, "victim": victim, "method": r.method, "endpoint": t, "url": url,
                              "tampered": {"where": pos[0], "to": str(vid), "from": str(mine)}}
                    ok, st = base_ok(attacker, r)
                    if not ok:
                        findings.append({**common, "verdict": "SESSION" if st is not None else "ERROR", "status": st, "evidence": [],
                                         "note": (f"{attacker}'s own request returned HTTP {st}: the session in the capture is expired or invalid, so this check proves nothing."
                                                  if st is not None else f"{attacker}'s own request could not be sent: target unreachable.")})
                        continue
                    status, body = send_(r, url)
                    verdict, evidence = classify(status, body, fp[victim], victim_obj=objs[victim].get((t, pos, vid)),
                                                 attacker_obj=objs[attacker].get((t, pos, mine)), vid=vid, mine=mine)
                    findings.append({**common, "verdict": verdict, "status": status, "evidence": evidence})
                    if check_unauth and ("anon", r.method, t, pos, str(vid)) not in done:
                        done.add(("anon", r.method, t, pos, str(vid)))
                        status, body = send_(r, url, strip_auth=True)
                        verdict, evidence = classify(status, body, fp[victim], victim_obj=objs[victim].get((t, pos, vid)),
                                                     attacker_obj=None, vid=vid, mine=mine)
                        findings.append({**common, "attacker": "anonymous", "verdict": verdict, "status": status, "evidence": evidence})
    findings.sort(key=lambda f: (ORDER[f["verdict"]], f["endpoint"]))
    return findings


def skipped_writes(cap_a, cap_b):
    """Requests left out because they would change data."""
    return sorted({f"{r.method} {template(r.url)}" for r in cap_a + cap_b if r.method not in SAFE_METHODS and positions(r.url)})
