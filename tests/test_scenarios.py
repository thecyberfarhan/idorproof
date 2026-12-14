"""Scenario tests: idorproof fed the HAR files people actually export.

Browser exports are messy. Chrome writes HTTP/2 pseudo-headers into the header list,
Firefox and Burp base64-encode bodies, captures mix in static files and analytics hosts,
sessions expire between capture and replay, and some captures contain DELETE requests.
Each test is one of those situations and what a user would expect to happen.
"""
import base64
import copy
import json
import threading
from http.server import ThreadingHTTPServer

import pytest

from idorproof import cli
from idorproof.core import audit, parse_har, classify, Sender
from testbed import vulnerable_api
from testbed.vulnerable_api import Handler


@pytest.fixture
def server():
    vulnerable_api.DELETED.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def entry(base, path, auth, method="GET", status=200, text="", mime="application/json", host=None, extra_headers=()):
    url = (host or base) + path
    headers = [{"name": k, "value": v} for k, v in auth] + [{"name": k, "value": v} for k, v in extra_headers]
    return {"request": {"method": method, "url": url, "headers": headers},
            "response": {"status": status, "content": {"mimeType": mime, "text": text}}}


def capture(base, auth, paths, browser=True):
    """Record real responses, then dress the HAR up like a browser export."""
    import urllib.request
    import urllib.error
    entries = []
    for p in paths:
        req = urllib.request.Request(base + p, headers=dict(auth))
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                st, txt = r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            st, txt = e.code, e.read().decode()
        entries.append(entry(base, p, auth, status=st, text=txt,
                             extra_headers=[(":authority", base.split("//")[1]), (":method", "GET"), (":path", p), (":scheme", "http"),
                                            ("If-None-Match", 'W/"abc"')] if browser else ()))
    if browser:
        entries += [
            entry(base, "/static/app.js", auth, mime="application/javascript", text="console.log(1)"),
            entry(base, "/static/logo.png", auth, mime="image/png"),
            entry(base, "/api/notes/11", auth, method="OPTIONS", status=204),
            entry(base, "/collect?id=123456", [], host="https://analytics.example", text="{}"),
            entry(base, "/api/notes/11" if "alice" in str(auth) else "/api/notes/22", auth, method="DELETE", text='{"deleted": true}'),
        ]
    return {"log": {"version": "1.2", "entries": entries}}


ALICE_COOKIE = [("Cookie", "session=sess-alice; theme=dark")]
BOB_COOKIE = [("Cookie", "session=sess-bob; theme=dark")]
PATHS_A = ["/api/account", "/api/notes/11", "/api/invoices/101", "/api/settings/1", "/api/messages/100", "/api/shared/11"]
PATHS_B = ["/api/account", "/api/notes/22", "/api/invoices/202", "/api/settings/2", "/api/messages/200", "/api/shared/22"]


def har_files(tmp_path, a, b):
    fa, fb = tmp_path / "a.har", tmp_path / "b.har"
    fa.write_text(json.dumps(a))
    fb.write_text(json.dumps(b))
    return str(fa), str(fb)


def verdicts(findings, attacker=None):
    out = {}
    for f in findings:
        if attacker and f["attacker"] != attacker:
            continue
        out.setdefault(f["endpoint"].split("/")[2] if f["endpoint"].count("/") >= 2 else f["endpoint"], set()).add(f["verdict"])
    return out


def test_chrome_export_with_cookies_pseudo_headers_and_noise(server, tmp_path):
    fa, fb = har_files(tmp_path, capture(server, ALICE_COOKIE, PATHS_A), capture(server, BOB_COOKIE, PATHS_B))
    a, b = parse_har(fa), parse_har(fb)
    assert all(not k.startswith(":") for r in a for k in r.headers), "pseudo-headers must be dropped"
    assert not any("/static/" in r.url or "analytics" in r.url or r.method == "OPTIONS" for r in a), "noise must be dropped"
    v = verdicts(audit(a, b, "alice", "bob"), "alice")
    assert v["notes"] == {"CONFIRMED"} and v["invoices"] == {"CONFIRMED"} and v["shared"] == {"CONFIRMED"}
    assert v["settings"] == {"BLOCKED"}


def test_conditional_and_session_headers_on_replay(server, tmp_path):
    """If-None-Match would turn answers into 304s (and 304 is not 2xx); session headers must go only when asked."""
    fa, _ = har_files(tmp_path, capture(server, ALICE_COOKIE, PATHS_A), capture(server, BOB_COOKIE, PATHS_B))
    req = parse_har(fa)[0]
    assert any(k.lower() == "if-none-match" for k in req.headers), "the fixture carries the browser's cache header"
    sent = []

    class FakeOpener:
        def open(self, r, timeout=None):
            sent.append({k.lower(): v for k, v in r.header_items()})
            raise OSError("not sent")

    s = Sender()
    s.opener = FakeOpener()
    s(req, req.url)
    s(req, req.url, strip_auth=True)
    assert "if-none-match" not in sent[0] and "cookie" in sent[0]
    assert "cookie" not in sent[1]


def test_base64_bodies_still_confirm_with_evidence(server, tmp_path):
    a, b = capture(server, ALICE_COOKIE, PATHS_A, browser=False), capture(server, BOB_COOKIE, PATHS_B, browser=False)
    for har in (a, b):
        for e in har["log"]["entries"]:
            c = e["response"]["content"]
            c["text"], c["encoding"] = base64.b64encode(c["text"].encode()).decode(), "base64"
    fa, fb = har_files(tmp_path, a, b)
    findings = audit(parse_har(fa), parse_har(fb), "alice", "bob")
    notes = [f for f in findings if f["attacker"] == "alice" and "/notes/" in f["endpoint"]]
    assert notes[0]["verdict"] == "CONFIRMED"
    assert ("body", "acct 99812-BOB") in notes[0]["evidence"]


def test_expired_sessions_are_reported_not_called_blocked(server, tmp_path):
    a = capture(server, [("Cookie", "session=expired-1")], PATHS_A, browser=False)
    b = capture(server, [("Cookie", "session=expired-2")], PATHS_B, browser=False)
    # pretend the capture was taken while logged in: give it real-looking bodies
    good_a, good_b = capture(server, ALICE_COOKIE, PATHS_A, browser=False), capture(server, BOB_COOKIE, PATHS_B, browser=False)
    for dead, good in ((a, good_a), (b, good_b)):
        for d, g in zip(dead["log"]["entries"], good["log"]["entries"]):
            d["response"] = g["response"]
    fa, fb = har_files(tmp_path, a, b)
    findings = audit(parse_har(fa), parse_har(fb), "alice", "bob")
    logged_in_only = [f for f in findings if "/shared/" not in f["endpoint"]]
    assert {f["verdict"] for f in logged_in_only} == {"SESSION"}
    assert "expired" in logged_in_only[0]["note"]
    assert cli.main(["--a", fa, "--b", fb, "--no-color", "--fail-on", "none"]) in (0, 2)


def test_all_sessions_dead_exits_2_so_ci_does_not_pass_silently(server, tmp_path):
    a = capture(server, [("Cookie", "session=x")], ["/api/notes/11", "/api/invoices/101"], browser=False)
    b = capture(server, [("Cookie", "session=y")], ["/api/notes/22", "/api/invoices/202"], browser=False)
    fa, fb = har_files(tmp_path, a, b)
    assert cli.main(["--a", fa, "--b", fb, "--no-color"]) == 2


def test_writes_are_never_replayed_by_default(server, tmp_path):
    fa, fb = har_files(tmp_path, capture(server, ALICE_COOKIE, PATHS_A), capture(server, BOB_COOKIE, PATHS_B))
    findings = audit(parse_har(fa), parse_har(fb), "alice", "bob")
    assert vulnerable_api.DELETED == []
    assert not any(f["method"] == "DELETE" for f in findings)


def test_writes_are_replayed_only_when_asked(server, tmp_path):
    fa, fb = har_files(tmp_path, capture(server, ALICE_COOKIE, PATHS_A), capture(server, BOB_COOKIE, PATHS_B))
    audit(parse_har(fa), parse_har(fb), "alice", "bob", allow_writes=True)
    assert "/api/notes/22" in vulnerable_api.DELETED


def test_200_with_a_forbidden_body_counts_as_blocked(server, tmp_path):
    fa, fb = har_files(tmp_path, capture(server, ALICE_COOKIE, PATHS_A), capture(server, BOB_COOKIE, PATHS_B))
    v = verdicts(audit(parse_har(fa), parse_har(fb), "alice", "bob"), "alice")
    assert v["messages"] == {"BLOCKED"}
    assert classify(200, '{"error": "Forbidden"}', set())[0] == "BLOCKED"
    assert classify(200, '{"items": []}', set())[0] == "SUSPECTED"


def test_unauthenticated_replay_finds_the_endpoint_anyone_can_read(server, tmp_path):
    fa, fb = har_files(tmp_path, capture(server, ALICE_COOKIE, PATHS_A), capture(server, BOB_COOKIE, PATHS_B))
    findings = audit(parse_har(fa), parse_har(fb), "alice", "bob", check_unauth=True)
    anon = verdicts(findings, "anonymous")
    assert anon["shared"] == {"CONFIRMED"}
    assert anon["notes"] == {"BLOCKED"}, "notes need a login, so the anonymous replay must be refused"


def test_unreachable_target_is_an_error_not_blocked(server, tmp_path):
    fa, fb = har_files(tmp_path, capture(server, ALICE_COOKIE, PATHS_A), capture(server, BOB_COOKIE, PATHS_B))
    findings = audit(parse_har(fa), parse_har(fb), "alice", "bob", target="http://127.0.0.1:1", timeout=2)
    assert {f["verdict"] for f in findings} == {"ERROR"}


def test_scope_picks_the_app_host_and_can_be_overridden(server, tmp_path):
    fa, _ = har_files(tmp_path, capture(server, ALICE_COOKIE, PATHS_A), capture(server, BOB_COOKIE, PATHS_B))
    assert {r.url.split("/")[2] for r in parse_har(fa)} == {server.split("//")[1]}
    assert parse_har(fa, scope="analytics.example") and all("analytics" in r.url for r in parse_har(fa, scope="analytics.example"))


def test_markdown_report(server, tmp_path):
    fa, fb = har_files(tmp_path, capture(server, ALICE_COOKIE, PATHS_A), capture(server, BOB_COOKIE, PATHS_B))
    md = tmp_path / "r.md"
    rc = cli.main(["--a", fa, "--b", fb, "--label-a", "alice", "--label-b", "bob", "--no-color", "--md", str(md)])
    assert rc == 1
    text = md.read_text()
    assert "[CONFIRMED] GET /api/notes/{id}" in text and "Leaked" in text
    assert "DELETE" in text, "the skipped write request is listed so the reader knows it was not tested"
