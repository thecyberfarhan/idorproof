"""Command-line interface for idorproof."""
import argparse
import json
import sys

from . import __version__
from .core import parse_har, audit, skipped_writes, ORDER

C = {"CONFIRMED": "\033[1;31m", "SUSPECTED": "\033[1;33m", "BLOCKED": "\033[1;32m", "SESSION": "\033[1;35m", "ERROR": "\033[1;35m",
     "head": "\033[1;36m", "dim": "\033[2m", "0": "\033[0m"}
EXIT_OK, EXIT_FINDINGS, EXIT_UNTESTED = 0, 1, 2


def _c(use, key, text):
    return f"{C[key]}{text}{C['0']}" if use else text


def counts(findings):
    c = {k: 0 for k in ORDER}
    for f in findings:
        c[f["verdict"]] += 1
    return c


def report(findings, use_color, skipped=()):
    n = counts(findings)
    print(_c(use_color, "head", "\nidorproof - object-level authorization audit"))
    print(f"  {len(findings)} cross-account checks: "
          f"{_c(use_color, 'CONFIRMED', str(n['CONFIRMED']) + ' confirmed')}, "
          f"{_c(use_color, 'SUSPECTED', str(n['SUSPECTED']) + ' suspected')}, "
          f"{_c(use_color, 'BLOCKED', str(n['BLOCKED']) + ' blocked')}"
          + (f", {_c(use_color, 'SESSION', str(n['SESSION'] + n['ERROR']) + ' not tested')}" if n["SESSION"] + n["ERROR"] else "") + "\n")

    for f in findings:
        if f["verdict"] in ("BLOCKED", "SESSION", "ERROR"):
            continue
        tag = _c(use_color, f["verdict"], f["verdict"])
        t = f["tampered"]
        who = "Anyone, with no credentials," if f["attacker"] == "anonymous" else f["attacker"]
        print(f"  [{tag}] {f['method']} {f['endpoint']}")
        print(f"         {who} read {f['victim']}'s object (id {t['from']} -> {t['to']}), HTTP {f['status']}")
        for k, v in f["evidence"]:
            print(f"         {_c(use_color, 'dim', 'leaked')} {k} = {v}")
        print(f"         {_c(use_color, 'dim', f['url'])}")

    untested = [f for f in findings if f["verdict"] in ("SESSION", "ERROR")]
    if untested:
        notes = sorted({f.get("note") or f"request failed: {f['url']}" for f in untested})
        print(_c(use_color, "SESSION", "  Not tested:"))
        for note in notes[:5]:
            print(f"    - {note}")
        print("    Capture fresh HAR files (log in again) and re-run.\n")
    if skipped:
        print(f"  Skipped {len(skipped)} write request(s) so nothing gets changed or deleted: {', '.join(skipped[:4])}"
              + (" ..." if len(skipped) > 4 else "") + ". Use --include-writes on a disposable environment to test them.\n")
    tested = n["CONFIRMED"] + n["SUSPECTED"] + n["BLOCKED"]
    if not findings:
        print("  Nothing to test: the captures share no endpoints with object ids. Make sure both users opened the same pages.")
    elif tested and n["CONFIRMED"] == 0 and n["SUSPECTED"] == 0:
        print("  No authorization bypasses found. Every cross-account read that could be tested was denied.")
    print()


def to_markdown(findings, label_a, label_b, skipped=()):
    n = counts(findings)
    lines = [f"# idorproof report: {label_a} vs {label_b}", "",
             f"{len(findings)} cross-account checks: {n['CONFIRMED']} confirmed, {n['SUSPECTED']} suspected, {n['BLOCKED']} blocked, "
             f"{n['SESSION'] + n['ERROR']} not tested.", ""]
    for f in findings:
        if f["verdict"] not in ("CONFIRMED", "SUSPECTED"):
            continue
        t = f["tampered"]
        who = "An unauthenticated client" if f["attacker"] == "anonymous" else f"`{f['attacker']}`"
        lines += [f"## [{f['verdict']}] {f['method']} {f['endpoint']}", "",
                  f"{who} requested `{f['victim']}`'s object by changing the id from `{t['from']}` to `{t['to']}` and got HTTP {f['status']}.", "",
                  f"- Request: `{f['method']} {f['url']}`"]
        lines += [f"- Leaked: `{k}` = `{v}`" for k, v in f["evidence"]]
        lines += ["- Fix: check that the authenticated user owns (or may access) the requested object on the server, for every request, not just in the UI.", ""]
    if skipped:
        lines += ["## Not tested", "", "Write requests skipped so no data was changed: " + ", ".join(f"`{s}`" for s in skipped), ""]
    return "\n".join(lines)


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="idorproof",
        description="Prove BOLA/IDOR by replaying one user's requests with another user's ids.")
    p.add_argument("--a", required=True, metavar="HAR", help="capture of user A (logged in as themselves)")
    p.add_argument("--b", required=True, metavar="HAR", help="capture of user B")
    p.add_argument("--label-a", default="A", help="name for user A in the report (default: A)")
    p.add_argument("--label-b", default="B", help="name for user B (default: B)")
    p.add_argument("--scope", metavar="HOST", help="only use requests to this host (default: the host most requests in the capture go to)")
    p.add_argument("--target", metavar="URL", help="override scheme+host of replayed requests (e.g. http://localhost:8099)")
    p.add_argument("--unauth", action="store_true", help="also replay each object request with no credentials at all")
    p.add_argument("--include-writes", action="store_true", help="also replay POST/PUT/PATCH/DELETE (can change or delete data: disposable environments only)")
    p.add_argument("--proxy", metavar="URL", help="send replays through a proxy such as Burp (http://127.0.0.1:8080)")
    p.add_argument("--delay", type=float, default=0.0, help="seconds between requests (default: 0)")
    p.add_argument("--timeout", type=float, default=10.0, help="per-request timeout in seconds (default: 10)")
    p.add_argument("--insecure", action="store_true", help="skip TLS certificate verification")
    p.add_argument("--json", metavar="FILE", help="write full findings as JSON to FILE")
    p.add_argument("--md", metavar="FILE", help="write a Markdown report to FILE (for a pentest report appendix)")
    p.add_argument("--fail-on", choices=["confirmed", "suspected", "none"], default="confirmed",
                   help="exit 1 when findings at this level or worse exist (default: confirmed). Exit 2 means nothing could be tested")
    p.add_argument("--no-color", action="store_true", help="disable coloured output")
    p.add_argument("--version", action="version", version=f"idorproof {__version__}")
    args = p.parse_args(argv)

    try:
        cap_a, cap_b = parse_har(args.a, args.scope), parse_har(args.b, args.scope)
    except (OSError, ValueError) as e:
        p.error(f"could not read capture: {e}")
    if not cap_a or not cap_b:
        p.error("a capture has no usable API requests (after dropping static files, other hosts and preflights). Check --scope.")

    findings = audit(cap_a, cap_b, args.label_a, args.label_b, target=args.target, timeout=args.timeout,
                     insecure=args.insecure, allow_writes=args.include_writes, check_unauth=args.unauth,
                     proxy=args.proxy, delay=args.delay)
    skipped = [] if args.include_writes else skipped_writes(cap_a, cap_b)

    use_color = sys.stdout.isatty() and not args.no_color
    report(findings, use_color, skipped)

    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(findings, f, indent=2)
        print(f"  Full findings written to {args.json}\n")
    if args.md:
        with open(args.md, "w", encoding="utf-8") as f:
            f.write(to_markdown(findings, args.label_a, args.label_b, skipped))
        print(f"  Markdown report written to {args.md}\n")

    n = counts(findings)
    if args.fail_on == "confirmed" and n["CONFIRMED"]:
        return EXIT_FINDINGS
    if args.fail_on == "suspected" and (n["CONFIRMED"] or n["SUSPECTED"]):
        return EXIT_FINDINGS
    if findings and n["CONFIRMED"] + n["SUSPECTED"] + n["BLOCKED"] == 0:
        return EXIT_UNTESTED
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
