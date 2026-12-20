"""The command line.

  haveibeenartexed                               the menu, in a terminal
  haveibeenartexed --demo                        triage the bundled sample log
  haveibeenartexed 203.0.113.42                  IPs, domains, URLs, file hashes or user agents
  haveibeenartexed --ua "Mozilla/5.0 ..."        force a value to be read as a user agent
  haveibeenartexed -f u_ex261210.log             a log file, or a folder of them
  haveibeenartexed -f W3SVC1 --ip 203.0.113.42   one address through the logs
  haveibeenartexed --server [--root E:\\]         the read-only server check
  haveibeenartexed --ranges 203.0.113.0/24       your own public ranges
  haveibeenartexed --web                         the local web interface
  haveibeenartexed --dump-iocs artex.csv         the merged ARTEX indicator set, for a SIEM

Exit code: 0 nothing or a weak lead, 1 likely or knocked, 2 operator or artexed, 3 usage error.
"""

from __future__ import annotations

import argparse
import ipaddress
import sys

from rich.console import Console
from rich.text import Text

from . import __version__, art, feed, fingerprints, inside, logs, menu, ranges, render, report, scans, shodan
from .engine import Engine
from .palette import OK, SOFT, WEIGHT
from .rules import load, reindex
from .targets import classify, split

SEVERITY = {
    "no artex signal": 0, "possible artex": 0, "not artexed": 0,
    "likely artex": 1, "artex knocked": 1, "probably artexed": 1,
    "artex operator": 2, "artexed": 2,
}  # fmt: skip


UNREAD_LOG = 2  # a log with no readable lines: never a clean 0


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # type: ignore[override]
        """Exit 3 on a usage error: 1 and 2 are verdicts."""
        self.print_usage(sys.stderr)
        self.exit(3, f"{self.prog}: error: {message}\n")


EXAMPLES = r"""
examples:
  try it on the bundled sample IIS log (documentation addresses)
    haveibeenartexed --demo

  check an IP, domain, URL or file hash (MD5, SHA-1, SHA-256); defanged values are fine
    haveibeenartexed 203.0.113.42
    haveibeenartexed 203.0.113.42 198.51.100.23
    haveibeenartexed staging.example[.]com
    haveibeenartexed "hxxps://example[.]com/dl/payload.exe"
    haveibeenartexed 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f

  check a user agent: always quote it, it contains spaces
    haveibeenartexed --ua "Mozilla/5.0 (compatible; ARTEX-F5-FP)"

  triage a web server log: -f takes a file, or a folder (the newest 30 .log, .txt or
  extension-less files in it and its subfolders are read). Quote paths with spaces.
  -f and -o are for the command line. In the menu, press 3 and paste the path only
    haveibeenartexed -f u_ex261210.log
    haveibeenartexed -f C:\inetpub\logs\LogFiles\W3SVC1              (Windows)
    haveibeenartexed -f /mnt/c/inetpub/logs/LogFiles/W3SVC1          (WSL)
    haveibeenartexed -f "C:\Web Logs\u_ex261210.log"                 (Windows)
    haveibeenartexed -f "/mnt/c/Web Logs/u_ex261210.log"             (WSL)
    haveibeenartexed -f /var/log/nginx/access.log -f /var/log/nginx/access.log.1

  follow one address through the log (--ip only works together with -f, or a log on stdin)
    haveibeenartexed -f u_ex261210.log --ip 198.51.100.23

  read a log from standard input
    cat access.log | haveibeenartexed -

  save reports from a triage (the file name picks the format)
    haveibeenartexed -f u_ex261210.log -o report.html -o timeline.csv -o iocs.stix.json

  check this server, read-only, or a mounted image of one
    haveibeenartexed --server
    haveibeenartexed --server --root E:\                             (Windows)
    haveibeenartexed --server --root /mnt/e                          (WSL)

  check your own public ranges
    haveibeenartexed --ranges 203.0.113.0/24,198.51.100.0/28

  export the merged ARTEX indicator set for a SIEM (CSV or STIX 2.1)
    haveibeenartexed --dump-iocs artex.csv
    haveibeenartexed --dump-iocs artex.stix.json --include-context

  no arguments starts the interactive menu. Exit codes: 0 nothing or a weak lead,
  1 likely or knocked, 2 operator, artexed or a log with no readable lines, 3 a usage error.
"""


def parser() -> argparse.ArgumentParser:
    p = Parser(prog=art.COMMAND, description=f"{art.NAME}: {art.WHAT}. Read-only and passive.",
               epilog=EXAMPLES, formatter_class=argparse.RawDescriptionHelpFormatter)  # fmt: skip
    p.add_argument("values", nargs="*", metavar="VALUE",
                   help="IPs, domains, URLs, file hashes or user agents to check, defanged or not. '-' reads "
                        "them, or a log, from stdin")  # fmt: skip
    p.add_argument("--version", action="version", version=f"{art.COMMAND} {__version__}")

    look = p.add_argument_group("indicators")
    look.add_argument("--ua", action="append", default=[], metavar="STRING",
                      help='a user agent, in quotes: --ua "norma/0.4". Repeatable')  # fmt: skip

    log = p.add_argument_group("log triage (IIS W3C, nginx and Apache common or combined)")
    log.add_argument("-f", "--file", action="append", default=[], metavar="PATH",
                     help="a log file, or a folder of logs (the newest 30 are read). Repeat -f for more. "
                          "Quote paths with spaces")  # fmt: skip
    log.add_argument("--demo", action="store_true",
                     help="triage the bundled sample IIS log, which holds an ARTEX intrusion")  # fmt: skip
    log.add_argument("--ip", metavar="ADDRESS",
                     help="with -f: show only what this one address did, such as --ip 198.51.100.23")  # fmt: skip

    server = p.add_argument_group("server and ranges")
    server.add_argument("--server", action="store_true", help="check this server (read-only)")
    server.add_argument("--root", metavar="PATH",
                        help="with --server: a mounted system drive or image instead of this machine")  # fmt: skip
    server.add_argument("--ranges", metavar="CIDR",
                        help="check your own public ranges: 203.0.113.0/24, comma-separated for more")  # fmt: skip

    sources = p.add_argument_group("sources and indicators")
    sources.add_argument("--sources", action="store_true",
                         help="every source: status, last update, rows by type and the key it needs")  # fmt: skip
    sources.add_argument("--update", action="store_true", help="update every source now, with what changed")
    sources.add_argument("--shodan", action="store_true",
                         help="kept for scripts: --update already runs the ARTEX Shodan queries when "
                              "SHODAN_API_KEY is set (uses query credits)")  # fmt: skip
    sources.add_argument(
        "--scans",
        action="store_true",
        help="kept for scripts: --update already searches every scan engine you have a key for",
    )
    sources.add_argument("--offline", action="store_true", help="indicators and local analysis only, no lookups")
    sources.add_argument(
        "--online-lookups",
        action="store_true",
        help="let log triage and the server check send addresses to online services (off by default)",
    )
    sources.add_argument("--only", metavar="NAMES", help="comma-separated source names to ask, such as shodan,censys")
    sources.add_argument("--rules", metavar="FILE", help="another local rules file")
    sources.add_argument("--dump-iocs", metavar="FILE",
                         help="write the merged ARTEX indicator set with reporters and confidence: a .csv, or a "
                              ".stix.json STIX 2.1 bundle")  # fmt: skip
    sources.add_argument("--include-context", action="store_true",
                         help="with --dump-iocs: also write the shared services (context, not ARTEX "
                              "indicators)")  # fmt: skip

    output = p.add_argument_group("output")
    output.add_argument("-o", "--output", action="append", default=[], metavar="FILE",
                        help="write a report; the name picks the format: report.html, report.json, timeline.csv "
                             "or iocs.stix.json. Repeatable")  # fmt: skip
    output.add_argument("--json", action="store_true", help="print JSON instead of the terminal view")
    output.add_argument("-v", "--verbose", action="store_true",
                        help="show the detail behind every signal, and sources not checked")  # fmt: skip
    output.add_argument("--plain", action="store_true", help="no colour")
    output.add_argument("--guide", action="store_true", help="show what each verdict means")

    web = p.add_argument_group("web interface")
    web.add_argument("--web", action="store_true", help="start the local web interface")
    web.add_argument("--host", default="127.0.0.1", help="address to listen on (default: this machine only)")
    web.add_argument("--port", type=int, default=8737, help="port (default 8737)")
    return p


def main(argv: list[str] | None = None) -> int:
    p = parser()
    args = p.parse_args(argv)
    if args.ip:
        if not args.file and not args.demo and "-" not in args.values:
            p.error("--ip follows one address through a log: add -f PATH, such as -f u_ex261210.log --ip " + args.ip)
        try:
            args.ip = str(ipaddress.ip_address(args.ip.strip()))
        except ValueError:
            p.error(f"--ip needs an IP address, such as --ip 198.51.100.23, not {args.ip!r}")
    if args.scans and not args.update:
        p.error("--scans works with --update: haveibeenartexed --update --scans")
    if args.shodan and not args.update:
        p.error("--shodan works with --update: haveibeenartexed --update --shodan")
    if args.include_context and not args.dump_iocs:
        p.error("--include-context works with --dump-iocs: haveibeenartexed --dump-iocs artex.csv --include-context")
    if args.root and not args.server:
        p.error("--root works with --server: haveibeenartexed --server --root E:\\")
    console = Console(no_color=args.plain, highlight=False, stderr=args.json)
    try:
        rules = load(args.rules)
    except (OSError, ValueError) as error:
        console.print(Text.assemble(("[!] ", WEIGHT["strong"]), str(error)))
        return 3
    engine = Engine(rules, offline=args.offline, only=set(args.only.split(",")) if args.only else None)
    # Log lines and server findings are your data: they reach online services only with --online-lookups.
    private = engine if args.online_lookups else Engine(rules, offline=True)

    if args.guide:
        render.guide(console)
        return 0
    if args.sources:
        render.sources(console, rules)
        return 0
    if args.dump_iocs:
        written, tally = report.dump_iocs(rules.index, args.dump_iocs, include_context=args.include_context)
        what = render.rows_by_type(dict(tally))
        console.print(Text.assemble(("[+] ", OK), f"wrote {sum(tally.values()):,} ARTEX indicators ({what}) to"))
        console.print(f"    {written}", soft_wrap=True)
        if not args.include_context:
            console.print(Text("    shared services left out: --include-context adds them", style=SOFT))
        return 0
    if args.update:
        if args.offline:
            console.print(Text.assemble(("[!] ", WEIGHT["medium"]), "--update needs the network; drop --offline"))
            return 3
        result = feed.update()
        rules = reindex(rules)  # the sweeps use the markers the update just built
        if args.verbose:
            markers = fingerprints.load(rules)
            console.print(Text(f"    console markers: {len(markers)} ({fingerprints.counts(markers)})", style=SOFT))
        refreshed = None
        if shodan.key():
            console.print(Text(f"    {shodan.WARNING}", style=WEIGHT["medium"]))
            refreshed = shodan.refresh()
        elif args.shodan:
            console.print(Text.assemble(("[!] ", WEIGHT["medium"]), "--shodan: no SHODAN_API_KEY set"))
        if scans.configured():
            console.print(Text(f"    {scans.WARNING}", style=WEIGHT["medium"]))
            for scan in scans.refresh(rules):
                console.print(Text(f"    {scan.message}", style=SOFT))
        elif args.scans:
            console.print(Text.assemble(("[!] ", WEIGHT["medium"]), "no scan-engine key set: see option 6"))
        ok = render.update_result(console, result, shodan=refreshed)
        console.print(render.rules_line(reindex(rules)))
        return 0 if ok else 3
    if args.web:
        from .server import serve

        httpd, url = serve(engine, args.host, args.port)
        console.print(Text.assemble(("[+] ", OK), f"{art.NAME} web interface at {url}  (Ctrl-C to stop)"))
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            httpd.server_close()
        return 0

    values = list(args.values)
    if values == ["-"]:
        values = [sys.stdin.read()]
    nothing = not (values or args.ua or args.file or args.demo or args.server or args.ranges)
    if nothing and sys.stdin.isatty():
        return menu.run(console, engine, verbose=args.verbose, online_lookups=args.online_lookups)
    feed.auto(offline=args.offline)  # the daily refresh, in the background: this run uses the cached copy
    if nothing:
        values = [sys.stdin.read()]

    results: list = []
    if args.demo:
        if not args.json:
            console.print(Text(logs.DEMO_LINE, style=SOFT))
        text, source = logs.read(str(logs.DEMO))
        results.append(logs.analyse(text, rules, source=source, engine=private, ip=args.ip))
    for path in args.file:
        try:
            text, source = logs.read(path)
        except OSError as error:
            console.print(Text.assemble(("[!] ", WEIGHT["strong"]), f"cannot read {path}: {error.strerror or error}"))
            console.print(Text("    -f takes a log file or a folder of logs; quote paths with spaces", style=SOFT))
            return 3
        results.append(logs.analyse(text, rules, source=source, engine=private, ip=args.ip))
    if args.server:
        results.append(inside.check(args.root, rules, engine=private))
    range_result = ranges.check(args.ranges, engine) if args.ranges else None
    targets = [classify(v, hint="user_agent") for v in args.ua]
    for value in values:
        targets += split(value)
    for target in targets:
        if target.kind == "log" and target.note == "file":  # a log file named without -f
            text, source = logs.read(target.value)
            results.append(logs.analyse(text, rules, source=source, engine=private, ip=args.ip))
        elif target.kind == "log":
            results.append(logs.analyse(target.value, rules, source="stdin", engine=private, ip=args.ip))
        elif target.kind == "unknown":
            console.print(Text.assemble(("[!] ", WEIGHT["medium"]), f"{target.value}: {target.note}"))
        else:
            results.append(engine.check(target))

    if args.json:
        print(report.to_json(results, rules.updated))
    else:
        for item in results:
            if isinstance(item, logs.LogReport):
                render.log_report(console, item, verbose=args.verbose, exports=False)
            elif isinstance(item, inside.ServerReport):
                render.server_report(console, item, verbose=args.verbose)
            else:
                render.finding(console, item, verbose=args.verbose)
        if range_result:
            render.range_report(console, range_result)
    for out in args.output:
        written = report.write(out, results, rules.updated)
        console.print(Text.assemble(("[+] ", OK), f"wrote {written}"))
    verdicts = [_verdict(r) for r in results] + ([range_result.verdict] if range_result else [])
    code = max((SEVERITY.get(v, 0) for v in verdicts), default=0)
    if any(isinstance(r, logs.LogReport) and not r.requests for r in results):
        code = max(code, UNREAD_LOG)
    return code


def _verdict(item) -> str:  # noqa: ANN001
    if isinstance(item, logs.LogReport):
        return item.server
    return item.verdict


if __name__ == "__main__":
    raise SystemExit(main())
