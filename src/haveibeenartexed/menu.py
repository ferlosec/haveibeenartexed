"""The interactive menu, shown when haveibeenartexed runs in a terminal with nothing to do.

One prompt, haveibeenartexed>, takes a menu key or an indicator typed straight in. A menu key asks
for what it needs on a short prompt (ip>, ua>, log>, root>, range>), runs, and comes back. 'm' shows
the menu again, 'd' triages the bundled demo log, 'e' saves the last result, Ctrl-C goes back, 'q' quits.
"""

from __future__ import annotations

import contextlib
import ipaddress
import os
from collections.abc import Callable
from datetime import datetime
from pathlib import Path

from rich.console import Console
from rich.text import Text

from . import __version__, art, feed, inside, logs, paths, ranges, render, report, scans, shodan
from .art import COMMAND, NAME
from .engine import Engine
from .models import Target
from .palette import OK, SOFT, WEIGHT
from .rules import reindex
from .targets import classify, split

with contextlib.suppress(ImportError):  # history and line editing where available
    import readline  # noqa: F401

OPTIONS = (
    ("1", "Check an IP, domain, URL or hash", ""),
    ("2", "Check a user agent string", ""),
    ("3", "Triage a web server log", " (IIS, nginx, Apache)"),
    ("4", "Check this server", " (read-only)"),
    ("5", "Check my public IP ranges", ""),
    ("6", "Sources and API keys", ""),
    ("7", "Update the sources", ""),
)
FOOTER = (("d", "Try a demo"), ("e", "Export"), ("v", "Verdict guide"), ("h", "Help"), ("q", "Quit"))
QUIT, MENU = ("q", "quit", "exit"), ("m", "menu")


LOG_HINT = (
    "  A log file or a folder of logs: IIS W3C, nginx or Apache. No quotes needed here.",
    "  A folder reads its newest 30 .log, .txt or extension-less files, subfolders included.",
)
LOG_EXAMPLES = {
    "wsl": "  e.g. /mnt/c/inetpub/logs/LogFiles/W3SVC1   ~/u_ex261210.log   (C:\\ paths are converted)",
    "windows": "  e.g. C:\\inetpub\\logs\\LogFiles\\W3SVC1   u_ex261210.log",
    "linux": "  e.g. /var/log/nginx/access.log   ~/u_ex261210.log",
}
LOG_FLAG_NOTE = "  Paste the path only. -f is for the command line, not this prompt."


class Back(Exception):
    pass


class Quit(Exception):
    pass


GREY_PROMPT = True  # off for plain output


def read_line(prompt: str) -> str:
    return input(prompt)


def _prompt(name: str) -> str:
    """The prompt in grey. \001 and \002 tell readline the colour codes take no room."""
    if not GREY_PROMPT:
        return f"{name}> "
    return f"\001\033[38;5;245m\002{name}> \001\033[0m\002"


def ask(prompt: str) -> str:
    try:
        value = read_line(_prompt(prompt)).strip()
    except KeyboardInterrupt:
        print()
        raise Back from None
    except EOFError:
        raise Quit from None
    if value.lower() in QUIT:
        raise Quit
    if value.lower() in MENU:
        raise Back
    return value


def show_menu(console: Console, *, export: bool = False) -> None:
    """The options and the footer. [e] Export shows only once there is a result to save."""
    for key, label, hint in OPTIONS:
        console.print(Text.assemble("  ", f"[{key}] ", label, (hint, SOFT)))
    footer = [f"[{k}] {label}" for k, label in FOOTER if export or k != "e"]
    console.print(Text("  " + "    ".join(footer)))
    console.print()


class Session:
    def __init__(self, console: Console, engine: Engine, *, verbose: bool = False) -> None:
        self.console, self.engine, self.verbose = console, engine, verbose
        # Logs and server findings are your data: local indicators only, unless started with --online-lookups.
        self.private = Engine(engine.rules, offline=True)
        self.last: list = []
        self.background: feed.Background | None = None

    def say(self, mark: str, text: str, colour: str = OK) -> None:
        self.console.print(Text.assemble((f"[{mark}] ", colour), text))
        self.console.print()

    # ------------------------------------------------------------ the options

    def ip(self) -> None:
        self.console.print(Text("  An IP, domain, URL or file hash (MD5, SHA-1, SHA-256). Defanged is fine: "
                                "example[.]com, hxxps://...", style=SOFT))  # fmt: skip
        value = ask("ioc")
        if not value:
            return
        target = classify(value)
        if target.kind not in ("ip", "domain", "url", "hash"):
            return self.say("!", f"{value} is not an IP, domain, URL or hash, such as 203.0.113.42 or example.com",
                            WEIGHT["medium"])  # fmt: skip
        self.indicator(target)

    def ua(self) -> None:
        value = ask("ua")
        if not value:
            return
        if logs.looks_like_log(value):
            return self.pasted_log(value)
        self.indicator(classify(value.strip().strip("\"'").strip(), hint="user_agent"))

    def pasted_log(self, first: str) -> None:
        """One or more pasted log lines: read until a blank line, then triage them together."""
        lines = [first]
        while True:
            try:
                more = ask("more lines, Enter to triage")
            except Back:
                break
            if not more:
                break
            lines.append(more)
        self.console.print(Text("  Looks like a log line, triaging it", style=SOFT))
        self.console.print()
        self.triage("\n".join(lines), "pasted log")

    def indicator(self, target: Target) -> None:
        if target.kind == "unknown":
            return self.say("!", f"{target.value}: {target.note}", WEIGHT["medium"])
        self.console.print()
        with self.console.status("asking the sources…", spinner="dots"):
            finding = self.engine.check(target)
        render.finding(self.console, finding, verbose=self.verbose)
        self.last = [finding]

    def log(self) -> None:
        for line in (*LOG_HINT, LOG_EXAMPLES[paths.platform()], LOG_FLAG_NOTE):
            self.console.print(Text(line, style=SOFT))
        while True:  # a bad path asks again; an empty line goes back to the main prompt
            value = ask("log")
            if not value:
                self.console.print()
                return
            path = paths.clean(value)
            try:
                text, source = logs.read(path)
                break
            except OSError as error:
                self.console.print(Text.assemble(("[!] ", WEIGHT["medium"]),
                                                 f"cannot read {path}: {error.strerror or error}"))  # fmt: skip
        follow = ask("follow one address (Enter for all)").strip()
        if follow:
            try:
                follow = str(ipaddress.ip_address(follow))
            except ValueError:
                return self.say("!", f"{follow} is not an IP address, such as 198.51.100.23", WEIGHT["medium"])
        self.triage(text, source, follow or None)

    def demo(self) -> None:
        """The bundled sample log, triaged as option 3 would."""
        self.console.print()
        self.console.print(Text(logs.DEMO_LINE, style=SOFT))
        text, source = logs.read(str(logs.DEMO))
        self.triage(text, source)

    def triage(self, text: str, source: str, follow: str | None = None) -> None:
        with self.console.status("triaging the log…", spinner="dots"):
            result = logs.analyse(text, self.engine.rules, source=source, engine=self.private, ip=follow)
        render.log_report(self.console, result, verbose=self.verbose)
        self.last = [result]

    def command_line(self, value: str) -> bool:
        """A command line typed at the menu ('--update', 'haveibeenartexed -f x.log'): run the matching option,
        never check it as an indicator. True when the input was a command line."""
        text = value.strip()
        prefixed = text.lower().startswith(COMMAND + " ")
        if prefixed:
            text = text[len(COMMAND) :].strip()
        if not text.startswith("-"):
            if prefixed and text:  # 'haveibeenartexed example.com': check what follows
                for target in split(text):
                    self.indicator(target)
                return True
            return prefixed
        flag, _, rest = text.partition(" ")
        options: dict[str, Callable[[], None]] = {
            "--update": self.update, "--demo": self.demo, "--server": self.server, "--sources": self.sources,
            "--guide": self.guide, "--help": self.help, "-h": self.help,
        }  # fmt: skip
        if flag in ("-f", "--file"):
            if not rest.strip():
                self.log()
            elif not self.typed_path(rest):
                self.say("!", f"no such file or folder: {paths.clean(rest)}", WEIGHT["medium"])
        elif flag in options:
            options[flag]()
        else:
            self.say("!", "that's a command-line option, run it outside the menu", WEIGHT["medium"])
        return True

    def typed_path(self, value: str) -> bool:
        """A log path typed at the main prompt: triage it. True when the input was a path, found or not."""
        path = paths.clean(value)
        if not os.path.exists(path):  # os.path: a very long user agent must not raise
            if paths.looks_like_path(value):
                self.say("!", f"no such file or folder: {path}", WEIGHT["medium"])
                return True
            return False
        try:
            text, source = logs.read(path)
        except OSError as error:
            self.say("!", f"cannot read {path}: {error.strerror or error}", WEIGHT["medium"])
            return True
        self.console.print()
        self.triage(text, source)
        return True

    def server(self) -> None:
        self.console.print(Text("  Read-only: it lists and reads. It writes, deletes and changes nothing.",
                                style=SOFT))  # fmt: skip
        root = ask("root (Enter for this machine)") or None
        with self.console.status("checking files, logs and processes…", spinner="dots"):
            result = inside.check(root, self.engine.rules, engine=self.private)
        self.console.print()
        render.server_report(self.console, result, verbose=self.verbose)
        self.last = [result]

    def ranges(self) -> None:
        self.console.print(Text("  Your public ranges, such as 203.0.113.0/24. Up to 1,024 addresses.", style=SOFT))
        value = ask("range")
        with self.console.status("looking up your addresses…", spinner="dots"):
            result = ranges.check(value, self.engine)
        self.console.print()
        render.range_report(self.console, result)

    def sources(self) -> None:
        self.console.print()
        render.sources(self.console, self.engine.rules)

    def update(self) -> None:
        if self.engine.offline:
            return self.say("!", "offline (--offline): nothing downloaded. Run without --offline to update",
                            WEIGHT["medium"])  # fmt: skip
        with self.console.status("updating the sources…", spinner="dots"):
            result = feed.update()
        refreshed = None
        if shodan.key() and not result.failed:
            self.console.print(Text(f"    {shodan.WARNING}", style=SOFT))
            try:
                answer = ask("also run the published ARTEX Shodan queries with your key? [y/N]")
            except Back:
                answer = ""
            if answer.lower() in ("y", "yes"):
                with self.console.status("running the Shodan queries, one a second…", spinner="dots"):
                    refreshed = shodan.refresh()
        if scans.configured():
            self.console.print(Text(f"    {scans.WARNING}", style=SOFT))
            try:
                answer = ask("also search your scan engines for ARTEX consoles? [y/N]")
            except Back:
                answer = ""
            if answer.lower() in ("y", "yes"):
                with self.console.status("searching your scan engines…", spinner="dots"):
                    reports = scans.refresh(self.engine.rules)
                for scan in reports:
                    self.console.print(Text(f"    {scan.message}", style=SOFT))
        reindex(self.engine.rules)
        render.update_result(self.console, result, shodan=refreshed)
        self.console.print(render.rules_line(self.engine.rules))
        self.console.print()

    def background_news(self) -> None:
        """One dim line when the daily refresh finishes: what changed, or why the cache is still in use."""
        result = self.background.outcome() if self.background else None
        if result is None:
            return
        if result.changed:
            reindex(self.engine.rules)
            self.console.print(Text(f"  rules updated in the background: {self.engine.rules.index.describe()}",
                                    style=SOFT))  # fmt: skip
        elif result.failed:
            self.console.print(Text("  rules: could not reach the sources; using the cached copies", style=SOFT))

    def guide(self) -> None:
        self.console.print()
        render.guide(self.console)

    def help(self) -> None:
        self.console.print()
        render.help_(self.console)

    def export(self) -> None:
        if not self.last:
            return self.say("!", "nothing to save yet: run a check first", SOFT)
        folder = Path(f"{COMMAND}-{datetime.now():%Y%m%d-%H%M%S}")
        written = [
            report.write(str(folder / name), self.last, self.engine.rules.updated) for name in report.DEFAULT_NAMES
        ]
        self.say("+", "saved " + "  ".join(str(p) for p in written))  # absolute paths: write() resolves them

    # ------------------------------------------------------------ the loop

    def run(self) -> int:
        self.console.set_window_title(NAME)
        shown = art.banner(__version__, self.console.width)
        if shown:
            self.console.print()
            self.console.print(shown)
            self.console.print()
        self.background = feed.auto(offline=self.engine.offline)
        show_menu(self.console, export=bool(self.last))
        actions: dict[str, Callable[[], None]] = {
            "1": self.ip, "2": self.ua, "3": self.log, "4": self.server, "5": self.ranges, "6": self.sources,
            "7": self.update, "d": self.demo, "v": self.guide, "h": self.help, "?": self.help, "e": self.export,
        }  # fmt: skip
        while True:
            try:
                self.background_news()
                choice = ask(COMMAND)
                if not choice:
                    continue
                action = actions.get(choice.lower())
                if action:
                    action()
                elif self.command_line(choice):
                    pass
                elif logs.looks_like_log(choice):  # a pasted log line, or a log path, is triaged
                    self.pasted_log(choice)
                elif not self.typed_path(choice):  # anything else is an indicator typed straight in
                    for target in split(choice):
                        self.indicator(target)
                show_menu(self.console, export=bool(self.last))  # back at the prompt: show the options again
            except Back:
                self.console.print()
                show_menu(self.console, export=bool(self.last))
            except Quit:
                return 0


def run(console: Console, engine: Engine, *, verbose: bool = False, online_lookups: bool = False) -> int:
    global GREY_PROMPT  # noqa: PLW0603
    GREY_PROMPT = console.is_terminal and not console.no_color
    session = Session(console, engine, verbose=verbose)
    if online_lookups:
        session.private = engine
    return session.run()
