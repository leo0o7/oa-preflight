import argparse
import json
import os
import shutil
import sys
import time

from . import actions, policy
from .state import Store, new_session, unrestored
from .system import OAError, System

DEFAULTS = {"browser": "", "keep": [], "quit": [], "stop_services": [], "quit_timeout": 20}

CHECKLIST = [
    "Read the invitation's rules; they override anything reported here.",
    "In the assessment browser: close unrelated tabs and turn off AI/assistant extensions.",
    "Turn on a Focus mode (Control Centre) to silence notifications.",
]


def color(code, text):
    plain = os.environ.get("NO_COLOR") or not sys.stdout.isatty()
    return text if plain else "\033[%sm%s\033[0m" % (code, text)


def config_path():
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    return os.path.join(base, "oa", "config.json")


def load_config(args):
    config = dict(DEFAULTS)
    path = config_path()
    try:
        with open(path) as f:
            data = json.load(f)
    except FileNotFoundError:
        data = {}
    except ValueError as e:
        raise OAError("%s is not valid JSON: %s" % (path, e))
    if not isinstance(data, dict):
        raise OAError("%s must contain a JSON object" % path)
    for key, value in data.items():
        if key not in DEFAULTS:
            raise OAError("%s: unknown setting '%s' (known: %s)"
                          % (path, key, ", ".join(sorted(DEFAULTS))))
        want = DEFAULTS[key]
        ok = (all(isinstance(v, str) for v in value) if isinstance(value, list) else False) \
            if isinstance(want, list) else type(value) is type(want)
        if not ok:
            raise OAError("%s: '%s' has the wrong type" % (path, key))
        config[key] = value
    config["keep"] = config["keep"] + (getattr(args, "keep", None) or [])
    config["browser"] = getattr(args, "browser", None) or config["browser"]
    return config


def section(title, findings, code):
    if findings:
        print("\n" + color(code, title))
        width = min(30, max(len(f.name) for f in findings))
        for f in findings:
            print("  %-*s  %s" % (width, f.name, f.why))


def print_environment(env):
    print("\n" + color("1", "Displays, audio, network, power"))
    for d in env["displays"]:
        print("  display   %s, %s%s" % (d["name"], d["resolution"],
                                       "" if d["internal"] else " (external)"))
    for way in ("input", "output"):
        dev = env["audio"].get(way)
        print("  %-8s  %s" % (way, "%s (%s)" % (dev["name"], dev["transport"]) if dev else "none"))
    print("  network   %s, VPN %s, proxy %s" % (
        env["route"] or "no default route", ", ".join(env["vpn"]) or "off",
        ", ".join(env["proxies"]) or "off"))
    if env["battery"] is not None:
        print("  power     %s%%, %s" % (env["battery"],
                                       "battery" if env["on_battery"] else "charger"))


def group(findings, name):
    return [f for f in findings if f.group == name]


def scan(system, config):
    snap = policy.snapshot(system)
    return policy.analyse(system, snap, config), snap["environment"]


def cmd_audit(system, store, args):
    t = time.time()
    findings, env = scan(system, load_config(args))
    if args.json:
        print(json.dumps({"findings": [dict(group=f.group, level=f.level, name=f.name,
                                            why=f.why)
                                       for f in findings],
                          "environment": env,
                          "warnings": policy.environment_warnings(env)}, indent=2))
        return 0
    print_overview(findings, env)
    if args.all:
        section("Left alone", group(findings, "note"), "2")
        print_environment(env)
    print(color("2", "\nRead-only: nothing was changed. %.1fs" % (time.time() - t)))
    return 0


LEVELS = [
    ("serious", "\u2716", "31;1", "SERIOUS", "could look like outside help"),
    ("close", "\u25b2", "33;1", "SHOULD BE CLOSED", "unrelated to the assessment"),
    ("check", "\u25cf", "36;1", "CHECK YOURSELF", "fine or not depending on the rules"),
]


def overview_rows(findings, env):
    """{level: [(name, reason, who closes it)]}; helpers are folded into their owner."""
    helpers = {}
    for f in findings:
        if f.item and f.item.get("owner"):
            helpers[f.item["owner"]] = helpers.get(f.item["owner"], 0) + 1
    rows = {level[0]: [] for level in LEVELS}
    for f in findings:
        if f.level not in rows or (f.item and f.item.get("owner")):
            continue
        n = helpers.get(f.name, 0) if f.item and f.item["kind"] == "service" else 0
        extra = " (+%d helper%s)" % (n, "s" if n > 1 else "") if n else ""
        rows[f.level].append((f.name, f.brief + extra, "oa" if f.group == "stop" else "you"))
    rows["check"] += [("setup", w, "you") for w in policy.environment_warnings(env)]
    return rows


def clip(text, width):
    return text if len(text) <= width else text[:max(0, width - 1)] + "\u2026"


def print_overview(findings, env):
    rows = overview_rows(findings, env)
    everything = [r for level in rows.values() for r in level]
    total = max(50, min(100, shutil.get_terminal_size((100, 24)).columns))
    names = min(24, max([len(r[0]) for r in everything] or [0]))
    reasons = min(total - names - 12, max([len(r[1]) for r in everything] or [0]))
    counts = [color(code, "%s %d %s" % (mark, len(rows[level]), title.lower()))
              for level, mark, code, title, _ in LEVELS if rows[level]]
    print("\n" + color("1", "What's running that could matter for an assessment"))
    print("   ".join(counts) if counts else color("32;1", "\u2714 nothing found"))
    for level, mark, code, title, meaning in LEVELS:
        if not rows[level]:
            continue
        print("\n%s  %s" % (color(code, "%s %s" % (mark, title)), color("2", meaning)))
        for name, reason, who in rows[level]:
            print("    %s  %s  %s" % (color("1", clip(name, names).ljust(names)),
                                      clip(reason, reasons).ljust(reasons),
                                      color("32" if who == "oa" else "33", who)))
    ok = []
    if len(env["displays"]) == 1:
        ok.append("one display")
    if len(env["audio"]) == 2 and all(d["transport"] != "virtual" for d in env["audio"].values()):
        ok.append("no virtual audio in use")
    if env["interfaces"]:
        ok.append("network up")
    if not env["vpn"] and not env["route"].startswith(("utun", "ipsec", "ppp")):
        ok.append("no VPN")
    if not env["proxies"]:
        ok.append("no proxy")
    if ok:
        print("\n%s  %s" % (color("32;1", "\u2714 LOOKS FINE"), ", ".join(ok)))
    print()
    if any(r[2] == "oa" for r in everything):
        print("%s  closed by 'oa prepare', reopened by 'oa restore'" % color("32", "oa "))
    if any(r[2] == "you" for r in everything):
        print("%s  needs you" % color("33", "you"))


def report_step(item, state, detail):
    code = {"stopped": "32", "restored": "32"}.get(state, "31")
    print("  %s %s%s" % (color(code, "%-9s" % state), item["name"],
                         " - " + detail if detail else ""), flush=True)


def cmd_prepare(system, store, args):
    config = load_config(args)
    if not args.dry_run:
        store.lock()
    session = store.load()
    findings, env = scan(system, config)
    targets = [f for f in group(findings, "stop")
               # helpers follow their owner: only it can bring them back
               if not args.only or policy.matches(args.only, f.item.get("owner", f.name))]
    if args.only and not targets:
        raise OAError("nothing that would be stopped matches --only %s" % " ".join(args.only))

    if session:
        print("Continuing the session from %s; its original state is kept."
              % time.strftime("%d %b %H:%M", time.localtime(session["created"])))
    if not targets:
        print("Nothing to stop.")
    else:
        section("Will be stopped", targets, "1")
        print("\n" + color("1", "How, and how it comes back"))
        for f in targets:
            print("  %s\n    stop:    %s\n    restore: %s" % (
                f.name, actions.stop_command(f.item, system.domain),
                actions.restore_command(f.item, system.domain)))
    section("Not touched, needs you", group(findings, "manual"), "33;1")
    section("Kept running until you close it", group(findings, "exception"), "33;1")
    section("Browsers", group(findings, "browser"), "1")
    if args.dry_run:
        print("\nDry run: nothing was changed or recorded.")
        return 0

    if targets:
        if not args.yes:
            if not sys.stdin.isatty():
                raise OAError("confirmation needs a terminal; use --yes to skip it")
            if input("\nStop these %d items? [y/N] " % len(targets)).strip().lower() not in ("y", "yes"):
                print("Cancelled. Nothing was changed.")
                return 1
        print()
        session = session or new_session(system.boot_time())
        actions.prepare(system, store, session, [f.item for f in targets],
                        config["quit_timeout"], report_step)
    print()
    return cmd_verify(system, store, args)


def cmd_verify(system, store, args):
    findings, env = scan(system, load_config(args))
    left, manual = group(findings, "stop"), group(findings, "manual")
    exceptions = group(findings, "exception")
    browsers = group(findings, "browser")
    section("Still running", left, "31;1")
    section("Needs you", manual, "33;1")
    section("Kept running until you close it", exceptions, "33;1")
    section("Browsers", browsers, "1")
    print_environment(env)
    warnings = policy.environment_warnings(env)
    for w in warnings:
        print("  " + color("33", "warning: " + w))
    print("\n" + color("1", "Before you start"))
    for line in CHECKLIST:
        print("  - " + line)
    agents = [f for f in exceptions if "AI agent" in f.why]
    if agents:
        print("  - Exit %s, then run 'oa verify' again from a plain shell."
              % ", ".join(f.name for f in agents))
    print("  - Quit the terminal last. Afterwards, open it again and run 'oa restore'.")
    problems = len(left) + len(manual) + len(agents) + len(warnings)
    if problems:
        print("\n" + color("33;1", "Not ready: %d item(s) above need attention." % problems))
        return 1
    print("\n" + color("32;1", "No remaining issues detected."))
    return 0


def cmd_restore(system, store, args):
    if not args.dry_run:
        store.lock()
    session = store.load()
    if not session:
        print("No active session; nothing to restore.")
        return 0
    items = unrestored(session)
    if args.dry_run:
        for i in items:
            print("  %-24s %s" % (i["name"], actions.restore_command(i, system.domain)))
        print("Dry run: nothing was changed.")
        return 0
    if actions.restore(system, store, session, items, report_step):
        session["phase"] = "restored"
        dest = store.archive(session)
        print("\nEverything stopped by 'oa prepare' is back. Record: %s" % dest)
        return 0
    print("\n" + color("31;1", "Restoration is incomplete.") + " Run 'oa restore' again, or:")
    for i in unrestored(session):
        print("  %-24s %s" % (i["name"], actions.restore_command(i, system.domain)))
    return 1


def cmd_status(system, store, args):
    session = store.load()
    if not session:
        print("No active session.")
        return 0
    items = unrestored(session)
    print("Session started %s, phase: %s" % (
        time.strftime("%d %b %Y %H:%M", time.localtime(session["created"])), session["phase"]))
    if session["phase"] == "preparing":
        print("Preparation was interrupted (or is running now). 'oa prepare' continues it; "
              "'oa restore' undoes it.")
    if session["phase"] == "restoring":
        print(color("31;1", "Restoration is incomplete.") + " Run 'oa restore' again.")
    boot = system.boot_time()
    if boot and abs(boot - session["boot_time"]) > 60:
        print("The Mac was restarted since; login items may already be running again.")
    print("%d item(s) to restore:" % len(items))
    for i in items:
        print("  %-24s %-9s %s" % (i["name"], i["state"], i.get("error", "")))
    print("State file: %s" % store.path)
    return 0


def build_parser():
    p = argparse.ArgumentParser(prog="oa", description="Prepare this Mac for an online "
                                "assessment and restore it afterwards.",
                                epilog="Configuration: %s" % config_path())
    sub = p.add_subparsers(dest="command", metavar="command")
    sub.required = True

    def add(name, func, text):
        s = sub.add_parser(name, help=text, description=text)
        s.set_defaults(func=func)
        return s

    audit = add("audit", cmd_audit, "show what is running that could matter; change nothing "
                "(default command)")
    audit.add_argument("--json", action="store_true", help="machine-readable output")
    audit.add_argument("--all", action="store_true",
                       help="also list what is left alone and hardware details")
    prep = add("prepare", cmd_prepare, "show a plan, ask, record state, then stop things")
    prep.add_argument("--dry-run", action="store_true", help="show the plan and exit")
    prep.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    prep.add_argument("--only", action="append", metavar="NAME",
                      help="stop only matching items (repeatable)")
    ver = add("verify", cmd_verify, "report what still needs attention; exit 1 if anything does")
    for s in (audit, prep, ver):
        s.add_argument("--browser", metavar="NAME", help="browser for the assessment; "
                       "other browsers are quit")
        s.add_argument("--keep", action="append", metavar="NAME",
                       help="leave this running (repeatable, globs allowed)")
    rest = add("restore", cmd_restore, "bring back what 'oa prepare' stopped")
    rest.add_argument("--dry-run", action="store_true", help="show what would be restored")
    add("status", cmd_status, "show whether a session is active or incomplete")
    return p


def main(argv=None, system=None, store=None):
    argv = sys.argv[1:] if argv is None else argv
    args = build_parser().parse_args(argv or ["audit"])
    store = store or Store()
    try:
        return args.func(system or System(), store, args)
    except OAError as e:
        print("oa: %s" % e, file=sys.stderr)
        return 2
    except OSError as e:
        print("oa: %s" % e, file=sys.stderr)
        return 2
    except (KeyboardInterrupt, EOFError):
        print("\noa: interrupted. Run 'oa status' to see what was recorded.", file=sys.stderr)
        return 130
    finally:
        store.unlock()
