import argparse
import json
import os
import sys
import time

from . import actions, policy, ui
from .state import Store, new_session, unrestored
from .system import OAError, System

DEFAULTS = {"browser": "", "keep": [], "quit": [], "stop_services": [], "quit_timeout": 20}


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


def group(findings, name):
    return [f for f in findings if f.group == name]


def scan(system, config):
    snap = policy.snapshot(system)
    return policy.analyse(system, snap, config), snap["environment"]


# ---- shared content --------------------------------------------------------

LEVELS = [
    ("serious", "bad", "serious", "could look like outside help"),
    ("close", "warn", "should be closed", "unrelated to the assessment"),
    ("check", "info", "check yourself", "fine or not depending on the rules"),
]
GUEST_BROWSERS = ("google chrome", "chromium", "microsoft edge")
LEVEL_COLORS = {level: ui.STYLES[style][1] for level, style, _, _ in LEVELS}


def main_items(findings):
    """What oa would close, without helpers: those are folded into their owner."""
    return [f for f in group(findings, "stop") if not f.item.get("owner")]


def close_reason(f, findings):
    helpers = sum(bool(x.item) and x.item.get("owner") == f.name for x in findings)
    if f.item["kind"] != "service" or not helpers:
        return f.brief
    return "%s (+%s)" % (f.brief, ui.plural(helpers, "helper"))


def editor_groups(findings):
    """One (name, places, state) per editor program, however many are open."""
    groups = {}
    for f in findings:
        if f.info.get("kind") == "editor":
            groups.setdefault(f.name, []).append(f.info)
    out = []
    for name, infos in groups.items():
        places = [i["place"].replace(" in tmux ", "") for i in infos if " in tmux " in i["place"]]
        text = "tmux " + ", ".join(places) if places else ""
        detached = sum("detached" in i["place"] for i in infos)
        if detached:
            text += "%s%d detached from any terminal" % ("; " if text else "", detached)
        unsaved = sum(i["unsaved"] or 0 for i in infos)
        unknown = sum(i["unsaved"] is None for i in infos)
        state = [s for s in (
            ui.plural(unsaved, "unsaved buffer") if unsaved else "",
            "%d can't be checked for unsaved work" % unknown if unknown else "") if s]
        out.append((name + (" x%d" % len(infos) if len(infos) > 1 else ""), text,
                    ", ".join(state) or "nothing unsaved"))
    return out


def setup_rows(env):
    out = [("display", "%s, %s%s" % (d["name"], d["resolution"],
                                     "" if d["internal"] else " (external)"))
           for d in env["displays"]]
    for way in ("input", "output"):
        dev = env["audio"].get(way)
        out.append((way, "%s (%s)" % (dev["name"], dev["transport"]) if dev else "none"))
    out.append(("network", "%s, VPN %s, proxy %s" % (
        env["route"] or "no default route", ", ".join(env["vpn"]) or "off",
        ", ".join(env["proxies"]) or "off")))
    if env["battery"] is not None:
        out.append(("power", "%s%%, %s" % (env["battery"],
                                           "on battery" if env["on_battery"] else "charger")))
    return out


def print_setup(env):
    warnings = policy.environment_warnings(env)
    ui.block("warn" if warnings else "good", "setup", "display, sound, network and power",
             setup_rows(env))


def todo(findings, env):
    """[(level, what to do, detail)] for everything that stops this Mac from being ready."""
    out = []
    left = [f.name for f in main_items(findings)]
    if left:
        out.append(("close", "Close what is open", "%s (or run 'oa prepare')" % ", ".join(left)))
    for f in group(findings, "manual") + group(findings, "exception"):
        kind, place = f.info.get("kind"), f.info.get("place", "").replace(" in ", "")
        if kind == "ai":
            out.append((f.level, "Exit %s" % f.name, "%s; oa can't reopen its session"
                        % (place or "AI tool")))
        elif kind == "agent":
            out.append((f.level, "Exit %s" % f.name, "%s; it is running this command"
                        % (place or "AI tool")))
        elif kind not in ("editor", "terminal"):
            out.append((f.level, "Check %s" % f.name, f.brief))
    for name, places, state in editor_groups(findings):
        out.append(("check", "Save and close %s" % name,
                    "; ".join(x for x in (places, state) if x)))
    out += [("check", "Fix setup", w) for w in policy.environment_warnings(env)]
    return out


def browser_step(findings, chosen):
    """The checklist row for the assessment browser, which may not be open yet."""
    names = [f.name for f in group(findings, "browser")] or ([chosen] if chosen else [])
    if len(names) == 1 and names[0].lower() in GUEST_BROWSERS:
        return names[0], "use a Guest window: no extensions, no other tabs"
    return ", ".join(names) or "Browser", "close unrelated tabs, turn off AI extensions"


def print_todo(findings, env, browser=""):
    """The single list of what remains. Returns the number of blocking entries."""
    steps = todo(findings, env)
    ui.block("warn", "left for you", "in this order", [
        ("%d  %s" % (n, what), detail, "", LEVEL_COLORS[level])
        for n, (level, what, detail) in enumerate(steps, 1)])
    terminals = [f.name for f in findings if f.info.get("kind") == "terminal"]
    ui.block("info", "right before you start", "", [
        ("Rules", "reread the invitation; it overrides this tool"),
        browser_step(findings, browser),
        ("Focus mode", "turn it on to silence notifications"),
        (", ".join(terminals) or "Terminal", "quit it last"),
    ])
    if steps:
        ui.headline("bad", "not ready yet", "%s left; recheck with 'oa verify'"
                    % ui.plural(len(steps), "thing"))
    else:
        ui.headline("good", "no remaining issues detected")
    return len(steps)


# ---- commands --------------------------------------------------------------

def cmd_audit(system, store, args):
    t = time.time()
    findings, env = scan(system, load_config(args))
    if args.json:
        print(json.dumps({"findings": [dict(group=f.group, level=f.level, name=f.name,
                                            why=f.why) for f in findings],
                          "environment": env,
                          "warnings": policy.environment_warnings(env)}, indent=2))
        return 0
    print_overview(findings, env)
    if args.all:
        ui.block("info", "left alone", "harmless, or not oa's to stop",
                 [(f.name, f.why) for f in group(findings, "note")])
        print_setup(env)
    ui.footer("Read-only: nothing was changed. %.1fs" % (time.time() - t))
    return 0


def overview_rows(findings, env):
    """{level: [(name, reason, who closes it)]}"""
    found = {level[0]: [] for level in LEVELS}
    for f in findings:
        if f.level not in found or f.info.get("kind") == "editor":
            continue
        if f.group != "stop":
            found[f.level].append((f.name, f.brief, "you"))
        elif not f.item.get("owner"):
            found[f.level].append((f.name, close_reason(f, findings), "oa"))
    found["check"] += [(name, "editor, " + state, "you")
                       for name, _, state in editor_groups(findings)]
    found["check"] += [("setup", w, "you") for w in policy.environment_warnings(env)]
    return found


def print_overview(findings, env):
    found = overview_rows(findings, env)
    everything = [r for level in found.values() for r in level]
    names = ui.rows_width(everything)
    ui.title("What's running that could matter for an assessment",
             [(style, "%d %s" % (len(found[level]), text))
              for level, style, text, _ in LEVELS if found[level]]
             or [("good", "nothing found")])
    for level, style, text, meaning in LEVELS:
        ui.block(style, text, meaning, found[level], names)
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
        ui.headline("good", "looks fine", ", ".join(ok))
    tags = {r[2] for r in everything}
    if tags:
        print()
    if "oa" in tags:
        print("%s  closed by 'oa prepare', reopened by 'oa restore'"
              % ui.color(ui.TAGS["oa"], "oa "))
    if "you" in tags:
        print("%s  needs you" % ui.color(ui.TAGS["you"], "you"))


def print_details(targets, domain):
    ui.headline("info", "exactly what runs", "close, then restore")
    for f in targets:
        print("    " + ui.bold(f.name))
        print("      %s %s" % (ui.color("33", "close  "), actions.stop_command(f.item, domain)))
        print("      %s %s" % (ui.color("32", "restore"),
                               actions.restore_command(f.item, domain)))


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

    plan = main_items(targets)
    after = len(todo([f for f in findings if f.group != "stop"], env))
    ui.title("Prepare this Mac for an assessment",
             [("warn", "%d to close" % len(plan)) if plan else ("good", "nothing to close")]
             + ([("info", "%d for you afterwards" % after)] if after else []))
    if session:
        ui.footer("Continuing the session from %s; its original state is kept."
                  % time.strftime("%d %b %H:%M", time.localtime(session["created"])))
    ui.block("warn", "will close", "'oa restore' brings everything back",
             [(f.name, close_reason(f, targets)) for f in plan])
    if targets and args.details:
        print_details(targets, system.domain)
    if args.dry_run:
        ui.footer("Dry run: nothing was changed.%s" % (
            "" if args.details or not targets else " Add --details for the exact commands."))
        return 0
    if not targets:
        return 1 if print_todo(findings, env, config["browser"]) else 0

    if not args.yes:
        if not sys.stdin.isatty():
            raise OAError("confirmation needs a terminal; use --yes to skip it")
        question = "\n%s  %s yes  %s no  %s details  %s " % (
            ui.bold("Close %s?" % ("it" if len(plan) == 1 else "these %d" % len(plan))),
            ui.color("32;1", "y"), ui.color("31;1", "N"), ui.color("36;1", "d"), ui.dim("\u203a"))
        while True:
            answer = input(question).strip().lower()
            if answer not in ("d", "details"):
                break
            print_details(targets, system.domain)
        if answer not in ("y", "yes"):
            ui.headline("info", "cancelled", "nothing was changed")
            return 1
    ui.headline("warn", "closing")
    session = session or new_session(system.boot_time())
    progress = ui.Progress("stopped")
    try:
        actions.prepare(system, store, session, [f.item for f in targets],
                        config["quit_timeout"], progress.step, progress.waiting)
    finally:
        progress.clear()
    ui.headline("good" if progress.count == len(plan) else "warn",
                "closed %d of %d" % (progress.count, len(plan)), "undo any time with 'oa restore'")
    findings, env = scan(system, config)
    return 1 if print_todo(findings, env, config["browser"]) else 0


def cmd_verify(system, store, args):
    config = load_config(args)
    findings, env = scan(system, config)
    steps = len(todo(findings, env))
    ui.title("Is this Mac ready for an assessment?",
             [("bad", "not yet: %s left" % ui.plural(steps, "thing")) if steps
              else ("good", "nothing left to do")])
    print_setup(env)
    return 1 if print_todo(findings, env, config["browser"]) else 0


def restore_rows(items, domain):
    return [(i["name"], actions.restore_command(i, domain)) for i in items]


def cmd_restore(system, store, args):
    if not args.dry_run:
        store.lock()
    session = store.load()
    if not session:
        ui.headline("good", "nothing to restore", "no active session")
        return 0
    items = unrestored(session)
    count = sum(i["kind"] != "companion" for i in items)
    ui.title("Restore your normal setup", [("info", "%d to bring back" % count)])
    if args.dry_run:
        ui.block("info", "will run", "", restore_rows(items, system.domain), wrap=False)
        ui.footer("Dry run: nothing was changed.")
        return 0
    ui.headline("info", "restoring")
    progress = ui.Progress("restored")
    try:
        done = actions.restore(system, store, session, items, progress.step, progress.waiting)
    finally:
        progress.clear()
    if done:
        session["phase"] = "restored"
        dest = store.archive(session)
        ui.headline("good", "everything is back", "%d of %d" % (progress.count, count))
        ui.footer("Record: " + dest)
        return 0
    ui.block("bad", "restoration is incomplete", "run 'oa restore' again, or run these yourself",
             restore_rows(unrestored(session), system.domain), wrap=False)
    return 1


STATES = {"stopping": "was being closed", "stopped": "closed", "restoring": "was being restored",
          "refused": "stayed open when asked to quit", "failed": "could not be restored"}


def cmd_status(system, store, args):
    session = store.load()
    if not session:
        ui.headline("good", "no active session", "nothing to restore")
        return 0
    items = unrestored(session)
    style, text = {
        "preparing": ("warn", "preparation was interrupted, or is running now"),
        "restoring": ("bad", "restoration is incomplete"),
    }.get(session["phase"], ("info", "session active"))
    ui.title("Assessment session from %s" % time.strftime(
        "%d %b %Y %H:%M", time.localtime(session["created"])), [(style, text)])
    ui.block("info", "to restore", "", [
        (i["name"], i["error"] if i["state"] == "refused" and i.get("error") else
         STATES[i["state"]] + (": " + i["error"] if i.get("error") else ""))
        for i in items if i["kind"] != "companion" or i.get("error")])
    boot = system.boot_time()
    if boot and abs(boot - session["boot_time"]) > 60:
        ui.headline("warn", "restarted since", "login items may already be running again")
    print("\n%s  bring everything back" % ui.color("32;1", "oa restore"))
    if session["phase"] == "preparing":
        print("%s  carry on closing" % ui.color("33;1", "oa prepare"))
    ui.footer("State file: " + store.path)
    return 0


COMMANDS = [
    ("oa", "what's running that could matter (same as 'oa audit')"),
    ("oa prepare", "show a plan, ask, then close things"),
    ("oa verify", "is this Mac ready? exits 1 if not"),
    ("oa restore", "bring back what 'oa prepare' closed"),
    ("oa status", "is a session active or incomplete?"),
]


def print_help():
    ui.logo()
    ui.title("Prepare this Mac for an online assessment, then restore it")
    ui.block("info", "commands", "", [(n, t, "", "36;1") for n, t in COMMANDS])
    ui.block("info", "useful options", "", [
        ("--dry-run", "prepare, restore: show what would happen"),
        ("--details", "prepare: show the exact commands"),
        ("--only NAME", "prepare: close only this"),
        ("--keep NAME", "audit, prepare, verify: leave this running"),
        ("--browser NAME", "audit, prepare, verify: the one you'll use; others are closed"),
        ("--all, --json", "audit: more detail, or machine-readable"),
    ])
    ui.footer("'oa COMMAND --help' lists every option. Configuration: %s" % config_path())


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
    prep.add_argument("--details", action="store_true",
                      help="also show the exact close and restore commands")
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
    if argv and argv[0] in ("-h", "--help", "help"):
        print_help()
        return 0
    args = build_parser().parse_args(argv or ["audit"])
    store = store or Store()
    try:
        return args.func(system or System(), store, args)
    except (OAError, OSError) as e:
        ui.error(str(e))
        return 2
    except (KeyboardInterrupt, EOFError):
        print(file=sys.stderr)
        ui.error("interrupted; 'oa status' shows what was recorded")
        return 130
    finally:
        store.unlock()
