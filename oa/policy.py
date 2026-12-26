"""Turns a snapshot of the machine into decisions. Pure functions, no side effects.

Nothing here contains a PID or a full service label: programs are recognised by
name and their current PID/label/plist is discovered on every run.
"""
import os
from fnmatch import fnmatch

# Third-party programs that automate the desktop. Matched on the executable name
# because labels change (yabai has already moved from com.koekeishiya to com.asmvik).
STOP_PROGRAMS = {
    "yabai": "window manager", "skhd": "global hotkeys",
    "sketchybar": "menu bar replacement", "borders": "window overlay",
}

# Orphans (parent PID 1) started by a service's own config. Stopped only together
# with their owner, and brought back by the owner when it starts again.
COMPANIONS = [
    ("yabai", "/borders/bordersrc", "window borders"),
    ("sketchybar", "/sketchybar/helpers/event_providers/cpu_load/", "cpu_load provider"),
    ("sketchybar", "/sketchybar/helpers/event_providers/network_load/", "network_load provider"),
    ("sketchybar", "/sketchybar/helpers/media_provider/media_provider.sh", "media provider"),
]

AI = {"claude", "codex", "opencode", "gemini", "aider", "goose", "amp", "crush", "copilot",
      "cursor-agent", "copilot-language-server", "ollama", "llama-server", "tabby",
      "chrome-devtools-mcp"}
EDITORS = {"nvim", "vim", "vi", "emacs", "hx", "helix", "nano", "micro", "kak"}
REMOTE = {"parsecd", "sunshine", "remoting_me2me_host", "teamviewerd", "teamviewer_service",
          "anydesk", "rustdesk", "ngrok", "cloudflared", "screensharingd", "tmate"}
# Why a known app matters during an assessment; others get a generic reason.
RISKS = {
    "org.p0deje.Maccy": "keeps clipboard history",
    "com.wiheads.paste": "keeps clipboard history",
    "com.ameba.TRex": "copies text from the screen (OCR)",
    "org.hammerspoon.Hammerspoon": "automates the desktop",
    "com.superultra.Homerow": "controls the screen from the keyboard",
    "pro.betterdisplay.BetterDisplay": "can create virtual displays",
    "com.lujjjh.LinearMouse": "modifies mouse input",
}
AI_APPS = ["com.openai.*", "com.anthropic.*", "com.electron.ollama", "ai.perplexity.*"]
REMOTE_APPS = ["tv.parsec.*", "com.teamviewer.*", "com.philandro.anydesk", "com.carriez.rustdesk",
               "us.zoom.xos", "com.hnc.Discord", "com.moonlight-stream.*"]
INTERPRETERS = {"node", "bun", "deno", "python", "python3", "npm", "npx", "ruby"}

BROWSERS = {"com.apple.Safari", "com.google.Chrome", "org.mozilla.firefox",
            "app.zen-browser.zen", "company.thebrowser.Browser", "company.thebrowser.dia",
            "com.brave.Browser", "com.microsoft.edgemac", "com.operasoftware.Opera",
            "com.vivaldi.Vivaldi", "org.chromium.Chromium", "com.openai.atlas"}
TERMINALS = {"com.mitchellh.ghostty", "com.googlecode.iterm2", "com.apple.Terminal",
             "net.kovidgoyal.kitty", "com.github.wez.wezterm", "org.alacritty",
             "dev.warp.Warp-Stable"}

# Never stopped, whatever the configuration says: input drivers and security tools.
PROTECTED = ["org.pqrs.*", "at.obdev.*", "com.objective-see.*", "com.malwarebytes.*",
             "com.crowdstrike.*", "com.sentinelone.*", "com.jamf.*", "com.jamfsoftware.*"]


class Finding:
    """group: stop | manual | exception | browser | note
    level: serious | close | check | fine, how much it matters for an assessment"""

    def __init__(self, group, name, why, level=None, brief=None, info=None, **item):
        self.group, self.name, self.why = group, name, why
        self.level = level or {"stop": "close", "note": "fine"}.get(group, "check")
        self.brief = brief or why
        self.info = info or {}  # kind: agent | ai | remote | editor | terminal, place, unsaved
        self.item = dict(item, name=name) if group == "stop" else None


def matches(patterns, *names):
    names = [n.lower() for n in names if n]
    return any(fnmatch(n, p.lower()) for p in patterns for n in names)


def program(proc):
    """Logical program name; looks through interpreters at the script they run."""
    words = proc.args.split()
    base = os.path.basename(proc.comm).lstrip("-").lower()
    first = base.split(" ")[0]
    if first in INTERPRETERS or first.startswith("python3."):
        for w in words[1:4]:
            name = os.path.basename(w).lower().split("@")[0]
            name = os.path.splitext(name)[0] if name.endswith((".js", ".py", ".mjs")) else name
            if name in AI or name in REMOTE:
                return name
    return base


def ancestors(procs, pid):
    chain = []
    while pid in procs and pid > 1 and pid not in chain:
        chain.append(pid)
        pid = procs[pid].ppid
    return chain


def outer_app(path):
    """/Applications/A.app/Contents/B.app -> /Applications/A.app"""
    head, sep, _ = path.partition(".app/")
    return head + ".app" if sep else path


def snapshot(system):
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(5) as ex:
        jobs = {n: ex.submit(getattr(system, n))
                for n in ("procs", "apps", "services", "tmux", "environment")}
        return {n: j.result() for n, j in jobs.items()}


def analyse(system, snap, config):
    procs, apps, services = snap["procs"], snap["apps"], snap["services"]
    sessions, clients, panes = snap["tmux"]
    keep, extra = config["keep"], config["quit"]
    found = []

    mine = set(ancestors(procs, system.me))
    # Inside tmux the terminal is not our ancestor: reach it through tmux's clients.
    hosts = set(mine)
    for c in clients:
        hosts.update(ancestors(procs, c))

    def where(p):
        return " in tmux %s" % panes[p.tty] if p.tty in panes else ""

    # ---- applications
    running = {a["path"] for a in apps}
    app_pids = set()
    for a in apps:
        path, bundle, name = a["path"], a["bundle"], a["name"]
        if not path.endswith(".app") or not bundle or matches(PROTECTED, bundle):
            continue
        apple = bundle.startswith("com.apple.")
        outer = outer_app(path)
        if (apple and a["policy"] != 0) or bundle == "com.apple.finder":
            continue
        if outer != path and outer in running:
            continue  # helper of an app that is itself listed
        if bundle in TERMINALS:
            if a["pid"] in hosts:
                found.append(Finding("exception", name, "terminal hosting this command; "
                                     "quit it yourself last",
                                     brief="this terminal; quit it last",
                                     info={"kind": "terminal"}))
            else:
                found.append(Finding("manual", name, "terminal; may hold running work, "
                                     "check and quit it yourself",
                                     brief="another terminal; may hold running work",
                                     info={"kind": "other terminal"}))
            continue
        if matches(keep, name, bundle):
            found.append(Finding("note", name, "kept by your configuration"))
            continue
        why = "running application" if a["policy"] == 0 else "menu bar / background app"
        if bundle in BROWSERS:
            chosen = config["browser"]
            if not chosen or matches([chosen], name, bundle):
                found.append(Finding("browser", name, "assessment browser" if chosen
                                     else "left open; choose one with --browser",
                                     brief="close unrelated tabs, turn off AI extensions"))
                continue
            why = "browser not used for the assessment"
        wanted = matches(extra, name, bundle)
        if (outer != path or a["policy"] == 2) and not wanted:
            if a["policy"] != 2:
                found.append(Finding("note", name, "background part of %s; not stopped because "
                                     "macOS or its parent app manages it"
                                     % os.path.basename(outer)))
            continue
        app_pids.add(a["pid"])
        serious = ("AI app" if matches(AI_APPS, bundle) else
                   "remote access or screen sharing" if matches(REMOTE_APPS, bundle) else "")
        found.append(Finding("stop", name, why, level="serious" if serious else "close",
                             brief=serious or RISKS.get(bundle, why), key="app:" + path, kind="app", path=path,
                             bundle=bundle, pid=a["pid"]))

    # ---- launchd services
    stopping = set()
    for label, pid in sorted(services.items()):
        p = procs.get(pid)
        if p is None or matches(PROTECTED, label) or p.comm.startswith(("/System/", "/usr/libexec/")):
            continue
        prog = os.path.basename(p.comm)
        if matches(keep, label, prog):
            found.append(Finding("note", prog, "kept by your configuration (%s)" % label))
            continue
        wanted = matches(config["stop_services"], label, prog)
        if prog not in STOP_PROGRAMS and not wanted:
            if ".app/" not in p.comm:
                found.append(Finding("note", label, "background service, harmless by default; "
                                     "add to stop_services to stop it"))
            continue
        plist = system.service_plist(label)
        if not plist or not system.exists(plist):
            found.append(Finding("manual", label, "service without a plist on disk; it could "
                                 "not be restored, so it is not stopped"))
            continue
        stopping.add(prog)
        found.append(Finding("stop", prog, STOP_PROGRAMS.get(prog, "configured service"),
                             key="service:" + label, kind="service", label=label,
                             plist=plist, pid=pid))

    # ---- orphaned companions of those services
    for p in procs.values():
        if p.ppid != 1 or p.uid != system.uid:
            continue
        for owner, needle, title in COMPANIONS:
            if needle in p.args and owner in stopping and not matches(keep, title):
                found.append(Finding("stop", title, "started by %s" % owner,
                                     key="companion:" + p.args, kind="companion", owner=owner,
                                     args=p.args, pid=p.pid, started=p.started))

    # ---- command-line programs: only ever reported
    children = {}
    for p in procs.values():
        children.setdefault(p.ppid, []).append(p.pid)

    def tree(pid):
        out, todo = [], [pid]
        while todo:
            x = todo.pop()
            out.append(x)
            todo.extend(children.get(x, []))
        return out

    editors = []
    for names, kind in ((AI, "ai"), (EDITORS, "editor"), (REMOTE, "remote")):
        hits = {p.pid: p for p in procs.values() if program(p) in names
                and (p.uid == system.uid or kind == "remote")
                # Apple ships an unrelated 'parsecd' (Siri suggestions)
                and (not p.comm.startswith("/System/") or program(p) == "screensharingd")}
        for pid, p in sorted(hits.items()):
            line = ancestors(procs, pid)
            if any(x in hits for x in line[1:]) or any(x in app_pids for x in line):
                continue
            name = program(p)
            if matches(keep, name):
                found.append(Finding("note", name, "kept by your configuration"))
            elif kind == "ai" and pid in mine:
                found.append(Finding("exception", name, "AI agent running this command "
                                     "(pid %d%s); exit it before the assessment" % (pid, where(p)),
                                     level="serious", brief="AI agent running this check%s"
                                     % where(p), info={"kind": "agent", "place": where(p)}))
            elif kind == "ai":
                found.append(Finding("manual", name, "AI tool (pid %d%s); exit it yourself, its "
                                     "session cannot be restored" % (pid, where(p)),
                                     level="serious", brief="AI tool%s" % where(p),
                                     info={"kind": "ai", "place": where(p)}))
            elif kind == "remote":
                found.append(Finding("manual", name, "remote access / tunnel (pid %d); stop it "
                                     "from its own app or settings" % pid,
                                     level="serious", brief="remote access or tunnel",
                                     info={"kind": "remote"}))
            else:
                editors.append((p, tree(pid)))
    unsaved = system.nvim_unsaved({x for _, t in editors for x in t}) if editors else {}
    for p, t in editors:
        counts = [unsaved[x] for x in t if x in unsaved]
        state = ("unsaved state unknown" if not counts else
                 "%d unsaved buffer(s)" % sum(counts) if sum(counts) else "nothing unsaved")
        place = where(p) or (" detached from any terminal" if p.tty == "??" else "")
        found.append(Finding("manual", program(p), "editor (pid %d%s), %s; save and close it "
                             "yourself" % (p.pid, place, state),
                             brief="editor%s, %s" % (place, state),
                             info={"kind": "editor", "place": place,
                                   "unsaved": sum(counts) if counts else None}))
    if sessions:
        found.append(Finding("note", "tmux", "%d session(s), never touched; they survive "
                             "closing the terminal" % sessions))

    # ---- audio defaults routed through a virtual device
    env = snap["environment"]
    for way, dev in sorted(env["audio"].items()):
        if dev["transport"] != "virtual":
            continue
        builtin = [d["name"] for d in env["audio_devices"]
                   if d["transport"] == "builtin" and d[way]]
        if builtin and system.can_switch_audio():
            found.append(Finding("stop", "audio %s" % way, "%s is virtual; switch to %s"
                                 % (dev["name"], builtin[0]), key="audio:" + way, kind="audio",
                                 direction=way, original=dev["name"], target=builtin[0]))
        else:
            found.append(Finding("manual", "audio %s" % way, "%s is a virtual device; choose a "
                                 "real one in System Settings > Sound" % dev["name"]))
    return found


def environment_warnings(env):
    w = []
    if len(env["displays"]) > 1:
        w.append("%d displays connected; many assessments allow only one" % len(env["displays"]))
    if any(d["mirrored"] for d in env["displays"]):
        w.append("display mirroring is on")
    if not env["displays"]:
        w.append("display information unavailable")
    for way in ("input", "output"):
        if way not in env["audio"]:
            w.append("no default audio %s device" % way)
    if not env["interfaces"]:
        w.append("no active network interface")
    if env["vpn"] or env["route"].startswith(("utun", "ipsec", "ppp")):
        w.append("VPN active: %s" % (", ".join(env["vpn"]) or env["route"]))
    if env["proxies"]:
        w.append("system proxy enabled: %s" % ", ".join(env["proxies"]))
    if env["on_battery"]:
        w.append("on battery power (%s%%); plug in the charger" % env["battery"])
    return w
