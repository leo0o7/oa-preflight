"""An in-memory Mac: apps, services and orphans that react to oa's actions."""
import copy

from oa.system import Proc

ENV = {"displays": [{"name": "LCD", "resolution": "x", "internal": True, "mirrored": False}],
       "audio": {"input": {"name": "Mic", "transport": "builtin"},
                 "output": {"name": "Spk", "transport": "builtin"}},
       "audio_devices": [{"name": "Mic", "transport": "builtin", "input": True, "output": False},
                         {"name": "Spk", "transport": "builtin", "input": False, "output": True},
                         {"name": "BlackHole", "transport": "virtual", "input": True, "output": True}],
       "vpn": [], "proxies": [], "interfaces": ["en0"], "route": "en0",
       "battery": 90, "on_battery": False}


class Crash(BaseException):
    pass


class FakeSystem:
    uid, domain, me = 501, "gui/501", 10

    def __init__(self):
        self.table, self.applist, self.loaded = {}, [], {}
        self.plists, self.env = {}, copy.deepcopy(ENV)
        self.refuse, self.wont_open, self.crash_on = set(), set(), None
        self.log, self.next, self.clients, self.panes = [], 1000, [], {}
        self.unsaved = {}
        self.proc(1, 0, "/sbin/launchd", uid=0)
        self.proc(9, 1, "/opt/homebrew/bin/tmux")
        self.proc(8, 9, "-zsh")
        self.proc(self.me, 8, "/usr/bin/python3", "/usr/bin/python3 oa")

    def proc(self, pid, ppid, comm, args="", uid=501, tty="??"):
        self.table[pid] = Proc(pid, ppid, uid, tty, "t%d" % pid, comm, args)
        return pid

    def spawn(self, ppid, comm, args=""):
        self.next += 1
        return self.proc(self.next, ppid, comm, args)

    def app(self, name, bundle=None, policy=1, path=None):
        path = path or "/Applications/%s.app" % name
        pid = self.spawn(1, path + "/Contents/MacOS/" + name)
        self.applist.append({"pid": pid, "name": name, "path": path, "policy": policy,
                             "bundle": bundle or "com.example." + name})
        return pid

    def service(self, label, program, orphans=()):
        self.plists[label] = ("/plists/%s.plist" % label, program, orphans)
        self.start(label)

    def start(self, label):
        _, program, orphans = self.plists[label]
        self.loaded[label] = self.spawn(1, program)
        for args in orphans:
            self.spawn(1, args.split()[0], args)

    def act(self, *what):
        self.log.append(what)
        if self.crash_on and self.crash_on in what:
            raise Crash()

    # reads
    def procs(self): return dict(self.table)
    def apps(self): return [dict(a) for a in self.applist]
    def services(self): return dict(self.loaded)
    def service_plist(self, label): return self.plists[label][0]
    def service_state(self, label): return label in self.loaded, self.loaded.get(label)
    def tmux(self): return 1, self.clients, self.panes
    def nvim_unsaved(self, pids): return {k: v for k, v in self.unsaved.items() if k in pids}
    def environment(self): return self.env
    def boot_time(self): return 1
    def alive(self, pid): return pid in self.table
    def exists(self, path): return bool(path) and path not in self.wont_open
    def sleep(self, s): pass
    def can_switch_audio(self): return True

    # changes
    def quit_apps(self, targets):
        for t in targets:
            self.act("quit", t["path"])
            if t["path"] not in self.refuse:
                self.table.pop(t["pid"])
                self.applist = [a for a in self.applist if a["pid"] != t["pid"]]
        return {t["pid"]: True for t in targets}

    def open_app(self, path, bundle):
        self.act("open", path)
        if path in self.wont_open:
            return "cannot open"
        self.app(path.split("/")[-1][:-4], bundle, path=path)
        return ""

    def bootout(self, label):
        self.act("bootout", label)
        self.table.pop(self.loaded.pop(label), None)
        return ""

    def bootstrap(self, label, plist):
        self.act("bootstrap", label)
        self.start(label)
        return ""

    def terminate(self, pid):
        self.act("term", self.table[pid].args)
        self.table.pop(pid)

    def set_audio(self, way, name):
        self.act("audio", way, name)
        self.env["audio"][way] = next(d for d in self.env["audio_devices"] if d["name"] == name)
        return ""
