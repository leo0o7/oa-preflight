"""Everything that touches macOS. Reads are cheap and side-effect free; the few
mutating methods are grouped at the bottom."""
import glob
import json
import os
import re
import shutil
import signal
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor

LIST_APPS = """
ObjC.import('AppKit');
function run() {
  const a = $.NSWorkspace.sharedWorkspace.runningApplications, out = [];
  for (let i = 0; i < a.count; i++) {
    const x = a.objectAtIndex(i);
    out.push({pid: x.processIdentifier, name: ObjC.unwrap(x.localizedName) || '',
      bundle: ObjC.unwrap(x.bundleIdentifier) || '',
      path: x.bundleURL.isNil() ? '' : ObjC.unwrap(x.bundleURL.path),
      policy: Number(x.activationPolicy)});
  }
  return JSON.stringify(out);
}"""

# Same request as Cmd-Q: the app may show a save dialog or refuse. The path is
# re-checked so that a recycled PID can never hit a different application.
QUIT_APPS = """
ObjC.import('AppKit');
function run(argv) {
  const out = {};
  for (const t of JSON.parse(argv[0])) {
    const x = $.NSRunningApplication.runningApplicationWithProcessIdentifier(t.pid);
    if (x.isNil() || x.bundleURL.isNil() || ObjC.unwrap(x.bundleURL.path) !== t.path)
      out[t.pid] = false;
    else out[t.pid] = Boolean(x.terminate);
  }
  return JSON.stringify(out);
}"""


class OAError(Exception):
    pass


class Proc:
    def __init__(self, pid, ppid, uid, tty, started, comm, args=""):
        self.pid, self.ppid, self.uid, self.tty = pid, ppid, uid, tty
        self.started, self.comm, self.args = started, comm, args or comm


def run(cmd, timeout=10):
    env = dict(os.environ, LC_ALL="C")
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           stdin=subprocess.DEVNULL, timeout=timeout, env=env)
    except FileNotFoundError:
        return 127, "", "%s: not found" % cmd[0]
    except subprocess.TimeoutExpired:
        return 124, "", "%s: timed out after %ss" % (cmd[0], timeout)
    return (p.returncode, p.stdout.decode("utf-8", "replace"),
            p.stderr.decode("utf-8", "replace").strip())


class System:
    def __init__(self):
        self.uid = os.getuid()
        self.domain = "gui/%d" % self.uid
        self.me = os.getpid()

    # ---- reads -----------------------------------------------------------

    def procs(self):
        with ThreadPoolExecutor(2) as ex:
            a = ex.submit(run, ["/bin/ps", "-axww", "-o",
                                "pid=,ppid=,uid=,tty=,lstart=,comm="])
            b = ex.submit(run, ["/bin/ps", "-axww", "-o", "pid=,args="])
        rc, out, err = a.result()
        if rc:
            raise OAError("cannot list processes: %s" % err)
        args = {}
        for line in b.result()[1].splitlines():
            pid, _, rest = line.strip().partition(" ")
            if pid.isdigit():
                args[int(pid)] = rest.strip()
        procs = {}
        for line in out.splitlines():
            f = line.split(None, 9)
            if len(f) == 10:
                pid = int(f[0])
                procs[pid] = Proc(pid, int(f[1]), int(f[2]), f[3],
                                  " ".join(f[4:9]), f[9], args.get(pid, ""))
        return procs

    def apps(self):
        rc, out, err = run(["/usr/bin/osascript", "-l", "JavaScript", "-e", LIST_APPS])
        if rc:
            raise OAError("cannot list applications: %s" % err)
        return json.loads(out)

    def services(self):
        """Loaded, running, third-party services: {label: pid}."""
        rc, out, err = run(["/bin/launchctl", "list"])
        if rc:
            raise OAError("cannot list launchd services: %s" % err)
        found = {}
        for line in out.splitlines()[1:]:
            f = line.split("\t")
            if len(f) == 3 and f[0].isdigit() and not f[2].startswith(
                    ("com.apple.", "application.")):
                found[f[2]] = int(f[0])
        return found

    def service_plist(self, label):
        """Path of the plist a loaded service came from, or '' if it has none."""
        _, out, _ = run(["/bin/launchctl", "print", "%s/%s" % (self.domain, label)])
        m = re.search(r"^\tpath = (/.*)$", out, re.M)
        return m.group(1) if m else ""

    def service_state(self, label):
        """(loaded, pid or None)"""
        rc, out, _ = run(["/bin/launchctl", "print", "%s/%s" % (self.domain, label)])
        if rc:
            return False, None
        m = re.search(r"^\tpid = (\d+)$", out, re.M)
        return True, int(m.group(1)) if m else None

    def tmux(self):
        """(session count, client pids, {tty: 'session:window.pane'})"""
        if not shutil.which("tmux"):
            return 0, [], {}
        rc, out, _ = run(["tmux", "list-panes", "-a", "-F",
                          "#{pane_tty}\t#{session_name}:#{window_index}.#{pane_index}"], 3)
        if rc:
            return 0, [], {}
        panes = dict(l.split("\t", 1) for l in out.splitlines() if "\t" in l)
        _, out, _ = run(["tmux", "list-clients", "-F", "#{client_pid}"], 3)
        clients = [int(x) for x in out.split() if x.isdigit()]
        sessions = {v.rsplit(":", 1)[0] for v in panes.values()}
        return len(sessions), clients, {k.replace("/dev/", ""): v for k, v in panes.items()}

    def nvim_unsaved(self, pids):
        """{pid: modified buffer count}; pids whose socket does not answer are absent."""
        socks = {}
        for path in glob.glob(os.path.join(os.environ.get("TMPDIR", "/tmp"),
                                           "nvim.*", "*", "nvim.*.0")):
            m = re.search(r"nvim\.(\d+)\.0$", path)
            if m and int(m.group(1)) in pids:
                socks[int(m.group(1))] = path
        if not socks or not shutil.which("nvim"):
            return {}

        def ask(path):
            return run(["nvim", "--clean", "--headless", "--server", path, "--remote-expr",
                        "len(filter(getbufinfo(), 'v:val.changed'))"], 1.5)
        with ThreadPoolExecutor(8) as ex:
            answers = dict(zip(socks, ex.map(ask, socks.values())))
        result = {}
        for pid, (rc, out, err) in answers.items():
            text = (out or err).strip()
            if rc == 0 and text.isdigit():
                result[pid] = int(text)
        return result

    def environment(self):
        jobs = {
            "sp": ["/usr/sbin/system_profiler", "-json", "SPDisplaysDataType", "SPAudioDataType"],
            "nwi": ["/usr/sbin/scutil", "--nwi"],
            "proxy": ["/usr/sbin/scutil", "--proxy"],
            "vpn": ["/usr/sbin/scutil", "--nc", "list"],
            "route": ["/sbin/route", "-n", "get", "default"],
            "power": ["/usr/bin/pmset", "-g", "batt"],
        }
        with ThreadPoolExecutor(len(jobs)) as ex:
            res = dict(zip(jobs, ex.map(run, jobs.values())))
        return parse_environment({k: v[1] for k, v in res.items()})

    def boot_time(self):
        m = re.search(r"sec = (\d+)", run(["/usr/sbin/sysctl", "-n", "kern.boottime"])[1])
        return int(m.group(1)) if m else 0

    def alive(self, pid):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            pass
        return True

    def exists(self, path):
        return bool(path) and os.path.exists(path)

    def sleep(self, seconds):
        time.sleep(seconds)

    def can_switch_audio(self):
        return bool(shutil.which("SwitchAudioSource"))

    # ---- changes ---------------------------------------------------------

    def quit_apps(self, targets):
        """Ask apps to quit. targets: [{pid, path}] -> {pid: request delivered}"""
        rc, out, err = run(["/usr/bin/osascript", "-l", "JavaScript", "-e", QUIT_APPS,
                            json.dumps(targets)], 30)
        if rc:
            raise OAError("quit request failed: %s" % err)
        return {int(k): v for k, v in json.loads(out).items()}

    def open_app(self, path, bundle):
        cmd = ["/usr/bin/open", "-g", path]
        if not self.exists(path):
            cmd = ["/usr/bin/open", "-g", "-b", bundle]
        rc, _, err = run(cmd, 30)
        return "" if rc == 0 else err or "open exited with %d" % rc

    def bootout(self, label):
        rc, _, err = run(["/bin/launchctl", "bootout", "%s/%s" % (self.domain, label)], 130)
        return "" if rc in (0, 3, 36) else err  # 3: not loaded, 36: still in progress

    def bootstrap(self, label, plist):
        rc, _, err = run(["/bin/launchctl", "bootstrap", self.domain, plist], 30)
        loaded, pid = self.service_state(label)
        if loaded and not pid:
            run(["/bin/launchctl", "kickstart", "%s/%s" % (self.domain, label)], 30)
        return "" if loaded else err or "launchctl exited with %d" % rc

    def terminate(self, pid):
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass

    def set_audio(self, direction, name):
        rc, out, err = run(["SwitchAudioSource", "-t", direction, "-s", name])
        return "" if rc == 0 else err or out.strip()


def parse_environment(raw):
    env = {"displays": [], "audio": {}, "audio_devices": [], "vpn": [], "proxies": []}
    try:
        sp = json.loads(raw.get("sp") or "{}")
    except ValueError:
        sp = {}
    for gpu in sp.get("SPDisplaysDataType", []):
        for d in gpu.get("spdisplays_ndrvs", []):
            env["displays"].append({
                "name": d.get("_name", "?"),
                "resolution": d.get("_spdisplays_resolution", "?"),
                "internal": d.get("spdisplays_connection_type") == "spdisplays_internal",
                "mirrored": d.get("spdisplays_mirror") == "spdisplays_on"})
    for group in sp.get("SPAudioDataType", []):
        for d in group.get("_items", []):
            dev = {"name": d.get("_name", "?"),
                   "transport": d.get("coreaudio_device_transport", "").rsplit("_", 1)[-1],
                   "input": "coreaudio_device_input" in d,
                   "output": "coreaudio_device_output" in d}
            env["audio_devices"].append(dev)
            for way in ("input", "output"):
                if d.get("coreaudio_default_audio_%s_device" % way) == "spaudio_yes":
                    env["audio"][way] = dev
    m = re.search(r"^Network interfaces: (.+)$", raw.get("nwi", ""), re.M)
    env["interfaces"] = m.group(1).split() if m else []
    m = re.search(r"interface: (\S+)", raw.get("route", ""))
    env["route"] = m.group(1) if m else ""
    for line in raw.get("vpn", "").splitlines():
        if "(Connected)" in line:
            m = re.search(r'"([^"]+)', line)
            env["vpn"].append(m.group(1).strip() if m else line.strip())
    env["proxies"] = re.findall(r"^\s*(\w+)Enable : 1$", raw.get("proxy", ""), re.M)
    power = raw.get("power", "")
    m = re.search(r"(\d+)%", power)
    env["battery"] = int(m.group(1)) if m else None
    env["on_battery"] = "Battery Power" in power
    return env
