"""Executes a plan and undoes it. Every item goes planned -> stopping -> stopped
-> restoring -> restored, and each step is on disk before it is attempted."""
import shlex

POLL = 0.25
SERVICE_TIMEOUT = 130  # databases may take up to two minutes to shut down cleanly
START_TIMEOUT = 20


def stop_command(i, domain):
    if i["kind"] == "app":
        return "ask %s to quit (same as Cmd-Q)" % i["path"]
    if i["kind"] == "service":
        return "launchctl bootout %s/%s" % (domain, i["label"])
    if i["kind"] == "audio":
        return "SwitchAudioSource -t %s -s %s" % (i["direction"], shlex.quote(i["target"]))
    return "SIGTERM %s (pid %d)" % (i["args"], i["pid"])


def restore_command(i, domain):
    if i["kind"] == "app":
        return "open -g %s" % shlex.quote(i["path"])
    if i["kind"] == "service":
        return "launchctl bootstrap %s %s" % (domain, shlex.quote(i["plist"]))
    if i["kind"] == "audio":
        return "SwitchAudioSource -t %s -s %s" % (i["direction"], shlex.quote(i["original"]))
    return "started again by %s" % i["owner"]


def wait(system, seconds, done):
    waited = 0.0
    while True:
        if done():
            return True
        if waited >= seconds:
            return False
        system.sleep(POLL)
        waited += POLL


def merge(session, targets):
    """Add targets to a (possibly pre-existing) session without losing history."""
    known = {i["key"]: i for i in session["items"]}
    batch = []
    for t in targets:
        if t["key"] in known:
            item = known[t["key"]]
            original = item.get("original")
            item.update(t)
            if original and item["state"] in ("stopping", "stopped", "refused",
                                              "restoring", "failed"):
                item["original"] = original
            item.pop("error", None)
        else:
            item = dict(t)
            session["items"].append(item)
        item["state"] = "planned"
        batch.append(item)
    return batch


def stop_companion(system, i):
    """SIGTERM one recorded orphan and its children, if it is still that process."""
    procs = system.procs()
    p = procs.get(i["pid"])
    if not p or p.started != i["started"] or p.args != i["args"]:
        return True
    pids = [i["pid"]]
    for pid in pids:
        pids.extend(c.pid for c in procs.values() if c.ppid == pid)
    for pid in pids:
        system.terminate(pid)
    return wait(system, 5, lambda: not any(system.alive(x) for x in pids))


def prepare(system, store, session, targets, timeout, say, progress=lambda *a: None):
    session["phase"] = "preparing"
    # Items re-stopped in a running session must never look untouched on disk, so
    # merging and marking happen in memory and reach the disk in one write.
    batch = merge(session, targets)
    for i in batch:
        i["state"] = "stopping"
    store.save(session)

    def finish(i, state, error=""):
        i["state"] = state
        if error:
            i["error"] = error
        store.save(session)
        say(i, state, error)

    apps = [i for i in batch if i["kind"] == "app"]
    if apps:
        sent = system.quit_apps([{"pid": i["pid"], "path": i["path"]} for i in apps])
        waiting = list(apps)

        def poll():
            for i in list(waiting):
                if not system.alive(i["pid"]):
                    waiting.remove(i)
                    finish(i, "stopped")
            if waiting:
                progress([i["name"] for i in waiting], "it may be asking you to save")
            return not waiting
        wait(system, timeout, poll)
        for i in waiting:
            finish(i, "refused", "still open, probably waiting for you (unsaved work?)"
                   if sent.get(i["pid"]) else "did not accept the quit request")

    for i in [x for x in batch if x["kind"] == "service"]:
        progress([i["name"]])
        error = system.bootout(i["label"])
        gone = not error and wait(system, SERVICE_TIMEOUT, lambda: (
            not system.service_state(i["label"])[0] and not system.alive(i["pid"])))
        finish(i, "stopped" if gone else "refused",
               "" if gone else error or "service is still shutting down")

    for i in [x for x in batch if x["kind"] == "companion"]:
        gone = stop_companion(system, i)
        finish(i, "stopped" if gone else "refused", "" if gone else "ignored SIGTERM")

    for i in [x for x in batch if x["kind"] == "audio"]:
        error = system.set_audio(i["direction"], i["target"])
        finish(i, "refused" if error else "stopped", error)

    session["phase"] = "prepared"
    store.save(session)


def restore(system, store, session, items, say, progress=lambda *a: None):
    """Bring items back. Returns True when nothing is left to restore."""
    session["phase"] = "restoring"
    for i in items:
        i["state"] = "restoring"
        i.pop("error", None)
    store.save(session)

    def finish(i, error="", note=""):
        i["state"] = "failed" if error else "restored"
        if error:
            i["error"] = error
        store.save(session)
        say(i, i["state"], error or note)

    def kind(k):
        return [i for i in items if i["kind"] == k]

    for i in kind("audio"):
        finish(i, system.set_audio(i["direction"], i["original"]))

    for i in kind("service"):
        if system.service_state(i["label"])[1]:
            finish(i, note="already running")
        elif not system.exists(i["plist"]):
            finish(i, "%s no longer exists" % i["plist"])
        else:
            # An interrupted prepare can leave the old helpers behind; the service
            # is about to start new ones.
            for c in kind("companion"):
                if c["owner"] == i["name"]:
                    stop_companion(system, c)
            progress([i["name"]])
            error = system.bootstrap(i["label"], i["plist"])
            if not error and not wait(system, START_TIMEOUT,
                                      lambda: system.service_state(i["label"])[1]):
                error = "loaded but did not start"
            finish(i, error)

    companions = kind("companion")
    if companions:
        def back():
            live = {p.args for p in system.procs().values()}
            return all(i["args"] in live for i in companions)
        progress(sorted({i["owner"] for i in companions}), "starting its helpers")
        wait(system, 10, back)
        live = {p.args for p in system.procs().values()}
        for i in companions:
            finish(i, "" if i["args"] in live else "%s did not start it again; restart %s"
                   % (i["owner"], i["owner"]))

    apps = kind("app")
    if apps:
        running = {a["path"] for a in system.apps()}
        waiting = []
        for i in apps:
            if i["path"] in running:
                finish(i, note="already running")
                continue
            error = system.open_app(i["path"], i["bundle"])
            if error:
                finish(i, error)
            else:
                waiting.append(i)

        def started():
            live = system.apps()
            paths, bundles = {a["path"] for a in live}, {a["bundle"] for a in live}
            for i in list(waiting):
                if i["path"] in paths or i["bundle"] in bundles:
                    waiting.remove(i)
                    finish(i)
            if waiting:
                progress([i["name"] for i in waiting])
            return not waiting
        if waiting:
            wait(system, START_TIMEOUT, started)
        for i in waiting:
            finish(i, "launched but not running after %ds" % START_TIMEOUT)
    return not any(i["state"] == "failed" for i in items)
