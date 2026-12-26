"""Durable session state. The file is written before every change to the machine,
so whatever happens next, `oa restore` knows what may have been stopped."""
import fcntl
import json
import os
import tempfile
import time

from .system import OAError

VERSION = 1
# Any of these may mean "we caused it to stop". An app that was still showing a
# save dialog when we gave up ("refused") can quit later, so it counts too.
UNRESTORED = ("stopping", "stopped", "refused", "restoring", "failed")


class Store:
    def __init__(self, root=None):
        base = os.environ.get("XDG_STATE_HOME") or os.path.expanduser("~/.local/state")
        self.root = root or os.path.join(base, "oa")
        self.path = os.path.join(self.root, "session.json")
        self._lock = None

    def lock(self):
        os.makedirs(self.root, mode=0o700, exist_ok=True)
        self._lock = open(os.path.join(self.root, "lock"), "w")
        try:
            fcntl.flock(self._lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise OAError("another oa prepare/restore is already running")

    def unlock(self):
        if self._lock:
            self._lock.close()
            self._lock = None

    def load(self):
        try:
            with open(self.path) as f:
                data = json.load(f)
            if data["version"] != VERSION:
                raise OAError("%s has unsupported version %s" % (self.path, data["version"]))
            data["items"], data["phase"]
            return data
        except FileNotFoundError:
            return None
        except (ValueError, KeyError, TypeError) as e:
            raise OAError("state file %s is damaged (%s); it was left untouched" % (self.path, e))

    def save(self, session):
        os.makedirs(self.root, mode=0o700, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.root, prefix=".session-")
        try:
            with os.fdopen(fd, "w") as f:
                json.dump(session, f, indent=2)
                f.flush()
                try:
                    fcntl.fcntl(f.fileno(), fcntl.F_FULLFSYNC)
                except (OSError, AttributeError):
                    os.fsync(f.fileno())
            os.replace(tmp, self.path)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise
        d = os.open(self.root, os.O_RDONLY)
        try:
            os.fsync(d)
        finally:
            os.close(d)

    def archive(self, session):
        """Finish a session: keep it for reference, out of the way."""
        self.save(session)
        history = os.path.join(self.root, "history")
        os.makedirs(history, mode=0o700, exist_ok=True)
        dest = os.path.join(history, "%s-%d.json" % (session["id"], os.getpid()))
        os.replace(self.path, dest)
        return dest


def new_session(boot_time):
    now = time.time()
    return {"version": VERSION, "id": time.strftime("%Y%m%d-%H%M%S", time.localtime(now)),
            "created": int(now), "boot_time": boot_time, "phase": "preparing", "items": []}


def unrestored(session):
    return [i for i in session["items"] if i["state"] in UNRESTORED]
