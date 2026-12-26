import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from oa import policy  # noqa: E402
from oa.cli import main  # noqa: E402
from oa.state import Store  # noqa: E402
from oa.system import parse_environment  # noqa: E402
from tests.fake import Crash, FakeSystem  # noqa: E402

BORDERS = "bash /Users/x/.config/borders/bordersrc"


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        env = mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": self.tmp.name + "/config"})
        env.start()
        self.addCleanup(env.stop)
        self.root = self.tmp.name + "/state"
        self.s = FakeSystem()
        self.s.app("Maccy")
        self.s.app("Notesy", policy=0)
        self.s.service("com.new.yabai", "/opt/yabai", [BORDERS])

    def oa(self, *args):
        self.out = io.StringIO()
        with contextlib.redirect_stdout(self.out), contextlib.redirect_stderr(self.out):
            return main(list(args), self.s, Store(self.root))

    def state(self):
        return Store(self.root).load()

    def running(self):
        return sorted([a["path"] for a in self.s.applist] + list(self.s.loaded)
                      + [p.args for p in self.s.table.values() if "bordersrc" in p.args])

    def config(self, **kw):
        os.makedirs(self.tmp.name + "/config/oa", exist_ok=True)
        with open(self.tmp.name + "/config/oa/config.json", "w") as f:
            json.dump(kw, f)

    def groups(self, **kw):
        cfg = dict(browser="", keep=[], quit=[], stop_services=[], **kw)
        out = {}
        for f in policy.analyse(self.s, policy.snapshot(self.s), cfg):
            out.setdefault(f.group, []).append(f.name)
        return out


class Lifecycle(Base):
    def test_round_trip(self):
        before = self.running()
        self.assertEqual(self.oa("prepare", "--yes"), 0, )
        self.assertEqual(self.running(), [])
        self.assertEqual(self.state()["phase"], "prepared")
        self.assertEqual(self.oa("restore"), 0)
        self.assertEqual(self.running(), before)
        self.assertIsNone(self.state())
        self.assertEqual(self.oa("restore"), 0)  # idempotent

    def test_read_only_commands_change_nothing(self):
        for cmd in (["audit"], ["audit", "--json"], ["prepare", "--dry-run"], ["verify"],
                    ["status"], ["restore", "--dry-run"]):
            self.oa(*cmd)
        self.assertEqual(self.s.log, [])
        self.assertFalse(os.path.exists(self.root))

    def test_no_terminal_means_no_change(self):
        with mock.patch("sys.stdin", io.StringIO("y\n")):
            self.assertEqual(self.oa("prepare"), 2)
        self.assertEqual(self.s.log, [])

    def test_crash_at_every_step_is_recoverable(self):
        for step in ("quit", "bootout", "term", "open", "bootstrap"):
            with self.subTest(step):
                self.setUp()
                before = self.running()
                self.s.crash_on = step
                try:
                    self.oa("prepare", "--yes")
                    self.oa("restore")
                    self.fail("no crash")
                except Crash:
                    pass
                self.s.crash_on = None
                self.assertIsNotNone(self.state())
                self.assertEqual(self.oa("restore"), 0, self.out.getvalue())
                self.assertEqual(self.running(), before)

    def test_crash_then_prepare_again_keeps_original_state(self):
        before = self.running()
        self.s.crash_on = "bootout"
        with self.assertRaises(Crash):
            self.oa("prepare", "--yes")
        self.s.crash_on = None
        self.oa("prepare", "--yes")
        self.assertEqual(self.running(), [])
        self.oa("restore")
        self.assertEqual(self.running(), before)

    def test_reboot_relaunches_do_not_duplicate(self):
        self.oa("prepare", "--yes")
        self.s.app("Maccy")
        self.s.start("com.new.yabai")
        self.assertEqual(self.oa("restore"), 0)
        self.assertEqual(len([a for a in self.s.applist if a["name"] == "Maccy"]), 1)
        self.assertNotIn(("bootstrap", "com.new.yabai"), self.s.log)

    def test_refusing_app_is_never_forced_and_still_restored(self):
        path = "/Applications/Notesy.app"
        self.s.refuse.add(path)
        self.assertEqual(self.oa("prepare", "--yes"), 1)
        self.assertIn(path, self.running())
        # the user answers the save dialog later, and the app goes away
        self.s.applist = [a for a in self.s.applist if a["path"] != path]
        self.oa("restore")
        self.assertIn(path, self.running())

    def test_failed_restore_stays_incomplete_then_retries(self):
        self.oa("prepare", "--yes")
        self.s.wont_open.add("/Applications/Maccy.app")
        self.assertEqual(self.oa("restore"), 1)
        self.assertIn("open -g /Applications/Maccy.app", self.out.getvalue())
        self.oa("status")
        self.assertIn("incomplete", self.out.getvalue())
        self.s.wont_open.clear()
        self.s.log.clear()
        self.assertEqual(self.oa("restore"), 0)
        self.assertEqual(self.s.log, [("open", "/Applications/Maccy.app")])

    def test_virtual_audio_is_switched_and_restored(self):
        self.s.env["audio"]["output"] = self.s.env["audio_devices"][2]
        self.oa("prepare", "--yes")
        self.assertEqual(self.s.env["audio"]["output"]["name"], "Spk")
        self.oa("restore")
        self.assertEqual(self.s.env["audio"]["output"]["name"], "BlackHole")

    def test_only_brings_companions_along(self):
        self.oa("prepare", "--yes", "--only", "yabai")
        self.assertEqual(self.running(), ["/Applications/Maccy.app", "/Applications/Notesy.app"])

    def test_damaged_state_is_reported_and_preserved(self):
        os.makedirs(self.root)
        with open(self.root + "/session.json", "w") as f:
            f.write("{broken")
        self.assertEqual(self.oa("prepare", "--yes"), 2)
        self.assertEqual(self.s.log, [])
        with open(self.root + "/session.json") as f:
            self.assertEqual(f.read(), "{broken")

    def test_concurrent_run_is_refused(self):
        held = Store(self.root)
        held.lock()
        self.addCleanup(held.unlock)
        self.assertEqual(self.oa("prepare", "--yes"), 2)
        self.assertEqual(self.s.log, [])


class Policy(Base):
    def test_exclusions(self):
        self.config(keep=["maccy", "com.new.*"])
        self.oa("prepare", "--yes")
        self.assertEqual(self.running(), sorted(
            ["/Applications/Maccy.app", "com.new.yabai", BORDERS]))

    def test_bad_config(self):
        self.config(kep=[])
        self.assertEqual(self.oa("audit"), 2)
        self.config(keep="Maccy")
        self.assertEqual(self.oa("audit"), 2)

    def test_terminal_found_through_tmux_and_agent_is_exception(self):
        term = self.s.app("Ghostty", "com.mitchellh.ghostty", 0)
        self.s.app("iTerm", "com.googlecode.iterm2", 0)
        self.s.clients = [self.s.spawn(self.s.spawn(term, "-zsh"), "tmux")]
        self.s.table[8].comm = self.s.table[8].args = "claude"
        self.s.proc(50, 9, "codex")
        g = self.groups()
        self.assertEqual(sorted(g["exception"]), ["Ghostty", "claude"])
        self.assertEqual(sorted(g["manual"]), ["codex", "iTerm"])
        self.assertEqual(self.oa("verify"), 1)

    def test_protected_and_apple_things(self):
        self.config(quit=["*"], stop_services=["*"])
        self.s.app("Karabiner", "org.pqrs.Karabiner")
        self.s.app("ControlCenter", "com.apple.controlcenter")
        self.s.app("Finder", "com.apple.finder", 0)
        self.s.service("org.pqrs.service", "/Applications/K.app/Contents/MacOS/k")
        self.s.proc(60, 1, "/System/Library/PrivateFrameworks/CoreParsec.framework/parsecd")
        self.oa("prepare", "--yes")
        left = " ".join(self.running())
        for name in ("Karabiner", "ControlCenter", "Finder", "org.pqrs.service"):
            self.assertIn(name, left)
        self.assertNotIn("parsecd", self.out.getvalue())

    def test_service_without_plist_is_not_stopped(self):
        self.s.service("x.skhd", "/opt/skhd")
        self.s.wont_open.add("/plists/x.skhd.plist")
        self.assertIn("x.skhd", self.groups()["manual"])

    def test_browser_choice(self):
        self.s.app("Zen", "app.zen-browser.zen", 0)
        self.s.app("Google Chrome", "com.google.Chrome", 0)
        self.assertEqual(self.groups()["browser"], ["Zen", "Google Chrome"])
        self.oa("prepare", "--yes", "--browser", "Zen")
        self.assertEqual(self.running(), ["/Applications/Zen.app"])

    def test_configured_browser_is_in_checklist_before_it_is_open(self):
        self.config(browser="Google Chrome")
        self.s.app("Zen", "app.zen-browser.zen", 0)
        self.oa("prepare", "--yes")
        self.assertEqual(self.running(), [])
        self.assertIn("Google Chrome  use a Guest window", self.out.getvalue())

    def test_editor_reports_unsaved(self):
        self.s.proc(70, 8, "nvim")
        self.s.proc(71, 70, "nvim", "nvim --embed")
        self.s.unsaved = {71: 2}
        self.oa("audit")
        self.assertIn("2 unsaved buffers", self.out.getvalue())
        self.assertEqual(self.groups()["manual"], ["nvim"])

    def test_overview_ranks_and_folds_helpers(self):
        self.s.proc(50, 9, "codex")
        self.s.app("ChatGPT", "com.openai.chat", 0)
        self.assertEqual(self.oa(), 0)  # audit is the default command
        out = self.out.getvalue()
        serious, rest = out.split("SHOULD BE CLOSED")
        for name in ("codex", "ChatGPT"):
            self.assertIn(name, serious)
        self.assertIn("window manager (+1 helper)", rest)
        self.assertNotIn("window borders", out)
        self.assertNotIn("\033", out)
        self.assertEqual(self.s.log, [])

    def test_prepare_mentions_each_item_once_before_asking(self):
        self.oa("prepare", "--dry-run")
        out = self.out.getvalue()
        self.assertEqual(out.count("Maccy"), 1)
        self.assertIn("3 to close", out)
        self.assertNotIn("launchctl", out)
        self.oa("prepare", "--dry-run", "--details")
        self.assertIn("launchctl bootstrap gui/501 /plists/com.new.yabai.plist",
                      self.out.getvalue())

    def test_prompt_details_then_no(self):
        with mock.patch("sys.stdin") as stdin, \
                mock.patch("builtins.input", side_effect=["d", ""]) as ask:
            stdin.isatty.return_value = True
            self.assertEqual(self.oa("prepare"), 1)
        self.assertEqual(ask.call_count, 2)
        self.assertIn("launchctl bootout", self.out.getvalue())
        self.assertEqual(self.s.log, [])

    def test_result_reports_refusal_and_lists_it_once_as_todo(self):
        self.s.refuse.add("/Applications/Notesy.app")
        self.oa("prepare", "--yes")
        out = self.out.getvalue()
        self.assertIn("CLOSED 2 OF 3", out)
        self.assertEqual(out.split("LEFT FOR YOU")[1].count("Notesy"), 1)

    def test_editors_are_grouped(self):
        for pid, tty in ((70, "ttys001"), (71, "??")):
            self.s.proc(pid, 8, "nvim", tty=tty)
        self.s.panes = {"ttys001": "notes:1.1"}
        self.s.unsaved = {70: 1}
        self.oa("verify")
        out = " ".join(self.out.getvalue().split())
        self.assertIn("nvim x2", out)
        self.assertIn("tmux notes:1.1; 1 detached from any terminal; 1 unsaved buffer, "
                      "1 can't be checked", out)

    def test_narrow_windows_wrap_without_losing_text(self):
        self.s.app("Hammerspoon", "org.hammerspoon.Hammerspoon")
        self.s.app("Homerow", "com.superultra.Homerow")
        with mock.patch.dict(os.environ, {"COLUMNS": "50"}):
            self.oa()
        out = self.out.getvalue()
        self.assertIn("controls the screen from the keyboard", " ".join(
            out.replace(" oa", "").split()))
        self.assertLessEqual(max(len(x) for x in out.splitlines() if x.startswith("    ")), 50)

    def test_help_and_every_status_phase_print(self):
        self.assertEqual(self.oa("--help"), 0)
        self.assertIn("oa restore", self.out.getvalue())
        self.assertIn("\u2716 \u2500 \u25b2 \u2500 \u25cf \u2500 \u2714", self.out.getvalue())
        self.oa("prepare", "--yes")
        session = self.state()
        for phase in ("preparing", "prepared", "restoring"):
            session["phase"] = phase
            for state in ("stopping", "stopped", "refused", "restoring", "failed"):
                session["items"][0]["state"] = state
                Store(self.root).save(session)
                self.assertEqual(self.oa("status"), 0)

    def test_overview_when_clean(self):
        self.s.applist, self.s.loaded = [], {}
        self.oa("audit")
        self.assertIn("nothing found", self.out.getvalue())

    def test_interpreted_agents(self):
        p = self.s.proc(80, 8, "node", "node /opt/lib/gemini.js")
        self.assertEqual(policy.program(self.s.table[p]), "gemini")

    def test_environment_parsing(self):
        env = parse_environment({
            "vpn": '* (Connected)   ABC VPN (com.wireguard.macos) "Home"   [VPN:x]\n'
                   '* (Disconnected)   DEF VPN (com.wireguard.macos) "Work" [VPN:x]',
            "proxy": "  HTTPEnable : 1\n  SOCKSEnable : 0", "route": " interface: utun4\n",
            "nwi": "Network interfaces: en0 utun4\n",
            "power": "Now drawing from 'Battery Power'\n 26%; discharging"})
        self.assertEqual((env["vpn"], env["proxies"], env["route"]), (["Home"], ["HTTP"], "utun4"))
        self.assertTrue(any("VPN" in w for w in policy.environment_warnings(env)))
        self.assertTrue(env["on_battery"])


if __name__ == "__main__":
    unittest.main()
