<p align="center"><img src="assets/logo.svg" alt="oa" width="220"></p>

# oa

Prepares this Mac for an online assessment and restores it afterwards. It closes
unrelated apps and desktop automation so that assessment rules are easier to follow.
It does not interact with proctoring software in any way.

    oa                            what's running that could matter, ranked (same as oa audit)
    oa audit --all                also what is left alone, and hardware details
    oa prepare --dry-run          show what would be closed (--details: exact commands)
    oa prepare --browser Zen      show the plan, ask, close things, list what is left for you
    oa verify                     what still needs attention (exit code 1 if anything does)
    oa status                     is a session active or incomplete?
    oa restore                    bring back everything `prepare` stopped

Run it as `bin/oa`, or put a launcher that execs it on your PATH. Uses only `/usr/bin/python3`.

## What it does

| | |
|---|---|
| Stops, restorable | GUI and menu bar apps (normal quit request), yabai/skhd/sketchybar/borders (`launchctl bootout`), their orphaned helpers, virtual audio device as system default |
| Only reports | AI tools, editors (with unsaved buffer count for nvim), other terminals, remote access tools, displays, VPN, proxy, battery |
| Never touches | tmux sessions, Apple services, Karabiner, security tools, drivers, SIP, root daemons |
| Kept until you quit them | the terminal, and the AI agent if one ran the command |

An app that shows a save dialog is left open and reported. Nothing is force-killed.

## Configuration

Optional, `~/.config/oa/config.json`. Names are app names, bundle IDs, service labels or
program names; globs work.

    {
      "browser": "Zen",
      "keep": ["LinearMouse"],
      "quit": ["OneDrive Sync Service"],
      "stop_services": ["sh.brew.mysql"],
      "quit_timeout": 20
    }

`quit` adds background apps that are otherwise only reported. `keep` wins over everything.

## State

`~/.local/state/oa/session.json` is replaced atomically and flushed to disk before each
change. After a crash or reboot, `oa restore` still works; items that are already running
are left as they are. Running `prepare` again continues the same session. Finished
sessions move to `history/`.

## Code

`oa/system.py` talks to macOS, `oa/policy.py` decides, `oa/actions.py` executes and
undoes, `oa/state.py` persists, `oa/cli.py` holds the commands, `oa/ui.py` the shared look.

    /usr/bin/python3 -B -m unittest tests.test_oa

## License

MIT, see [LICENSE](LICENSE).
