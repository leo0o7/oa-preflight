"""The look of oa. Every command prints through these few shapes."""
import os
import shutil
import sys
import textwrap

# One mark and colour per meaning, everywhere.
STYLES = {
    "bad": ("\u2716", "31;1"), "warn": ("\u25b2", "33;1"),
    "info": ("\u25cf", "36;1"), "good": ("\u2714", "32;1"),
}
TAGS = {"oa": "32", "you": "33"}
MAX_WIDTH, MAX_NAME = 100, 26


def color(code, text, stream=None):
    stream = stream or sys.stdout
    if not code or os.environ.get("NO_COLOR") or not stream.isatty():
        return text
    return "\033[%sm%s\033[0m" % (code, text)


def bold(text):
    return color("1", text)


def dim(text):
    return color("2", text)


def styled(style, text, stream=None):
    mark, code = STYLES[style]
    return color(code, "%s %s" % (mark, text), stream)


def width():
    columns = shutil.get_terminal_size((MAX_WIDTH, 24)).columns or 80
    return max(50, min(MAX_WIDTH, columns))


def plural(n, word):
    return "%d %s%s" % (n, word, "" if n == 1 else "s")


def logo():
    """The tool in one line: from trouble to ready, in the marks used everywhere."""
    marks = [color(code, mark) for mark, code in
             (STYLES[s] for s in ("bad", "warn", "info", "good"))]
    print("\n    " + dim(" \u2500 ").join(marks))
    print("          " + bold("oa"))


def title(text, counts=()):
    """Bold title and, below it, a summary such as '✖ 2 serious   ▲ 9 to close'."""
    print("\n" + bold(text))
    counts = [styled(style, label) for style, label in counts]
    if counts:
        print("   ".join(counts))


def headline(style, text, meaning=""):
    print("\n%s%s" % (styled(style, text.upper()), "  " + dim(meaning) if meaning else ""))


def rows_width(*groups):
    """Shared name-column width, so that consecutive blocks line up."""
    return min(MAX_NAME, max([len(r[0]) for g in groups for r in g] or [0]))


def rows(items, names=None, wrap=True):
    """Aligned (name, text[, tag[, name colour]]) lines; long text wraps under itself."""
    names = names or rows_width(items)
    room = width() - 4 - names - 2 - 5
    texts = [(textwrap.wrap(r[1], room, break_long_words=False, break_on_hyphens=False) or [""])
             if wrap else [r[1]] for r in items]
    column = min(room, max([len(line) for t in texts for line in t] or [0]))
    for r, lines in zip(items, texts):
        tag = r[2] if len(r) > 2 else ""
        code = r[3] if len(r) > 3 else "1"
        first = lines[0].ljust(column) if tag else lines[0]
        print("    %s  %s%s" % (color(code, r[0].ljust(names)), first,
                                "  " + color(TAGS[tag], tag) if tag else ""))
        for line in lines[1:]:
            print(" " * (names + 6) + line)


def block(style, text, meaning, items, names=None, wrap=True):
    if items:
        headline(style, text, meaning)
        rows(items, names, wrap)


def footer(text):
    print("\n" + dim(text))


def error(text):
    print("%s  %s" % (styled("bad", "oa", sys.stderr), text), file=sys.stderr)


class Progress:
    """One line per finished item, plus a transient 'waiting' line on a terminal."""

    def __init__(self, done):
        self.done, self.count, self.live = done, 0, sys.stdout.isatty()

    def clear(self):
        if self.live:
            sys.stdout.write("\r\033[K")
            sys.stdout.flush()

    def waiting(self, names, hint=""):
        if self.live:
            text = "    \u2026 waiting for %s%s" % (", ".join(names), hint and " (%s)" % hint)
            limit = (shutil.get_terminal_size((80, 24)).columns or 80) - 1
            self.clear()
            sys.stdout.write(dim(text if len(text) <= limit else text[:limit - 1] + "\u2026"))
            sys.stdout.flush()

    def step(self, item, state, detail):
        self.clear()
        ok = state == self.done
        if ok and item["kind"] == "companion":
            return  # helpers were announced with their owner; only failures matter
        self.count += ok
        mark, code = STYLES["good" if ok else "bad"]
        print("    %s %s%s" % (color(code, mark), bold(item["name"]),
                               "  " + (dim(detail) if ok else color("31", detail))
                               if detail else ""), flush=True)
