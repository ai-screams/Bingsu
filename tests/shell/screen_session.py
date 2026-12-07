"""A terminal screen over a Session: what the shell has drawn, cell by cell.

The model is pyte, which ignores the alternate screen; the subclass below
adds the one thing the tests need from it. Rows, columns and cursor are
zero-based."""
import copy
import re
import time

import pexpect
import pyte

ALTERNATE = 1049
# 이것을 실패시키는 것: 이 거름을 빼는 것(Linux 컨테이너 fish 4.0.2에서 `test_input_space.py` 네 개가 실패했다:
# pyte가 `CSI = 5 u`를 몰라 `5u`를 글자로 찍고 커서가 두 칸 밀림; macOS에서는 돌리지 않은 변이).
KEYBOARD_PROTOCOL = re.compile(rb"\x1b\[[=<>][0-9;]*u")
INCOMPLETE_CSI = re.compile(rb"\x1b(?:\[[0-9;<=>?]*)?$")


class Screen(pyte.Screen):
    """pyte.Screen with the xterm alternate screen (private mode 1049): on
    entry the rows and the cursor are kept and the screen clears, on leaving
    both come back. Without it an app's rows stay on the screen after it ends.
    As in xterm, the cursor's visibility (mode 25) is not part of what comes
    back, and a resize while the alternate screen is on resizes the kept rows
    too."""

    def __init__(self, columns, lines):
        self.kept = None
        super().__init__(columns, lines)

    def set_mode(self, *modes, **kwargs):
        if kwargs.get("private") and ALTERNATE in modes and self.kept is None:
            self.kept = (copy.deepcopy(self.buffer), copy.copy(self.cursor))
            self.erase_in_display(2)
        super().set_mode(*modes, **kwargs)

    def reset_mode(self, *modes, **kwargs):
        if kwargs.get("private") and ALTERNATE in modes and self.kept is not None:
            hidden = self.cursor.hidden
            self.buffer, self.cursor = self.kept
            self.cursor.hidden = hidden
            self.kept = None
            self.dirty.update(range(self.lines))
        super().reset_mode(*modes, **kwargs)

    def resize(self, lines=None, columns=None):
        lines, columns = lines or self.lines, columns or self.columns
        if self.kept is not None and (lines, columns) != (self.lines, self.columns):
            # pyte's resize on the kept rows and cursor first, then on the
            # alternate ones from the same old size.
            size, alternate = (self.lines, self.columns), (self.buffer, self.cursor)
            self.buffer, self.cursor = self.kept
            super().resize(lines, columns)
            self.kept = (self.buffer, self.cursor)
            (self.lines, self.columns), (self.buffer, self.cursor) = size, alternate
        super().resize(lines, columns)

    def private_mode(self, mode) -> bool:
        """Whether private mode `mode` (1049, 25, 2004, 2026...) is set; pyte
        keeps private modes shifted left by 5."""
        return (mode << 5) in self.mode


class ScreenSession:
    def __init__(self, session, rows, cols):
        self.session = session
        self.screen = Screen(cols, rows)
        self.stream = pyte.ByteStream(self.screen)
        self.fed = 0

    def feed(self) -> None:
        """Read what the shell has written so far and apply the new bytes.
        The screen follows the session's whole transcript, including what an
        expect already consumed."""
        while True:
            try:
                self.session.p.read_nonblocking(65536, timeout=0)
            except (pexpect.TIMEOUT, pexpect.EOF):
                break
        data = self.session.log.getvalue()
        # The keyboard-protocol switches that fish 4.0 writes (`CSI = 5 u`)
        # are not in pyte's table and would print as text; drop them, and keep
        # an unfinished escape for the next read.
        data = KEYBOARD_PROTOCOL.sub(b"", data)
        end = len(data)
        tail = INCOMPLETE_CSI.search(data)
        if tail:
            end = tail.start()
        self.stream.feed(data[self.fed:end])
        self.fed = end

    def lines(self) -> list[str]:
        """The rows as text, trailing blanks removed."""
        return [row.rstrip() for row in self.screen.display]

    def cursor(self) -> tuple[int, int]:
        """(row, column). After the last cell of a row the column equals the
        width until the next character wraps: pyte keeps the pending wrap there."""
        return self.screen.cursor.y, self.screen.cursor.x

    def resize(self, rows, cols) -> None:
        """Set the terminal size: the kernel sends SIGWINCH to the foreground
        process group. Output so far is applied at the old size first."""
        self.feed()
        self.screen.resize(rows, cols)
        self.session.p.setwinsize(rows, cols)

    def wait(self, done, timeout=10, stable=False) -> bool:
        """Feed until done(self) holds (a condition, not a fixed sleep). With
        stable=True the screen and cursor must also be the same on two polls
        in a row, so a redraw in progress is not judged."""
        deadline = time.monotonic() + timeout
        last = None
        while time.monotonic() < deadline:
            self.feed()
            if done(self):
                snap = (self.lines(), self.cursor())
                if not stable or snap == last:
                    return True
                last = snap
            else:
                last = None
            time.sleep(0.05)
        return False
