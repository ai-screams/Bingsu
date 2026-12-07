"""One blank cell between the input marker and the typed text, judged on a
modelled screen in each shell. The space is in the core template, so the
shell hook has to keep a trailing blank of the left prompt: golden bytes alone
cannot tell that."""
import os
import pathlib
import re

import pytest

from conftest import Install, short_dir, trusted_env
from pty_session import Session
from screen_session import ScreenSession
from test_init_words import source
from test_zsh_screen import VI_KEYS, VICMD_CHAR, enter, typed, vi_switch

SHELLS = os.environ.get("BINGSU_TEST_SHELLS", "zsh bash fish").split()
COLS, ROWS = 100, 30
TAIL = "▸"  # the end shape of the default triangle preset's marker block
MARKER = "❯"
CD = {"zsh": 'cd -- "$BINGSU_T_DIR"', "bash": 'cd -- "$BINGSU_T_DIR"', "fish": "cd -- $BINGSU_T_DIR"}


def put_config(env, text):
    f = pathlib.Path(env["XDG_CONFIG_HOME"]) / "bingsu" / "config.toml"
    f.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    f.write_text(text)
    f.chmod(0o600)


def start(tmp_path, shell, config=None, cols=COLS):
    inst = Install(tmp_path)
    env = trusted_env(tmp_path)
    if config is not None:
        put_config(env, config)
    init = tmp_path / f"init.{shell}"
    init.write_bytes(inst.init(shell, env))
    env.update(BINGSU_T_DIR=str(short_dir()), HOST="h", HOSTNAME="h")
    s = Session(shell, env, cols=cols, rows=ROWS)
    s.run(source(shell, init).decode().rstrip("\n"))
    s.run(CD[shell])
    return s, ScreenSession(s, ROWS, cols)


def cell(screen, row, col):
    return screen.screen.buffer[row][col]


def run_line(shell, screen, line):
    """Run `line` and wait until the prompt after it is drawn and stays still. The prompt
    judged is the one after `line` itself: Session.run would add a marker command. The old
    prompt is read and settled first, and completion is the next prompt's marker drawn after
    the typed line in the new output, not a moved cursor row."""
    if shell == "zsh":
        enter(screen, line)
        return
    session = screen.session
    session._ready()  # fish 4.9 drops input until its prompt is up, and asks the terminal questions
    assert screen.wait(lambda v: True, stable=True), screen.lines()
    seen = session.log.tell()
    session.p.sendline(line)
    if session.prompt_end:
        session.expect(re.compile(rb"\x1b\]133;B"))

    def drawn(v):
        new = session.log.getvalue()[seen:]
        at = new.find(line.encode())
        return at >= 0 and any(m in new[at:] for m in (MARKER.encode(), "\u2717".encode()))

    ok = screen.wait(drawn, stable=True)
    assert ok, (screen.lines(), screen.cursor())


def input_line(screen):
    """(row, column) of the cursor at the input line, after a finished command."""
    row, col = screen.cursor()
    return row, col


# 이것을 실패시키는 것: 입력 줄 템플릿 끝의 공백을 빼는 것(커서가 꼬리 `▸` 바로 뒤에 붙음; 생성기 변이로 셋 모두 실패 확인).
# 셸 hook이 끝 공백을 지우는 것과 공백이 꼬리 배경으로 칠해지는 것도 이 판정(커서 열, 칸의 배경)이 잡지만 변이로 돌리지는 않았다.
@pytest.mark.parametrize("shell", SHELLS)
def test_default_theme_keeps_one_blank_after_the_tail(tmp_path, shell):
    s, screen = start(tmp_path, shell)
    run_line(shell, screen, "true")
    row, col = input_line(screen)
    line = screen.lines()[row]
    assert line.lstrip().startswith(MARKER) and line.endswith(TAIL), line
    tail_col = line.rindex(TAIL)
    assert col == tail_col + 2, (col, line)
    blank = cell(screen, row, col - 1)
    assert blank.data == " " and blank.bg == "default" and blank.fg == "default", blank
    typed(screen, "x")
    # fish may add a history suggestion after the typed letter: judge the cells up to it.
    assert screen.wait(lambda v: v.lines()[row].startswith(line[:tail_col + 1] + " x"), stable=True), screen.lines()[row]
    s.p.sendcontrol("c")


# 이것을 실패시키는 것: 입력 줄에서 `{char}` 뒤 공백을 빼는 것(`lean`의 커서가 열 1; 생성기 변이로 확인).
# `block`의 공백이 블록 배경으로 칠해지는 것은 칸의 배경 판정이 잡지만 변이로 돌리지는 않았다.
@pytest.mark.parametrize("preset,col_want", [("lean", 2), ("block", None)])
@pytest.mark.parametrize("shell", SHELLS)
def test_other_presets_keep_one_blank(tmp_path, shell, preset, col_want):
    s, screen = start(tmp_path, shell, config=f'[style]\npreset = "{preset}"\n')
    run_line(shell, screen, "true")
    row, col = input_line(screen)
    line = screen.lines()[row]
    assert MARKER in line, line
    if col_want is not None:
        assert col == col_want, (col, line)
    blank = cell(screen, row, col - 1)
    assert blank.data == " " and blank.bg == "default", (blank, line)
    if preset == "block":
        marker_cell = cell(screen, row, col - 2)
        assert marker_cell.bg != "default", marker_cell
    s.p.sendcontrol("c")


# 한 줄 배치(왼쪽 `dir char`, 오른쪽 `status`)의 폭 경계: 폴더 이름은 `bc` 뒤 8자라 왼쪽은 공백까지 18칸이다.
# zsh는 마지막 칸을 비워 두므로 18 + 채움 1 + 오른쪽 1 + 마지막 칸 1 = 21에서 오른쪽을 그리고(끝 칸 19), 20에서는 버린다.
# fish는 마지막 칸까지 써서 20에서 그린다(끝 칸 19). bash에는 오른쪽 프롬프트가 없다.
# 이것을 실패시키는 것: 공백을 빼는 것(커서가 열 17, 경계 폭이 한 칸 밀림; 생성기 변이로 네 경우 모두 실패 확인).
# 공백을 폭 계산에서 빼거나 줄 끝에 두는 변이는 돌리지 않았다.
ONE_LINE = (
    '[style]\npreset = "lean"\n'
    '[layout.line1]\nleft = ["dir", "char"]\nright = ["status"]\n'
    "[layout.line2]\nenabled = false\n"
    "[layout.when.narrow]\nenabled = false\n"
)


@pytest.mark.parametrize("shell,cols,edge", [
    ("zsh", 21, 19), ("zsh", 20, None), ("fish", 20, 19), ("bash", 21, None),
])
def test_one_line_layout_with_a_right_group_at_the_exact_width(tmp_path, shell, cols, edge):
    if shell not in SHELLS:
        pytest.skip(f"{shell} not under test")
    s, screen = start(tmp_path, shell, config=ONE_LINE, cols=cols)
    run_line(shell, screen, "false")
    row, col = input_line(screen)
    line = screen.lines()[row]
    assert "\u2717" in line and col == line.index("\u2717") + 2 == 18, (col, line)
    assert cell(screen, row, col - 1).data == " ", line
    lit = [c for c in range(col, cols) if cell(screen, row, c).data != " "]
    assert lit == ([] if edge is None else [edge]), (lit, line)
    if edge is not None:
        assert cell(screen, row, edge).data == "1", line
    s.p.sendcontrol("c")


# 줄인 지난 줄과 vi 줄도 입력 앞에 한 칸을 둔다(zsh만 둘을 그린다).
# 이것을 실패시키는 것: 줄인 지난 줄 템플릿(`transient`)에서 `{char}` 뒤 공백을 빼는 것(`❯true`로 붙음; 설정 컴파일 쪽 변이로 확인),
# 생성기에서 공백을 빼는 것(vi 명령 모드 줄의 커서가 열 4; 생성기 변이로 확인).
@pytest.mark.skipif("zsh" not in SHELLS, reason="zsh not under test")
def test_zsh_past_line_and_vi_line_keep_one_blank(tmp_path):
    s, screen = start(tmp_path, "zsh")
    run_line("zsh", screen, "true")
    run_line("zsh", screen, VI_KEYS)
    assert f"{MARKER} true" in screen.lines(), screen.lines()
    vi_switch(s, screen, "\x1b", VICMD_CHAR)
    row, col = input_line(screen)
    line = screen.lines()[row]
    assert line.endswith(TAIL) and col == line.rindex(TAIL) + 2, (col, line)
    blank = cell(screen, row, col - 1)
    assert blank.data == " " and blank.bg == "default", blank
    s.p.sendcontrol("c")
