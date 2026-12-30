"""Tab completion of `bingsu` in zsh, bash and fish, from the script that
`bingsu init` prints. Real shells in a PTY with the real binary (no build
here: the minimum-shell images have no cargo). The generator's own coverage of
the command table is a Rust unit test (`init/completion.rs`)."""
import os
import re

import pytest

from conftest import Install, minimal_record, trusted_env
from pty_session import Session
from screen_session import ScreenSession

COLS, ROWS = 200, 40


def under_test(shell):
    return shell in os.environ.get("BINGSU_TEST_SHELLS", "zsh bash fish").split()


def start(tmp_path, shell, compinit=True):
    """A shell that sourced init (in zsh after compinit unless `compinit` is
    false). Returns (session, screen, text of init's stderr)."""
    inst = Install(tmp_path)
    env = trusted_env(tmp_path)
    init = tmp_path / f"init.{shell}"
    init.write_bytes(inst.init(shell, env))
    inst.use_fake(minimal_record())
    s = Session(shell, env, cols=COLS, rows=ROWS)
    pre = f"autoload -Uz compinit; compinit -u -d '{tmp_path}/zcompdump'; " if shell == "zsh" and compinit else ""
    err = tmp_path / "init.err"
    s.run(f'{pre}source "{init}" 2>"{err}"', timeout=30)
    return s, ScreenSession(s, ROWS, COLS), err.read_text()


def complete(s, screen, typed, tabs, want):
    """Type `typed`, press Tab `tabs` times and return the screen text once it
    holds `want` (a regex)."""
    s._ready()  # fish 4.9 drops input until its prompt is up
    s.p.send(typed)
    s.p.send("\t" * tabs)
    ok = screen.wait(lambda v: re.search(want, "\n".join(v.lines())), stable=True)
    text = "\n".join(screen.lines())
    assert ok, text
    return text


# Per shell: how many Tabs list the candidates (bash lists on the second).
TABS = {"zsh": 1, "bash": 2, "fish": 1}
SHELLS = [pytest.param(sh, marks=pytest.mark.skipif(not under_test(sh), reason=f"{sh} not under test"))
          for sh in ("zsh", "bash", "fish")]
COMMANDS = ("config", "doctor", "explain", "help", "init", "list", "reload", "setup")


# 이것을 실패시키는 것: 명령 하나를 init 출력에서 빼는 것, `prompt`를 후보에 넣는 것, 등록(compdef, complete)을 빼는 것.
@pytest.mark.parametrize("shell", SHELLS)
def test_top_level_lists_every_command_not_prompt(tmp_path, shell):
    s, screen, err = start(tmp_path, shell)
    assert err == "", err
    text = complete(s, screen, "bingsu ", TABS[shell], r"setup")
    for c in COMMANDS:
        assert re.search(rf"(?<![\w-]){c}(?![\w-])", text.split("\n", 1)[-1]), (c, text)
    # A candidate is a word that starts a row (zsh, bash lists in columns after the typed line) or
    # follows two spaces; a description says "the prompt" inside a sentence, after `--` or in
    # parentheses.
    assert not re.search(r"(?m)^prompt(\s|$)|  prompt(\s|$)", text), text


# 이것을 실패시키는 것: zsh와 fish에서 설명을 빼는 것, bash에서 설명을 꾸며 내는 것(bash는 낱말만 낸다).
@pytest.mark.parametrize("shell", SHELLS)
def test_descriptions_in_zsh_and_fish_only(tmp_path, shell):
    s, screen, _ = start(tmp_path, shell)
    text = complete(s, screen, "bingsu ", TABS[shell], r"setup")
    has = "check, list, edit or choose the settings files" in text
    assert has == (shell != "bash"), text
    if shell == "zsh":
        assert re.search(r"config +-- check, list, edit", text), text


# 이것을 실패시키는 것: 하위 명령 표를 config에 잇지 않는 것, 하위 명령 이름 하나를 빼는 것.
@pytest.mark.parametrize("shell", SHELLS)
def test_config_subcommands(tmp_path, shell):
    s, screen, _ = start(tmp_path, shell)
    text = complete(s, screen, "bingsu config ", TABS[shell], r"schema")
    for c in ("check", "edit", "path", "schema", "use"):
        assert re.search(rf"(?<![\w-]){c}(?![\w-])", text.split("\n", 1)[-1]), (c, text)


# 이것을 실패시키는 것: 옵션 값 목록을 --icons에 잇지 않는 것, 값 목록에서 하나를 빼는 것.
@pytest.mark.parametrize("shell", SHELLS)
def test_option_values(tmp_path, shell):
    s, screen, _ = start(tmp_path, shell)
    text = complete(s, screen, "bingsu setup --icons ", TABS[shell], r"unicode")
    for v in ("nerd", "light", "unicode", "ascii"):
        assert v in text.split("\n", 1)[-1], (v, text)


# 이것을 실패시키는 것: `init` 인자에 셸 이름을 잇지 않는 것.
@pytest.mark.parametrize("shell", SHELLS)
def test_init_offers_shells(tmp_path, shell):
    s, screen, _ = start(tmp_path, shell)
    text = complete(s, screen, "bingsu init ", TABS[shell], r"fish")
    body = text.split("\n", 1)[-1]
    for v in ("zsh", "bash", "fish"):
        assert v in body, (v, text)


# 이것을 실패시키는 것: zsh·fish에서 줄에 이미 있는 옵션을 거르지 않는 것(--yes가 둘이 된다).
@pytest.mark.parametrize("shell", [p for p in SHELLS if p.values[0] != "bash"])
def test_option_already_typed_is_not_offered_again(tmp_path, shell):
    s, screen, _ = start(tmp_path, shell)
    text = complete(s, screen, "bingsu setup --yes --", TABS[shell], r"--plain")
    assert text.count("--yes") == 1, text


# 이것을 실패시키는 것: compdef 존재 확인을 빼는 것(compinit 없는 zsh에서 오류가 난다).
@pytest.mark.skipif(not under_test("zsh"), reason="zsh not under test")
def test_zsh_without_compinit_loads_silently(tmp_path):
    s, screen, err = start(tmp_path, "zsh", compinit=False)
    assert err == "", err
    s.run("print -r -- ${+functions[_bingsu]} > " + f"'{tmp_path}/def'")
    assert (tmp_path / "def").read_text().strip() == "1"
