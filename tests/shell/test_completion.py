"""Tab completion of `bingsu` in zsh, bash and fish, from the script that
`bingsu init` prints. Real shells with the real binary (no build here: the
minimum-shell images have no cargo). Candidate sets are read per context:
fish through its own `complete -C`, bash by calling the registered function,
zsh through a PTY listing. The generator's coverage of the command table is a
Rust unit test (`init/completion.rs`)."""
import os
import re
import subprocess

import pytest

from conftest import Install, minimal_record, trusted_env
from pty_session import Session
from screen_session import ScreenSession

COLS, ROWS = 200, 40


def under_test(shell):
    return shell in os.environ.get("BINGSU_TEST_SHELLS", "zsh bash fish").split()


def init_file(tmp_path, shell, env=None):
    inst = Install(tmp_path)
    env = env or trusted_env(tmp_path)
    path = tmp_path / f"init.{shell}"
    path.write_bytes(inst.init(shell, env))
    inst.use_fake(minimal_record())
    return path, env


def start(tmp_path, shell, compinit=True, path_prefix=None):
    """A PTY shell that sourced init (in zsh after compinit unless `compinit` is
    false). Returns (session, screen, text of init's stderr)."""
    env = trusted_env(tmp_path)
    if path_prefix:
        env["PATH"] = f"{path_prefix}:{env['PATH']}"
    init, env = init_file(tmp_path, shell, env)
    s = Session(shell, env, cols=COLS, rows=ROWS)
    pre = f"autoload -Uz compinit; compinit -u -d '{tmp_path}/zcompdump'; " if shell == "zsh" and compinit else ""
    err = tmp_path / "init.err"
    s.run(f'{pre}source "{init}" 2>"{err}"', timeout=30)
    return s, ScreenSession(s, ROWS, COLS), err.read_text()


def zsh_listing(tmp_path, line):
    """The candidates zsh lists for `line` plus Tab: {name: description or None}."""
    s, screen, err = start(tmp_path, "zsh")
    assert err == "", err
    s._ready()
    s.p.send(line + "\t")
    typed = line.strip()

    def after(view):
        rows = view.lines()
        at = max((i for i, r in enumerate(rows) if r.rstrip().endswith((typed, typed + " -"))), default=None)
        return [r for r in rows[at + 1:] if r.strip()] if at is not None else []

    # An unambiguous prefix (the `-` that every option starts with) is inserted by the first Tab, the second lists.
    if not screen.wait(lambda v: after(v), timeout=3, stable=True):
        s.p.send("\t")
    assert screen.wait(lambda v: after(v), stable=True), screen.lines()
    out = {}
    for row in after(screen):
        if " -- " in row:
            names, desc = row.split(" -- ", 1)
            # zsh puts options of one description on one row (`--help  -h  -- print this help`).
            out.update({n: desc.strip() for n in names.split()})
        else:
            out.update({w: None for w in row.split()})
    return out


def bash_candidates(tmp_path, line):
    init, env = init_file(tmp_path, "bash")
    words = line.split() + ([""] if line.endswith(" ") else [])
    quoted = " ".join("'" + w.replace("'", "'\\''") + "'" for w in words)
    script = (f'source "{init}"; COMP_WORDS=({quoted}); COMP_CWORD={len(words) - 1}; '
              '_bingsu_complete; printf "%s\\n" "${COMPREPLY[@]}"')
    r = subprocess.run(["bash", "--noprofile", "--norc", "-c", script], env=env, capture_output=True, text=True)
    assert r.returncode == 0 and r.stderr == "", r
    return {w: None for w in r.stdout.split()}


def fish_candidates(tmp_path, line):
    init, env = init_file(tmp_path, "fish")
    script = f'source "{init}"; complete -C {subprocess.list2cmdline([line])}'
    r = subprocess.run(["fish", "--no-config", "-c", script], env=env, capture_output=True, text=True)
    assert r.returncode == 0, r
    out = {}
    for row in r.stdout.splitlines():
        name, _, desc = row.partition("\t")
        out[name] = desc or None
    return out


COMMANDS = {"config", "doctor", "explain", "help", "init", "list", "reload", "setup"}
HELP = {"-h", "--help"}
# line -> the candidates, as a set: nothing more, nothing less. A line ending in a dash is
# for options; zsh would complete a single candidate in place instead of listing it, so the
# singleton lines (SINGLE) are read in bash and fish only.
CASES = [
    ("bingsu ", COMMANDS),
    ("bingsu -", {"--version", "-h", "--help"}),
    ("bingsu config ", {"check", "edit", "path", "schema", "use"}),
    ("bingsu config edit -", HELP),
    ("bingsu config schema -", {"--theme"} | HELP),
    ("bingsu setup --icons ", {"nerd", "light", "unicode", "ascii"}),
    ("bingsu init ", {"zsh", "bash", "fish"}),
    ("bingsu init zsh -", HELP),
    # An operand that is used is not offered again: the options come instead.
    ("bingsu init zsh ", HELP),
    ("bingsu help E201 ", HELP),
    ("bingsu config use /tmp/x ", HELP),
    ("bingsu explain dir ", {"--width", "--config", "--format"} | HELP),
    ("bingsu help E201 -", HELP),
    ("bingsu explain --config --format -", {"--width", "--format"} | HELP),
    ("bingsu explain dir --width 80 -", {"--config", "--format"} | HELP),
    ("bingsu config use /tmp/x -", HELP),
    ("bingsu setup --yes --plain --no-motion -", {"--icons", "--mode"} | HELP),
    ("bingsu list presets -", {"--preview"}),
    ("bingsu list presets --preview -", {"--icons"}),
]
SINGLE = {"bingsu list presets -", "bingsu list presets --preview -"}


# fish offers options only for a word that starts with a dash: after a used operand and a space it offers nothing.
FISH_NO_OPTIONS_ON_EMPTY = {"bingsu init zsh ", "bingsu help E201 ", "bingsu config use /tmp/x ", "bingsu explain dir "}


def cases_for(shell):
    out = []
    for line, want in CASES:
        if shell == "zsh" and line in SINGLE:
            continue
        if shell == "fish" and line in FISH_NO_OPTIONS_ON_EMPTY:
            want = set()
        out.append(pytest.param(line, want, id=line.strip().replace(" ", "_")))
    return out


# zsh completes the unambiguous prefix in place: for `bingsu init zsh ` the options all start with `-`.
# 이것을 실패시키는 것: 맥락(명령 경로)마다 다른 후보 집합을 한 곳이라도 바꾸는 것(config edit와 config schema의 옵션 맞바꿈,
# 쓰고 난 피연산자 다시 내놓기, 옵션 값으로 쓴 `--format`을 옵션으로 세기, `--icons`를 `--preview` 앞에 내놓기),
# 값이 모자라거나 더 많은 것, 이미 쓴 옵션을 다시 내놓는 것.
@pytest.mark.skipif(not under_test("zsh"), reason="zsh not under test")
@pytest.mark.parametrize("line,want", cases_for("zsh"))
def test_zsh_candidates_per_context(tmp_path, line, want):
    assert set(zsh_listing(tmp_path, line)) == want


@pytest.mark.skipif(not under_test("bash"), reason="bash not under test")
@pytest.mark.parametrize("line,want", cases_for("bash"))
def test_bash_candidates_per_context(tmp_path, line, want):
    assert set(bash_candidates(tmp_path, line)) == want


@pytest.mark.skipif(not under_test("fish"), reason="fish not under test")
@pytest.mark.parametrize("line,want", cases_for("fish"))
def test_fish_candidates_per_context(tmp_path, line, want):
    assert set(fish_candidates(tmp_path, line)) == want


# 이것을 실패시키는 것: 후보 하나의 설명을 빼는 것(zsh·fish), bash에서 설명을 꾸며 내는 것.
@pytest.mark.parametrize("shell,get", [
    pytest.param("zsh", zsh_listing, marks=pytest.mark.skipif(not under_test("zsh"), reason="zsh")),
    pytest.param("fish", fish_candidates, marks=pytest.mark.skipif(not under_test("fish"), reason="fish")),
])
def test_every_command_has_its_description(tmp_path, shell, get):
    got = get(tmp_path, "bingsu ")
    assert set(got) == COMMANDS
    assert all(got.values()), got
    assert got["config"] == "check, list, edit or choose the settings files"
    assert got["setup"] == "make a first settings file, asking on the terminal"


@pytest.mark.skipif(not under_test("bash"), reason="bash not under test")
def test_bash_gives_words_only(tmp_path):
    got = bash_candidates(tmp_path, "bingsu ")
    assert set(got) == COMMANDS
    assert not any(got.values())


# 이것을 실패시키는 것: init 출력에서 명령 등록(compdef, complete -F, complete -c)을 빼는 것: 실제 Tab이 후보를 못 낸다.
@pytest.mark.parametrize("shell", [
    pytest.param(sh, marks=pytest.mark.skipif(not under_test(sh), reason=sh)) for sh in ("zsh", "bash", "fish")])
def test_real_tab_lists_the_commands(tmp_path, shell):
    s, screen, err = start(tmp_path, shell)
    assert err == "", err
    s._ready()
    s.p.send("bingsu ")
    s.p.send("\t" * (2 if shell == "bash" else 1))
    assert screen.wait(lambda v: "setup" in "\n".join(v.lines()[1:]) and "reload" in "\n".join(v.lines()), stable=True), screen.lines()


# 이것을 실패시키는 것: compdef 확인을 `whence -w compdef`로 되돌리는 것(PATH의 실행 파일 compdef가 셸 시작에 실행된다),
# 확인을 빼는 것(compinit 없는 zsh에서 오류).
@pytest.mark.skipif(not under_test("zsh"), reason="zsh not under test")
def test_zsh_without_compinit_runs_nothing_and_says_nothing(tmp_path):
    bindir = tmp_path / "fakebin"
    bindir.mkdir()
    marker = tmp_path / "compdef-ran"
    tool = bindir / "compdef"
    tool.write_text(f"#!/bin/sh\ntouch '{marker}'\n")
    tool.chmod(0o755)
    s, screen, err = start(tmp_path, "zsh", compinit=False, path_prefix=str(bindir))
    assert err == "", err
    s.run("print -r -- ${+functions[_bingsu]} > " + f"'{tmp_path}/def'")
    assert (tmp_path / "def").read_text().strip() == "1"
    assert not marker.exists()
