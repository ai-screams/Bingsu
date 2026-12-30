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
    # The real binary stays in place: the stub runs it on the first Tab.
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


# ---- lazy loading: init writes a stub, the first Tab runs the pinned binary once ----

HEADER = "# bingsu completion v1"
FOOTER = "# bingsu completion v1 end"


def wrapper_text(real, calls, mode, envfile=None):
    """A `bingsu` for the pinned path: logs each `__complete-v1` call to `calls` (and the environment it was
    started with to `envfile`), then behaves as `mode` says. The real binary answers every other word."""
    body = {
        "ok": f'exec "{real}" "$@"',
        "empty": "exit 0",
        "fail": "echo boom >&2; exit 1",
        "garbage": "echo '((( ${ garbage ;; fi'; exit 0",
        # Valid and defines nothing, with no frame: never evaluated.
        "inert": "echo true; exit 0",
        # A frame around nothing: loads, defines nothing, and the retry must stop at the guard.
        "hollow": f"echo '{HEADER}'; echo '{FOOTER}'; exit 0",
        # A frame around text that is not a script: bash and zsh must stay quiet (fish cannot silence its parse errors).
        "framed": f"echo '{HEADER}'; echo '((( ${{ garbage ;; fi'; echo '{FOOTER}'; exit 0",
        # The real script without its footer, without its header, cut in the middle, and only the state function's name.
        "nofooter": f'"{real}" "$@" | sed \'$d\'; exit 0',
        "noheader": f'"{real}" "$@" | sed 1d; exit 0',
        "truncated": f'"{real}" "$@" | head -c 1500; exit 0',
        "fnonly": "echo 'function __bingsu_state'; exit 0",
    }[mode]
    dump = f'env > "{envfile}"; ' if envfile else ""
    return (f'#!/bin/sh\nif [ "$1" = __complete-v1 ]; then echo x >> "{calls}"; {dump}{body}; fi\n'
            f'exec "{real}" "$@"\n')


def wrapped(tmp_path, shell, mode="ok", path_prefix=None, pre=""):
    """A PTY shell whose pinned `bingsu` is a wrapper (see wrapper_text; `missing`: no program at the pinned path).
    `pre` is shell text run before init is sourced (for example `set -e`). Returns (session, screen, calls file, inst)."""
    inst = Install(tmp_path)
    env = trusted_env(tmp_path)
    if path_prefix:
        env["PATH"] = f"{path_prefix}:{env['PATH']}"
    init = tmp_path / f"init.{shell}"
    init.write_bytes(inst.init(shell, env))
    real = os.path.realpath(inst.exe)
    calls = tmp_path / "calls"
    inst.exe.unlink()
    if mode != "missing":
        inst.exe.write_text(wrapper_text(real, calls, mode))
        inst.exe.chmod(0o755)
    inst.real = real
    empty = tmp_path / "empty"
    empty.mkdir()
    s = Session(shell, env, cols=COLS, rows=ROWS)
    comp = f"autoload -Uz compinit; compinit -u -d '{tmp_path}/zcompdump'; " if shell == "zsh" else ""
    err = tmp_path / "init.err"
    s.run(f'cd "{empty}"; {pre}{comp}source "{init}" 2>"{err}"', timeout=30)
    assert err.read_text() == "", err.read_text()
    return s, ScreenSession(s, ROWS, COLS), calls, inst


def n_calls(calls):
    return len(calls.read_text().split()) if calls.exists() else 0


def press_tab(s, shell, typed="bingsu "):
    s._ready()
    s.p.send(typed + "\t" * (2 if shell == "bash" else 1))


def cancel_line(s):
    s.p.send("\x03")
    s.run("true", timeout=20)


def rows_after(screen, typed="bingsu"):
    """The non-blank screen rows below the line that holds `typed` (the last such row)."""
    rows = screen.lines()
    at = max((i for i, r in enumerate(rows) if r.rstrip().endswith(typed)), default=None)
    return [r for r in rows[at + 1:] if r.strip()] if at is not None else ["<typed line not found>"]


SHELL_PARAMS = [pytest.param(sh, marks=pytest.mark.skipif(not under_test(sh), reason=sh)) for sh in ("zsh", "bash", "fish")]


# 이것을 실패시키는 것: 스크립트를 init 출력에 되돌려 넣어 셸 시작에 바이너리를 부르는 것(시작 때 호출 수가 0이 아님),
# 첫 Tab에서 후보를 내지 못하는 것, 두 번째 Tab에서 다시 부르는 것(호출 수가 2가 됨).
# `tried` 확인을 빼는 것은 이 테스트가 아니라 아래 hollow 모드(틀이 맞고 아무것도 정의하지 않는 출력)가 잡는다.
@pytest.mark.parametrize("shell", SHELL_PARAMS)
def test_first_tab_runs_the_binary_once_and_lists(tmp_path, shell):
    s, screen, calls, _ = wrapped(tmp_path, shell)
    assert n_calls(calls) == 0
    press_tab(s, shell)
    assert screen.wait(lambda v: "setup" in "\n".join(v.lines()) and "reload" in "\n".join(v.lines()), stable=True), screen.lines()
    text = "\n".join(screen.lines())
    assert (shell == "bash") == ("check, list, edit or choose the settings files" not in text), text
    assert n_calls(calls) == 1
    cancel_line(s)
    press_tab(s, shell, "bingsu config ")
    assert screen.wait(lambda v: "schema" in "\n".join(v.lines()), stable=True), screen.lines()
    assert n_calls(calls) == 1


# 이것을 실패시키는 것: 이름만으로 PATH에서 bingsu를 찾는 것(앞선 가짜가 실행되어 표식이 생긴다).
@pytest.mark.parametrize("shell", SHELL_PARAMS)
def test_a_bingsu_earlier_on_path_never_runs(tmp_path, shell):
    fake = tmp_path / "fakebin"
    fake.mkdir()
    (fake / "bingsu").write_text(f"#!/bin/sh\ntouch '{tmp_path}/fake-ran'\n")
    (fake / "bingsu").chmod(0o755)
    s, screen, calls, _ = wrapped(tmp_path, shell, path_prefix=str(fake))
    press_tab(s, shell)
    assert screen.wait(lambda v: "setup" in "\n".join(v.lines()), stable=True), screen.lines()
    assert not (tmp_path / "fake-ran").exists()
    assert n_calls(calls) == 1


FAIL_MODES = ["empty", "fail", "garbage", "inert", "hollow", "nofooter", "noheader", "truncated", "fnonly", "missing"]


# 이것을 실패시키는 것: 실패를 기억하지 않아 Tab마다 다시 시도하는 것, 화면에 어떤 글이든 내는 것(오류, 후보), 스스로를 되부르는 것,
# 머리줄·꼬리줄 확인을 빼는 것(noheader와 nofooter는 진짜 스크립트라 불러오면 후보가 나온다; fish는 잘린 글을 source해 오류를 낸다),
# `tried` 확인을 빼는 것(hollow가 되부름을 끝없이 만든다).
@pytest.mark.parametrize("mode", FAIL_MODES)
@pytest.mark.parametrize("shell", SHELL_PARAMS)
def test_a_failing_binary_is_quiet_and_not_retried(tmp_path, shell, mode):
    s, screen, calls, inst = wrapped(tmp_path, shell, mode=mode)
    for round_ in range(2):
        press_tab(s, shell)
        screen.wait(lambda v: False, timeout=2)
        assert rows_after(screen) == [], screen.lines()
        cancel_line(s)
        if mode == "missing" and round_ == 0:
            # Put a program at the pinned path between the Tabs: a retry would run it.
            inst.exe.write_text(wrapper_text(inst.real, calls, "ok"))
            inst.exe.chmod(0o755)
    assert n_calls(calls) == (0 if mode == "missing" else 1)


# 이것을 실패시키는 것: bash 스텁에서 `_bingsu_load` 호출을 `if` 밖에 두는 것, 되부름의 `|| return 1`을 빼는 것(`set -e`에서 첫 Tab이
# 실패하면 셸이 끝난다). (`eval`은 `if` 조건 안의 함수에서 도니 `set -e`가 적용되지 않는다: 그 보호는 호출 쪽 `if`가 한다.) (fish의 깨진 글은 오류를 숨길 수 없어서 틀이 막는다: 위 테스트.)
@pytest.mark.skipif(not under_test("bash"), reason="bash not under test")
@pytest.mark.parametrize("mode", ["garbage", "inert", "hollow", "framed"])
def test_bash_set_e_survives_a_failed_first_tab(tmp_path, mode):
    s, screen, calls, _ = wrapped(tmp_path, "bash", mode=mode, pre="set -e; ")
    for _round in range(2):
        press_tab(s, "bash")
        screen.wait(lambda v: False, timeout=2)
        assert rows_after(screen) == [], screen.lines()
        cancel_line(s)   # a shell that ended on `set -e` cannot answer this
    assert n_calls(calls) == 1


# zsh evaluates the framed garbage with errors hidden and stays quiet too.
@pytest.mark.skipif(not under_test("zsh"), reason="zsh not under test")
def test_zsh_framed_garbage_is_quiet(tmp_path):
    s, screen, calls, _ = wrapped(tmp_path, "zsh", mode="framed")
    press_tab(s, "zsh")
    screen.wait(lambda v: False, timeout=2)
    assert rows_after(screen) == [], screen.lines()
    assert n_calls(calls) == 1


# 이것을 실패시키는 것: 이름이 틀리거나 stdout에 다른 글을 섞는 것, 환경을 읽는 것(빈 환경에서 출력이 달라진다), 꼬리줄 뒤에
# 글을 덧붙이는 것, 머리줄·꼬리줄을 빼는 것. (생성기와 바이트 단위로 같은지는 Rust 단위 테스트 `the_entry_prints_what_the_generator_makes`.)
def test_entry_prints_only_the_script_and_reads_no_environment(tmp_path):
    real = Install(tmp_path).exe
    outs = {}
    for sh in ("zsh", "bash", "fish"):
        a = subprocess.run([str(real), "__complete-v1", sh], env=trusted_env(tmp_path), capture_output=True)
        b = subprocess.run([str(real), "__complete-v1", sh], env={}, capture_output=True)
        assert a.returncode == 0 and a.stderr == b"" and a.stdout == b.stdout and len(a.stdout) > 2000, sh
        lines = a.stdout.decode().split("\n")
        assert lines[0] == HEADER and lines[-2:] == [FOOTER, ""], sh
        outs[sh] = a.stdout
    assert b"_bingsu_opts" in outs["zsh"] and b"_bingsu_pick" in outs["bash"] and b"__bingsu_state" in outs["fish"]
    for args in ([], ["nu"], ["zsh", "bash"], ["-h"], ["--help"], ["ZSH"]):
        r = subprocess.run([str(real), "__complete-v1", *args], env={}, capture_output=True)
        assert r.returncode == 2 and r.stdout == b"", args
    helped = subprocess.run([str(real), "--help"], env={}, capture_output=True).stdout
    assert b"__complete" not in helped


# 이것을 실패시키는 것: 첫 Tab의 적재기가 `set -a`에서 allexport를 끄지 않는 것(지역 변수 `_bingsu_s` 등이 자식 환경에 샌다), 끈 뒤 다시
# 켜지 않는 것, 스텁의 `export -n -f _bingsu_load _bingsu_complete`를 빼는 것. 적재 중에 시작한 자식(바이너리 래퍼)의 환경과, 각 명령 앞(DEBUG 함정)의
# 환경을 모두 본다.
@pytest.mark.skipif(not under_test("bash"), reason="bash not under test")
def test_bash_set_a_leaks_nothing_while_loading(tmp_path):
    inst = Install(tmp_path)
    env = trusted_env(tmp_path)
    init = tmp_path / "init.bash"
    init.write_bytes(inst.init("bash", env))
    real = os.path.realpath(inst.exe)
    inst.exe.unlink()
    calls, envfile, leak = tmp_path / "calls", tmp_path / "child-env", tmp_path / "leak"
    inst.exe.write_text(wrapper_text(real, calls, "ok", envfile))
    inst.exe.chmod(0o755)
    script = (f'set -a; source "{init}"; set -T; '
              f"trap 'env | grep -E \"^(_bingsu|BASH_FUNC__bingsu)\" >> \"{leak}\"' DEBUG; "
              'COMP_WORDS=(bingsu ""); COMP_CWORD=1; _bingsu_complete; trap - DEBUG; '
              'echo "N=${#COMPREPLY[@]}"; case $- in *a*) echo ALLEXPORT-BACK;; esac')
    r = subprocess.run(["bash", "--noprofile", "--norc", "-c", script], env=env, capture_output=True, text=True)
    assert "N=8" in r.stdout and "ALLEXPORT-BACK" in r.stdout and r.stderr == "", r
    assert not leak.exists() or leak.read_text() == "", leak.read_text()
    child = [l for l in envfile.read_text().splitlines() if re.match(r"(_bingsu|BASH_FUNC__bingsu)", l)]
    assert child == [], child
