"""Real CLI fixtures shared by N7 shell tests and measurements."""
import os
import pathlib
import re
import shlex
import struct
import subprocess
import sys
import tempfile
import threading
import time

from shell_support import COLD_INIT_NOTICE, ROOT, real_bin, trusted_env

# The two-word flags, read from the parser so this walk cannot drift from it.
VALUE_FLAGS = frozenset(re.findall(r'b"(--[a-z-]+)"', re.search(
    r"fn is_value_flag.*?\n}\n", (ROOT / "crates/bingsu-core/src/envelope.rs").read_text(), re.S)[0]))


def spawns_helper(words):
    """`front::spawns_helper` for the words after `prompt`."""
    index = 0
    while index < len(words):
        if words[index] == "--redraw":
            return False
        index += 2 if words[index] in VALUE_FLAGS else 1
    return True


class SnapshotSession:
    # How many times `prompt` asks when the answer has the deadline shape.
    PROMPT_ATTEMPTS = 5

    def __init__(self, base, tag="n7", config=None, state=None, runtime=None):
        self.base = pathlib.Path(base).resolve()
        self.base.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.env = trusted_env(self.base, tag)
        for key, value in (("XDG_CONFIG_HOME", config), ("XDG_STATE_HOME", state),
                           ("XDG_RUNTIME_DIR", runtime)):
            if value is not None:
                self.env[key] = str(value)
        self.config = pathlib.Path(self.env["XDG_CONFIG_HOME"]) / "bingsu"
        self.config.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.words = []
        self._helper_count = 0
        self._count_lock = threading.Lock()
        self._completed = pathlib.Path(tempfile.mkdtemp(prefix=f"helpers-{tag}-", dir=self.base))
        self._launcher = self._completed / "bingsu"
        # The real prompt still spawns its fixed argv0. Only this test wrapper
        # waits for that helper and signals completion, even at log-level=off.
        # The helper gets the real binary as argv0, keeping collection native.
        self._launcher.write_text(
            f"#!{sys.executable}\n"
            "import os, pathlib, subprocess, sys\n"
            f"binary = {str(real_bin())!r}\n"
            "if sys.argv[1:2] == ['__refresh-v1']:\n"
            "    # The prompt's environment frame is on fd 4 (C1); pass it on.\n"
            "    try:\n"
            "        os.fstat(4)\n"
            "        keep = (4,)\n"
            "    except OSError:\n"
            "        keep = ()\n"
            "    result = subprocess.run([binary, *sys.argv[1:]], pass_fds=keep)\n"
            f"    done = pathlib.Path({str(self._completed)!r}) / str(os.getpid())\n"
            "    pending = done.with_suffix('.pending')\n"
            "    pending.write_text(str(result.returncode))\n"
            "    pending.replace(done)\n"
            "    sys.exit(result.returncode)\n"
            "os.execv(binary, [sys.argv[0], *sys.argv[1:]])\n"
        )
        self._launcher.chmod(0o700)

    def run(self, *args, timeout=5):
        # Every prompt but a redraw asks for one helper. A cold init does too;
        # warm init deliberately does not. Count before launch, so an unscheduled
        # wrapper cannot make wait_quiet pass by leaving no PID/completion file yet.
        if args[0] == "__refresh-v1" or (args[0] == "prompt" and spawns_helper(args[1:])) or (
                args[0] == "init" and not (self.store() / "snapshot").exists()):
            with self._count_lock:
                self._helper_count += 1
        return subprocess.run([str(self._launcher), *args], cwd=self.base, env=self.env,
                              capture_output=True, timeout=timeout)

    def put(self, text, name="config.toml"):
        path = self.config / name
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        # Atomic rename is intentional: it also observes identical-byte replacement.
        pending = path.with_name(path.name + ".n7")
        pending.write_text(text)
        pending.chmod(0o600)
        pending.replace(path)
        return path

    def init(self):
        result = self.run("init", "bash")
        assert result.returncode == 0, result.stderr
        assert result.stderr.replace(COLD_INIT_NOTICE, b"") == b"", result.stderr
        # Read the values actually pinned by init; no reimplementation of root pins.
        script = result.stdout + b"\nprintf '%s\\0' \"$BINGSU_ROOTS\"\n"
        output = subprocess.run(["bash", "--noprofile", "--norc"], input=script,
                                env=self.env, cwd=self.base, capture_output=True, timeout=5)
        assert output.returncode == 0 and output.stderr == b"", output.stderr
        self.env["BINGSU_ROOTS"] = output.stdout.rstrip(b"\0").decode()
        # Init embeds quoted one-word roots in the hook. Inspect shell tokens,
        # never run the hook with reconstructed paths.
        for line in result.stdout.decode().splitlines():
            if "--runtime-root=" in line and "--config-root=" in line:
                self.words = [word for word in shlex.split(line)
                              if word.startswith(("--runtime-root=", "--runtime-groups=",
                                                  "--config-root=", "--config-root-written=",
                                                  "--state-root=", "--log-root=", "--home="))
                              or word == "--config-root-shape-only"]
                break
        assert self.words, "init did not pin prompt roots"
        return result

    def prompt_args(self):
        return ["prompt", "--ctx", "1", "--record", "B1", "--shell", "bash",
                "--width", "120", "--pwd", str(self.base), "--log-level=off", *self.words]

    @staticmethod
    def past_deadline(result):
        """A prompt past its deadline exits 0 with no record and nothing on
        stderr (prompt_io::check_deadline); a slow runner may do that. Every
        other result is judged as it is."""
        return result.returncode == 0 and result.stderr == b"" and result.stdout == b""

    def prompt(self):
        # A prompt that a busy runner delays past its 50 ms deadline is asked
        # again, a few times only: a product that always answers with nothing
        # still fails here, in `record`, on the last answer.
        # 이것을 실패시키는 것: 마감 모양을 다시 묻지 않는 것(test_a_prompt_past_its_deadline_is_asked_again),
        # 다시 묻는 횟수에 상한이 없는 것이나 상한 뒤 빈 결과를 통과시키는 것(test_a_prompt_that_is_always_empty_still_fails),
        # 마감 모양이 아닌 빈 결과(상태 1, stderr 있음)를 다시 묻는 것(test_only_the_deadline_shape_is_asked_again).
        for _ in range(self.PROMPT_ATTEMPTS):
            result = self.run(*self.prompt_args(), timeout=2)
            if not self.past_deadline(result):
                break
            time.sleep(0.02)
        return self.record(result)

    @staticmethod
    def record(result):
        assert result.returncode == 0 and result.stderr == b"", result.stderr
        assert result.stdout.startswith(b"B1\x1f") and result.stdout.endswith(b"\x1e"), result.stdout
        return result.stdout

    def store(self):
        config = os.fsencode(str(self.config.resolve()))
        state = os.fsencode(str((pathlib.Path(self.env["XDG_STATE_HOME"]) / "bingsu").resolve()))
        path = pathlib.Path(self.env["XDG_RUNTIME_DIR"]) / "bingsu" / "contexts-v2" / "config"
        for index, value in enumerate((config, state)):
            for i in range(0, len(value), 60):
                path /= value[i:i + 60].hex()
            if index == 0:
                path /= "state"
        return path / "store"

    def identity(self):
        wire = (self.store() / "snapshot").read_bytes()
        assert wire[:8] == b"BNGSNP03"
        return wire[88:120], struct.unpack_from("<Q", wire, 16)[0]

    def await_text(self, text, timeout=4):
        end = time.monotonic() + timeout
        records = []
        while time.monotonic() < end:
            result = self.run(*self.prompt_args(), timeout=2)
            # A prompt past its deadline exits 0 with no record and nothing on
            # stderr (prompt_io::check_deadline); a slow runner may do that, so
            # wait for the next prompt. Every other result is judged now.
            # 이것을 실패시키는 것: 빈 기록을 재시도하지 않는 것, 상태 0·빈 stderr가 아닌 빈 결과를 재시도하는 것.
            if self.past_deadline(result):
                records.append(b"<deadline>")
                time.sleep(0.02)
                continue
            record = self.record(result)
            records.append(record)
            if text.encode() in record:
                return record
            time.sleep(0.02)
        raise AssertionError(("completed refresh never reached prompt", text, records[-3:]))

    def wait_quiet(self, timeout=5):
        end = time.monotonic() + timeout
        while True:
            completed = list(self._completed.glob("[0-9]*"))
            completed = [p for p in completed if p.suffix != ".pending"]
            if len(completed) == self._helper_count:
                return
            assert time.monotonic() < end, (
                "helpers did not exit", len(completed), self._helper_count)
            time.sleep(0.01)


def require_native_boot():
    """Only the observed macOS sandbox denial is a skip; other failures remain failures."""
    import sys
    if sys.platform == "darwin":
        probe = subprocess.run(["/usr/sbin/sysctl", "-n", "kern.bootsessionuuid"], capture_output=True)
        if probe.returncode and b"Operation not permitted" in probe.stderr:
            import pytest
            pytest.skip("kern.bootsessionuuid denied by sandbox; run native snapshot integration outside it")
