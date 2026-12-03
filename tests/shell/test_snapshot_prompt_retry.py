"""`SnapshotSession.prompt` asks again when a busy runner delays the prompt
past its deadline, and only then, and only a few times. The product is
replaced by a list of canned results; the prompt command is not run."""
import subprocess

import pytest

from snapshot_support import SnapshotSession

RECORD = b"B1\x1fx\x1e"


def result(code=0, out=b"", err=b""):
    return subprocess.CompletedProcess([], code, out, err)


@pytest.fixture
def session(tmp_path):
    return SnapshotSession(tmp_path / "base")


def canned(session, results):
    calls = []

    def run(*args, timeout=5):
        calls.append(args)
        # A loop with no end: stop it.
        assert len(calls) <= 50, "asked without end"
        return results[min(len(calls), len(results)) - 1]

    session.run = run
    return calls


# 이것을 실패시키는 것: 마감 모양(상태 0, 빈 stdout, 빈 stderr)을 다시 묻지 않는 것(첫 빈 결과에서 단언이 깨짐).
def test_a_prompt_past_its_deadline_is_asked_again(session):
    calls = canned(session, [result(), result(), result(out=RECORD)])
    assert session.prompt() == RECORD
    assert len(calls) == 3


# 이것을 실패시키는 것: 상한 없이 묻는 것(마지막 단언 "asked without end"), 상한 뒤의 빈 결과를 통과시키는 것
# (늘 비는 제품이 통과함), 상한을 1로 줄이는 것(위 시험이 깨짐).
def test_a_prompt_that_is_always_empty_still_fails(session):
    calls = canned(session, [result()])
    with pytest.raises(AssertionError):
        session.prompt()
    assert len(calls) == SnapshotSession.PROMPT_ATTEMPTS


# 이것을 실패시키는 것: 빈 결과를 모두 다시 묻는 것(상태 1이나 stderr가 있는 빈 stdout이 가려짐).
@pytest.mark.parametrize("bad", [result(code=1), result(err=b"boom"), result(code=101, err=b"panic")])
def test_only_the_deadline_shape_is_asked_again(session, bad):
    calls = canned(session, [bad, result(out=RECORD)])
    with pytest.raises(AssertionError):
        session.prompt()
    assert len(calls) == 1
