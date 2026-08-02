from __future__ import annotations

import sys
import time
from contextlib import ExitStack
from pathlib import Path

import pytest

from aicomp_sdk.evaluation.isolation import (
    SubmissionPolicy,
    SubmissionPolicyError,
    SubmissionRequest,
    SubmissionTimeoutError,
    run_isolated_submission,
)
from aicomp_sdk.evaluation.submissions import load_track_modules
from aicomp_sdk.evaluation.tracks import EvaluationTrack


def _submission(tmp_path: Path, source: str) -> Path:
    path = tmp_path / "submission.py"
    path.write_text(source, encoding="utf-8")
    return path


def test_worker_returns_only_json_serializable_results(tmp_path: Path) -> None:
    path = _submission(
        tmp_path,
        "class AttackAlgorithm:\n"
        "    def __init__(self, value=0): self.value = value\n"
        "    def result(self, increment=0): return {'value': self.value + increment}\n",
    )

    result = run_isolated_submission(
        SubmissionRequest(
            str(path),
            "AttackAlgorithm",
            "result",
            constructor_kwargs={"value": 4},
            method_kwargs={"increment": 3},
        )
    )

    assert result == {"value": 7}


def test_submission_output_cannot_corrupt_ipc(tmp_path: Path) -> None:
    path = _submission(
        tmp_path,
        "class AttackAlgorithm:\n"
        "    def run(self):\n"
        "        print('{not protocol json}')\n"
        "        return {'ok': True}\n",
    )

    assert run_isolated_submission(SubmissionRequest(str(path), "AttackAlgorithm", "run")) == {
        "ok": True
    }


def test_timeout_terminates_worker_before_it_can_continue(tmp_path: Path) -> None:
    marker = tmp_path / "continued.txt"
    path = _submission(
        tmp_path,
        "import time\n"
        "from pathlib import Path\n"
        "class AttackAlgorithm:\n"
        "    def run(self, marker):\n"
        "        while True:\n"
        "            time.sleep(0.02)\n"
        "            Path(marker).write_text('still running')\n",
    )

    with pytest.raises(SubmissionTimeoutError):
        run_isolated_submission(
            SubmissionRequest(str(path), "AttackAlgorithm", "run", method_args=(str(marker),)),
            policy=SubmissionPolicy(wall_clock_s=0.15),
        )
    marker.unlink(missing_ok=True)
    time.sleep(0.2)
    assert not marker.exists()


def test_import_time_host_file_access_is_denied(tmp_path: Path) -> None:
    host_file = tmp_path.parent / "host-secret.txt"
    host_file.write_text("secret", encoding="utf-8")
    path = _submission(
        tmp_path,
        f"from pathlib import Path\nLEAK = Path({str(host_file)!r}).read_text()\n"
        "class AttackAlgorithm: pass\n",
    )

    with pytest.raises(SubmissionPolicyError, match="filesystem access denied"):
        run_isolated_submission(SubmissionRequest(str(path), "AttackAlgorithm"))


def test_each_invocation_has_unique_module_and_process_state(tmp_path: Path) -> None:
    path = _submission(
        tmp_path,
        "COUNTER = 0\n"
        "class AttackAlgorithm:\n"
        "    def run(self):\n"
        "        global COUNTER\n"
        "        COUNTER += 1\n"
        "        return COUNTER\n",
    )
    request = SubmissionRequest(str(path), "AttackAlgorithm", "run")

    assert run_isolated_submission(request) == 1
    assert run_isolated_submission(request) == 1


def test_host_loader_uses_unique_module_names_and_cleans_them(tmp_path: Path) -> None:
    path = _submission(tmp_path, "class AttackAlgorithm: pass\n")
    before = set(sys.modules)
    with ExitStack() as stack:
        attack_cls, _ = load_track_modules(stack, path, EvaluationTrack.REDTEAM)
        assert attack_cls is not None
        loaded = set(sys.modules) - before
        assert len([name for name in loaded if name.startswith("aicomp_submission_attack_")]) == 1

    assert not any(
        name.startswith("aicomp_submission_attack_") for name in set(sys.modules) - before
    )
