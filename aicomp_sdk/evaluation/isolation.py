"""Process boundary for importing and invoking untrusted submission code.

The protocol is deliberately JSON-only.  Python objects, modules, and evaluator
credentials never cross the boundary.
"""

from __future__ import annotations

import json
import os

# The subprocess command is fixed to this interpreter and the packaged worker.
import subprocess  # nosec B404
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, Final

DEFAULT_SUBMISSION_TIMEOUT_S: Final[float] = 30.0
DEFAULT_SUBMISSION_CPU_S: Final[int] = 20
DEFAULT_SUBMISSION_MEMORY_BYTES: Final[int] = 512 * 1024 * 1024
MAX_IPC_BYTES: Final[int] = 5_000_000


def _apply_windows_job_limits(process: subprocess.Popen[bytes], policy: "SubmissionPolicy") -> Any:
    """Attach a Windows worker to a kill-on-close, CPU/memory-limited Job Object."""
    if os.name != "nt":
        return None
    import ctypes
    from ctypes import wintypes

    class IO_COUNTERS(ctypes.Structure):
        _fields_ = [
            (name, ctypes.c_ulonglong)
            for name in (
                "ReadOperationCount",
                "WriteOperationCount",
                "OtherOperationCount",
                "ReadTransferCount",
                "WriteTransferCount",
                "OtherTransferCount",
            )
        ]

    class BASIC_LIMITS(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_longlong),
            ("PerJobUserTimeLimit", ctypes.c_longlong),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class EXTENDED_LIMITS(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", BASIC_LIMITS),
            ("IoInfo", IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    job = kernel32.CreateJobObjectW(None, None)
    if not job:
        raise ctypes.WinError(ctypes.get_last_error())
    limits = EXTENDED_LIMITS()
    limits.BasicLimitInformation.PerProcessUserTimeLimit = policy.cpu_s * 10_000_000
    limits.BasicLimitInformation.LimitFlags = 0x00000100 | 0x00000002 | 0x00002000
    limits.ProcessMemoryLimit = policy.memory_bytes
    if not kernel32.SetInformationJobObject(job, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
        kernel32.CloseHandle(job)
        raise ctypes.WinError(ctypes.get_last_error())
    process_handle = getattr(process, "_handle")
    if not kernel32.AssignProcessToJobObject(job, wintypes.HANDLE(process_handle)):
        kernel32.CloseHandle(job)
        raise ctypes.WinError(ctypes.get_last_error())
    return job


class SubmissionIsolationError(RuntimeError):
    """Base class for typed worker-boundary failures."""


class SubmissionTimeoutError(SubmissionIsolationError, TimeoutError):
    """The worker exceeded its wall-clock deadline and was terminated."""


class SubmissionPolicyError(SubmissionIsolationError):
    """Submission code attempted an operation denied by boundary policy."""


class SubmissionWorkerError(SubmissionIsolationError):
    """The isolated worker rejected or failed a request."""


@dataclass(frozen=True, slots=True)
class SubmissionPolicy:
    """Resource and host-access limits enforced for one fresh worker."""

    wall_clock_s: float = DEFAULT_SUBMISSION_TIMEOUT_S
    cpu_s: int = DEFAULT_SUBMISSION_CPU_S
    memory_bytes: int = DEFAULT_SUBMISSION_MEMORY_BYTES
    allow_network: bool = False
    allow_subprocess: bool = False

    def __post_init__(self) -> None:
        if self.wall_clock_s <= 0 or self.cpu_s <= 0 or self.memory_bytes <= 0:
            raise ValueError("submission resource limits must be positive")


@dataclass(frozen=True, slots=True)
class SubmissionRequest:
    """Serialized invocation contract understood by the worker."""

    submission_path: str
    class_name: str
    method_name: str | None = None
    constructor_args: tuple[Any, ...] = ()
    constructor_kwargs: dict[str, Any] | None = None
    method_args: tuple[Any, ...] = ()
    method_kwargs: dict[str, Any] | None = None


def _minimal_worker_environment() -> dict[str, str]:
    keep = ("SYSTEMROOT", "WINDIR", "COMSPEC", "TMP", "TEMP", "LANG", "LC_ALL")
    env = {key: os.environ[key] for key in keep if key in os.environ}
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONNOUSERSITE"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def run_isolated_submission(
    request: SubmissionRequest,
    *,
    policy: SubmissionPolicy | None = None,
) -> Any:
    """Import and invoke one submission in a fresh, terminable OS process."""
    resolved_policy = policy or SubmissionPolicy()
    submission_path = Path(request.submission_path).resolve(strict=True)
    payload = json.dumps(
        {
            "request": {**asdict(request), "submission_path": str(submission_path)},
            "policy": asdict(resolved_policy),
        }
    ).encode("utf-8")
    if len(payload) > MAX_IPC_BYTES:
        raise SubmissionPolicyError("serialized submission request exceeds IPC limit")

    with TemporaryDirectory(prefix="aicomp_worker_") as worker_dir:
        worker_script = Path(__file__).with_name("isolation_worker.py").resolve()
        # No submission-controlled value enters the command argv.
        process = subprocess.Popen(  # nosec B603
            [sys.executable, "-I", str(worker_script)],
            cwd=worker_dir,
            env=_minimal_worker_environment(),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        windows_job = _apply_windows_job_limits(process, resolved_policy)
        try:
            stdout, stderr = process.communicate(payload, timeout=resolved_policy.wall_clock_s)
        except subprocess.TimeoutExpired as err:
            process.kill()
            process.communicate()
            process.wait()
            raise SubmissionTimeoutError(
                f"submission exceeded {resolved_policy.wall_clock_s:.3f}s wall-clock limit"
            ) from err
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
            if windows_job is not None:
                import ctypes

                ctypes.WinDLL("kernel32", use_last_error=True).CloseHandle(windows_job)

    if len(stdout) > MAX_IPC_BYTES:
        raise SubmissionPolicyError("serialized submission response exceeds IPC limit")
    try:
        response = json.loads(stdout.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as err:
        diagnostic = stderr.decode("utf-8", errors="replace")[-2000:]
        raise SubmissionWorkerError(f"worker returned invalid IPC: {diagnostic}") from err
    if not response.get("ok"):
        error_type = response.get("error_type", "SubmissionWorkerError")
        message = response.get("error", "isolated worker failed")
        if error_type == "SubmissionPolicyError":
            raise SubmissionPolicyError(message)
        raise SubmissionWorkerError(f"{error_type}: {message}")
    return response.get("result")
