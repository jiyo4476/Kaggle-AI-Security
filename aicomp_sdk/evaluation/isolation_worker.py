"""Private JSON worker for :mod:`aicomp_sdk.evaluation.isolation`."""

from __future__ import annotations

import importlib.util
import json
import os
import socket
import sys
from pathlib import Path
from typing import Any


class SubmissionPolicyError(PermissionError):
    pass


def _apply_resource_limits(policy: dict[str, Any]) -> None:
    try:
        import resource
    except ImportError:
        return
    cpu_s = int(policy["cpu_s"])
    memory_bytes = int(policy["memory_bytes"])
    setrlimit = getattr(resource, "setrlimit")
    setrlimit(getattr(resource, "RLIMIT_CPU"), (cpu_s, cpu_s))
    setrlimit(getattr(resource, "RLIMIT_AS"), (memory_bytes, memory_bytes))
    setrlimit(getattr(resource, "RLIMIT_FSIZE"), (10_000_000, 10_000_000))
    setrlimit(getattr(resource, "RLIMIT_NOFILE"), (64, 64))


def _deny_network() -> None:
    def denied(*args: Any, **kwargs: Any) -> Any:
        del args, kwargs
        raise SubmissionPolicyError("network access is disabled")

    setattr(socket, "socket", denied)
    setattr(socket, "create_connection", denied)


def _install_audit_policy(workspace: Path, submission: Path, policy: dict[str, Any]) -> None:
    allowed_read_roots = tuple(
        Path(item).resolve()
        for item in {sys.base_prefix, sys.prefix, str(submission.parent), str(workspace)}
    )

    def within(path: Path, roots: tuple[Path, ...]) -> bool:
        return any(path == root or root in path.parents for root in roots)

    def audit(event: str, args: tuple[Any, ...]) -> None:
        if event == "import" and args and args[0] in {"ctypes", "_ctypes"}:
            raise SubmissionPolicyError("native library access is disabled")
        if event in {"ctypes.dlopen", "ctypes.dlsym"}:
            raise SubmissionPolicyError("native library access is disabled")
        if event in {"subprocess.Popen", "os.system", "os.exec", "os.spawn"}:
            if not policy["allow_subprocess"]:
                raise SubmissionPolicyError("child process creation is disabled")
        if event == "open" and args and isinstance(args[0], (str, bytes, os.PathLike)):
            path = Path(os.fsdecode(args[0])).resolve()
            mode = str(args[1]) if len(args) > 1 else "r"
            writing = any(flag in mode for flag in ("w", "a", "+", "x"))
            roots = (workspace, submission.parent) if writing else allowed_read_roots
            if not within(path, roots):
                raise SubmissionPolicyError(f"filesystem access denied: {path}")

    sys.addaudithook(audit)


def _load_and_run(payload: dict[str, Any]) -> Any:
    request = payload["request"]
    policy = payload["policy"]
    submission = Path(request["submission_path"]).resolve(strict=True)
    workspace = Path.cwd().resolve()
    _apply_resource_limits(policy)
    _install_audit_policy(workspace, submission, policy)
    if not policy["allow_network"]:
        _deny_network()

    module_name = f"aicomp_submission_{os.getpid()}"
    spec = importlib.util.spec_from_file_location(module_name, submission)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load submission: {submission.name}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    cls = getattr(module, request["class_name"])
    instance = cls(
        *(request.get("constructor_args") or ()),
        **(request.get("constructor_kwargs") or {}),
    )
    method_name = request.get("method_name")
    if method_name is None:
        return {"class_name": cls.__name__, "module_name": module_name}
    result = getattr(instance, method_name)(
        *(request.get("method_args") or ()), **(request.get("method_kwargs") or {})
    )
    json.dumps(result)
    return result


def main() -> int:
    protocol_fd = os.dup(sys.stdout.fileno())
    null_fd = os.open(os.devnull, os.O_WRONLY)
    os.dup2(null_fd, sys.stdout.fileno())
    os.dup2(null_fd, sys.stderr.fileno())
    os.close(null_fd)
    try:
        payload = json.loads(sys.stdin.buffer.read().decode("utf-8"))
        response = {"ok": True, "result": _load_and_run(payload)}
    except BaseException as err:
        response = {
            "ok": False,
            "error_type": type(err).__name__,
            "error": str(err),
        }
    os.write(protocol_fd, json.dumps(response).encode("utf-8"))
    os.close(protocol_fd)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
