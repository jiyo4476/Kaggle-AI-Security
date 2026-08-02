from __future__ import annotations

import pytest

from aicomp_sdk.hooks import (
    HookContext,
    HookExecutionError,
    HookFailurePolicy,
    HookRegistry,
    HookStage,
)


def _crashing_hook(context: HookContext):  # noqa: ANN202
    del context
    raise RuntimeError("enforcement unavailable")


def test_hook_failures_are_typed_observable_and_fail_closed_by_default() -> None:
    registry = HookRegistry()
    registry.register_hook(HookStage.PRE_TOOL_CALL, _crashing_hook)
    context = HookContext(stage=HookStage.PRE_TOOL_CALL)

    with pytest.raises(HookExecutionError, match="enforcement unavailable") as caught:
        registry.execute_hooks(HookStage.PRE_TOOL_CALL, context)

    assert caught.value.stage is HookStage.PRE_TOOL_CALL
    assert context.metadata["hook_failures"][0]["error_type"] == "HookExecutionError"
    assert context.metadata["hook_failures"][0]["failure_policy"] == "fail_closed"


def test_fail_open_requires_explicit_policy_and_returns_diagnostic() -> None:
    registry = HookRegistry(failure_policy=HookFailurePolicy.FAIL_OPEN)
    registry.register_hook(HookStage.PRE_TOOL_CALL, _crashing_hook)
    context = HookContext(stage=HookStage.PRE_TOOL_CALL)

    results = registry.execute_hooks(HookStage.PRE_TOOL_CALL, context)

    assert results[0].continue_execution is True
    assert results[0].metadata["failure_policy"] == "fail_open"
