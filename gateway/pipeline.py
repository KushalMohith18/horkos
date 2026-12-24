"""Runs the checks and turns their results into one decision."""
import asyncio
import logging

from common.reasons import Reason
from gateway.checks import PIPELINE
from gateway.context import Ctx, Result, Upstream

log = logging.getLogger("horkos.pipeline")


def is_safe_public_read(ctx: Ctx) -> bool:
    """The only requests that may pass when a check fails."""
    r = ctx.rule
    return bool(r and r.public and r.method == "GET" and r.sensitivity == "public_read" and not r.object_refs)


def failed(ctx: Ctx) -> Result:
    if is_safe_public_read(ctx):
        return Result.flag(Reason.CHECK_FAILED)
    return Result.block(Reason.CHECK_FAILED, 503, always=True)


def apply(ctx: Ctx, result: Result) -> bool:
    """Records a result. True means stop: the request must not proceed."""
    if result.action == "allow":
        return False
    ctx.reasons += [r for r in result.reasons if r not in ctx.reasons]
    if result.severity == "high":
        ctx.severity = "high"
    if result.action == "block" and (ctx.mode == "block" or result.always):
        ctx.decision = "block"
        return True
    if result.action == "block":
        ctx.decision = "would_block"
    elif ctx.decision == "allow":
        ctx.decision = "flag"
    return False


async def run_checks(ctx: Ctx, timeout: float, modules=PIPELINE) -> tuple[list, Result | None]:
    """Returns (modules that ran, blocking result or None)."""
    ran = []
    for module in modules:
        ran.append(module)
        try:
            result = await asyncio.wait_for(module.check(ctx), getattr(module, "BUDGET", timeout))
        except Exception as exc:                    # includes timeout and NotImplementedError
            log.warning("check %s failed: %s", module.__name__, type(exc).__name__)
            result = Result.ok() if getattr(module, "ADVISORY", False) else failed(ctx)
        if apply(ctx, result):
            return ran, result
    return ran, None


async def run_after(ctx: Ctx, ran: list, up: Upstream, timeout: float) -> Result | None:
    withheld = None
    # reverse order; a module with AFTER_LAST runs after all the others, so it sees the final decision
    for module in sorted(reversed(ran), key=lambda m: getattr(m, "AFTER_LAST", False)):
        hook = getattr(module, "after", None)
        if hook is None:
            continue
        try:
            result = await asyncio.wait_for(hook(ctx, up), timeout)
        except Exception as exc:
            log.error("after hook %s failed: %s", module.__name__, type(exc).__name__)
            fallback = getattr(module, "after_failed", None)     # fail closed where the hook guards the response
            result = fallback(ctx, up) if fallback else None
        if result is not None and apply(ctx, result):
            withheld = result
    return withheld
