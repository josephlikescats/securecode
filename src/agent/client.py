"""The Claude client: one place that talks to the API.

Four things this owns, each of which would otherwise be re-solved badly in
three call sites:

**Cost, measured not estimated.** Spend is computed from each response's own
``usage`` figures against a published price table. An unknown model id gives
a null cost and a warning rather than a guessed number -- the same rule the
rest of this project applies to figures in the paper.

**A budget that actually stops.** Checked before every call. When it is
reached the pass ends and says so; it does not quietly truncate its work and
report a clean result.

**A response cache.** Keyed on the full request (model, system, messages,
schema, effort), so a rerun of the same scan costs nothing and replays
identically. This is what makes the model layer tolerable in CI, where the
same commit is often scanned more than once, and it is what lets the tests
exercise the real code paths without a network.

**Refusals.** A security scanner sends the model vulnerable code and asks
about exploitation, which is exactly the shape a safety classifier may
decline. Server-side fallbacks are enabled by default so a decline is
re-run on another model inside the same call, and a decline that survives
that is raised as :class:`ModelRefused` -- which the pipeline turns into a
warning and a degraded run, never a crash and never a silent pass.

Determinism, stated honestly: sampling parameters are not available on the
current models, so two uncached calls with identical input may return
different text. The cache makes a *rerun* deterministic; it does not make
the first run reproducible. This is why no model output is allowed to decide
the exit code.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

#: Default model. The project's standing instruction is to use the most
#: capable current model unless told otherwise; this layer makes judgement
#: calls about exploitability, which is not a job for a cheap model.
DEFAULT_MODEL = "claude-opus-5-5"

#: USD per million tokens, from the published price list. Keys are exact
#: model ids -- no prefix matching, because a wrong price is worse than no
#: price. ``cache_write`` is the documented 1.25x of input.
PRICES: dict[str, dict[str, float]] = {
    "claude-opus-5-5": {"input": 4.00, "output": 20.00, "cache_read": 0.20, "cache_write": 5.00},
    "claude-opus-5": {"input": 5.00, "output": 25.00, "cache_read": 0.25, "cache_write": 6.25},
    "claude-sonnet-5-5": {"input": 2.00, "output": 10.00, "cache_read": 0.20, "cache_write": 2.50},
    "claude-haiku-5-5": {"input": 0.10, "output": 0.50, "cache_read": 0.01, "cache_write": 0.125},
    "claude-fable-5-1": {"input": 10.00, "output": 50.00, "cache_read": 0.25, "cache_write": 12.50},
}

#: The beta that enables the scalar form of server-side refusal fallbacks.
FALLBACK_BETA = "server-side-fallback-2026-07-01"


class AgentUnavailable(RuntimeError):
    """The model layer cannot run: no SDK, no credentials, or no network."""


class BudgetExhausted(RuntimeError):
    """The configured spend limit was reached before this call."""


class ModelRefused(RuntimeError):
    """The request was declined by safety classifiers, fallbacks included."""


@dataclass
class Usage:
    """What the model layer spent, accumulated across calls."""

    calls: int = 0
    cached_calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0
    model: str = DEFAULT_MODEL
    priced: bool = True
    notes: list[str] = field(default_factory=list)

    @property
    def cost_usd(self) -> Optional[float]:
        price = PRICES.get(self.model)
        if price is None:
            return None
        return round(
            (
                self.input_tokens * price["input"]
                + self.output_tokens * price["output"]
                + self.cache_read_tokens * price["cache_read"]
                + self.cache_write_tokens * price["cache_write"]
            )
            / 1_000_000,
            6,
        )

    def to_dict(self) -> dict:
        return {
            "model": self.model,
            "calls": self.calls,
            "cached_calls": self.cached_calls,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "cache_read_tokens": self.cache_read_tokens,
            "cache_write_tokens": self.cache_write_tokens,
            "cost_usd": self.cost_usd,
            "cost_measured_from": "response usage fields",
            "notes": self.notes,
        }


@dataclass
class Response:
    """One model reply, normalised across the live and cached paths."""

    text: str
    content: list = field(default_factory=list)
    stop_reason: str = "end_turn"
    usage: dict = field(default_factory=dict)
    from_cache: bool = False

    def json(self) -> Any:
        """Parse the reply as JSON.

        Used with a response format, where the API guarantees the first text
        block is valid JSON. The guard is still here because a cached file
        could have been edited by hand.
        """
        try:
            return json.loads(self.text)
        except json.JSONDecodeError as exc:
            raise ModelRefused(
                f"expected JSON from the model, got {self.text[:200]!r}"
            ) from exc


def _block_to_dict(block: Any) -> dict:
    """An SDK content block as plain JSON, losing nothing."""
    for method in ("model_dump", "dict"):
        dump = getattr(block, method, None)
        if callable(dump):
            try:
                return dump(exclude_none=True)
            except TypeError:  # pragma: no cover - older pydantic
                return dump()
    if isinstance(block, dict):
        return block
    return {"type": getattr(block, "type", "text"), "text": str(block)}


def _cache_key(request: dict) -> str:
    payload = json.dumps(request, sort_keys=True, default=str)
    return hashlib.sha256(payload.encode()).hexdigest()


class ClaudeClient:
    """A small, cached, budgeted wrapper over the Messages API.

    A manual request path rather than the SDK's tool runner, for three
    reasons worth recording: the budget has to be enforced between turns,
    every request/response pair has to be cacheable for replay, and the
    tests have to run the real code with no network. The runner owns the
    history and does not expose those seams.
    """

    def __init__(
        self,
        model: Optional[str] = None,
        *,
        budget_usd: float = 1.0,
        cache_dir: Optional[str] = ".securecode-cache",
        transport: Optional[Callable[[dict], Response]] = None,
        effort: str = "medium",
        max_tokens: int = 8000,
    ) -> None:
        self.model = model or DEFAULT_MODEL
        self.budget_usd = budget_usd
        self.cache_dir = cache_dir
        self.effort = effort
        self.max_tokens = max_tokens
        self.usage = Usage(model=self.model)
        if self.model not in PRICES:
            self.usage.priced = False
            self.usage.notes.append(
                f"no published price on record for {self.model}, so spend is "
                f"reported as null rather than estimated"
            )
        self._transport = transport or self._live_transport
        self._client = None

    # -- the live path -----------------------------------------------------

    def _sdk(self):
        if self._client is not None:
            return self._client
        try:
            import anthropic
        except ImportError as exc:  # pragma: no cover - environment dependent
            raise AgentUnavailable(
                "the anthropic package is not installed; install it with "
                "`pip install anthropic` or run with --mode engine"
            ) from exc
        try:
            # No api_key argument on purpose. The SDK resolves an API key, an
            # auth token or an `ant auth login` profile in that order, so an
            # unset ANTHROPIC_API_KEY does not mean there are no credentials.
            self._client = anthropic.Anthropic()
        except Exception as exc:  # noqa: BLE001
            raise AgentUnavailable(f"cannot construct the Claude client: {exc}") from exc
        return self._client

    def _live_transport(self, request: dict) -> Response:
        # _sdk() first, and the import after it: it is the only thing that
        # turns a missing package into AgentUnavailable with an install
        # hint. Importing here first would raise a bare ModuleNotFoundError
        # out of the pass, which is the most common way to run this layer
        # wrong and so the one that most needs a readable message.
        client = self._sdk()
        import anthropic
        try:
            message = client.beta.messages.create(
                betas=[FALLBACK_BETA],
                fallbacks="default",
                **request,
            )
        except anthropic.AuthenticationError as exc:
            raise AgentUnavailable(
                "Claude rejected the credentials. Set ANTHROPIC_API_KEY, or "
                "run `ant auth login`, or scan with --mode engine."
            ) from exc
        except anthropic.PermissionDeniedError as exc:
            raise AgentUnavailable(f"the credential lacks permission: {exc}") from exc
        except anthropic.NotFoundError as exc:
            raise AgentUnavailable(
                f"no such model {request.get('model')!r}: {exc}"
            ) from exc
        except anthropic.RateLimitError as exc:
            raise AgentUnavailable(f"rate limited by the Claude API: {exc}") from exc
        except anthropic.APIStatusError as exc:
            raise AgentUnavailable(f"Claude API error {exc.status_code}: {exc}") from exc
        except anthropic.APIConnectionError as exc:
            raise AgentUnavailable(f"cannot reach the Claude API: {exc}") from exc

        if message.stop_reason == "refusal":
            category = getattr(getattr(message, "stop_details", None), "category", None)
            raise ModelRefused(
                f"the request was declined by safety classifiers"
                f"{f' (category {category})' if category else ''}, and the "
                f"server-side fallback did not produce an answer"
            )

        text = "".join(
            block.text for block in message.content if getattr(block, "type", "") == "text"
        )
        usage = message.usage
        return Response(
            text=text,
            # Blocks are kept as plain JSON, with every field the SDK gave
            # us. Two reasons: the cache has to be able to replay a tool
            # loop, and an assistant turn echoed back to the API must carry
            # its thinking blocks unchanged -- including the signature, which
            # a hand-built dict would drop.
            content=[_block_to_dict(block) for block in message.content],
            stop_reason=message.stop_reason or "end_turn",
            usage={
                "input_tokens": getattr(usage, "input_tokens", 0) or 0,
                "output_tokens": getattr(usage, "output_tokens", 0) or 0,
                "cache_read_input_tokens": getattr(usage, "cache_read_input_tokens", 0) or 0,
                "cache_creation_input_tokens": getattr(
                    usage, "cache_creation_input_tokens", 0
                )
                or 0,
            },
        )

    # -- cache -------------------------------------------------------------

    def _cache_path(self, key: str) -> Optional[str]:
        if not self.cache_dir:
            return None
        return os.path.join(self.cache_dir, f"{key}.json")

    def _cache_read(self, key: str) -> Optional[Response]:
        path = self._cache_path(key)
        if not path or not os.path.exists(path):
            return None
        try:
            with open(path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, json.JSONDecodeError):
            # A corrupt cache entry is a cache miss, never an error: the
            # cache is an optimisation and must not be able to break a scan.
            return None
        return Response(
            text=data.get("text", ""),
            content=data.get("content", []),
            stop_reason=data.get("stop_reason", "end_turn"),
            usage=data.get("usage", {}),
            from_cache=True,
        )

    def _cache_write(self, key: str, response: Response) -> None:
        path = self._cache_path(key)
        if not path:
            return
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8", newline="\n") as handle:
                json.dump(
                    {
                        "text": response.text,
                        "content": response.content,
                        "stop_reason": response.stop_reason,
                        "usage": response.usage,
                        "model": self.model,
                    },
                    handle,
                    indent=2,
                )
        except OSError:
            pass  # an unwritable cache is not a scan failure

    # -- the one entry point -----------------------------------------------

    def ask(
        self,
        system: str,
        messages: list[dict],
        *,
        schema: Optional[dict] = None,
        tools: Optional[list[dict]] = None,
        effort: Optional[str] = None,
        max_tokens: Optional[int] = None,
    ) -> Response:
        """One request. Cached, budgeted, and priced from the response."""
        spent = self.usage.cost_usd
        if spent is not None and spent >= self.budget_usd:
            raise BudgetExhausted(
                f"spend reached ${spent:.4f} of the ${self.budget_usd:.2f} "
                f"budget after {self.usage.calls} call(s)"
            )

        request: dict = {
            "model": self.model,
            "max_tokens": max_tokens or self.max_tokens,
            # The stable half of the prompt is cached: the instructions and
            # the rule catalogue do not change between findings, and they are
            # the bulk of the input. Volatile content goes in `messages`,
            # after the breakpoint, which is what keeps the prefix reusable.
            "system": [
                {
                    "type": "text",
                    "text": system,
                    "cache_control": {"type": "ephemeral"},
                }
            ],
            # A copy. The request is the cache key and the record of what was
            # sent, and a caller that keeps appending to its own history list
            # -- which the repair pass does, between attempts -- would
            # otherwise retroactively change both.
            "messages": list(messages),
            "output_config": {"effort": effort or self.effort},
        }
        if schema is not None:
            request["output_config"]["format"] = {
                "type": "json_schema",
                "schema": schema,
            }
        if tools:
            request["tools"] = tools

        key = _cache_key(request)
        cached = self._cache_read(key)
        if cached is not None:
            self.usage.cached_calls += 1
            return cached

        response = self._transport(request)
        self.usage.calls += 1
        self.usage.input_tokens += response.usage.get("input_tokens", 0)
        self.usage.output_tokens += response.usage.get("output_tokens", 0)
        self.usage.cache_read_tokens += response.usage.get("cache_read_input_tokens", 0)
        self.usage.cache_write_tokens += response.usage.get(
            "cache_creation_input_tokens", 0
        )
        self._cache_write(key, response)
        return response

    def remaining_usd(self) -> Optional[float]:
        spent = self.usage.cost_usd
        if spent is None:
            return None
        return max(0.0, self.budget_usd - spent)
