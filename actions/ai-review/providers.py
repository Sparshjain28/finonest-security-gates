"""Model providers for the AI review: Anthropic (Claude), OpenAI and Google Gemini.

Every provider does the same job: send the system prompt and the diff, force the model to call
the `report_findings` tool, and return (findings, {"in": tokens, "out": tokens}).

Rules that hold for all providers:
- API keys come only from environment variables (ANTHROPIC_API_KEY, OPENAI_API_KEY,
  GEMINI_API_KEY). They are never read from config files and never logged.
- A reply without the findings call is an ERROR, not "no findings". Silence must never look like
  a clean review.
- Which provider and endpoint is used is decided in the central config, so a project cannot send
  its code somewhere else.
"""
from __future__ import annotations

import json
import os


class ProviderError(Exception):
    """Misconfiguration, or a reply that cannot be trusted."""


def _key(var: str) -> str:
    value = os.environ.get(var, "").strip()
    if not value:
        raise ProviderError(f"{var} is not set. Put it in the secret store or the runner's environment.")
    return value


def _tool_args(raw, who: str) -> dict:
    if isinstance(raw, dict):
        return raw
    try:
        return json.loads(raw or "{}")
    except json.JSONDecodeError as e:
        raise ProviderError(f"{who}: tool arguments were not valid JSON (reply cut off?)") from e


def _findings(args, who: str) -> list:
    found = args.get("findings") if isinstance(args, dict) else None
    if not isinstance(found, list):
        raise ProviderError(f"{who}: the reply had no findings list")
    return found


# --------------------------------------------------------------------------- Anthropic
class AnthropicProvider:
    name = "anthropic"

    def __init__(self, client=None, base_url: str | None = None):
        if client is None:
            import anthropic  # lazy: keeps unit tests offline
            client = anthropic.Anthropic(api_key=_key("ANTHROPIC_API_KEY"), base_url=base_url or None,
                                         max_retries=3)
        self.client = client

    def run(self, model: str, system: str, user: str, tool: dict, max_tokens: int):
        resp = self.client.messages.create(
            model=model, max_tokens=max_tokens, system=system, tools=[tool],
            tool_choice={"type": "tool", "name": tool["name"]},
            messages=[{"role": "user", "content": user}],
        )
        usage = {"in": getattr(resp.usage, "input_tokens", 0) or 0,
                 "out": getattr(resp.usage, "output_tokens", 0) or 0}
        for block in resp.content:
            if getattr(block, "type", "") == "tool_use" and block.name == tool["name"]:
                return _findings(_tool_args(block.input, self.name), self.name), usage
        raise ProviderError(f"anthropic: no {tool['name']} call (stop_reason={getattr(resp, 'stop_reason', '?')})")


# --------------------------------------------------------------------------- OpenAI
class OpenAIProvider:
    """Uses the Responses API. OpenAI's current models need it for tool calling.

    `store=False` asks OpenAI not to keep the response, so the diff is not retained as a stored object.
    `base_url` also lets you point at an OpenAI-compatible gateway or a self-hosted model server.
    """
    name = "openai"

    def __init__(self, client=None, base_url: str | None = None):
        if client is None:
            import openai  # lazy
            client = openai.OpenAI(api_key=_key("OPENAI_API_KEY"), base_url=base_url or None, max_retries=3)
        self.client = client

    def run(self, model: str, system: str, user: str, tool: dict, max_tokens: int):
        fn = {"type": "function", "name": tool["name"], "description": tool["description"],
              "parameters": tool["input_schema"], "strict": False}
        resp = self.client.responses.create(
            model=model, instructions=system, input=user, tools=[fn],
            tool_choice={"type": "function", "name": tool["name"]},
            max_output_tokens=max_tokens, store=False,
        )
        usage = {"in": getattr(resp.usage, "input_tokens", 0) or 0,
                 "out": getattr(resp.usage, "output_tokens", 0) or 0}
        for item in resp.output or []:
            if getattr(item, "type", "") == "function_call" and item.name == tool["name"]:
                return _findings(_tool_args(item.arguments, self.name), self.name), usage
        details = getattr(resp, "incomplete_details", None)
        reason = getattr(details, "reason", None) or getattr(resp, "status", "?")
        raise ProviderError(f"openai: no {tool['name']} call (status/reason={reason})")


# --------------------------------------------------------------------------- Gemini
class GeminiProvider:
    name = "gemini"

    def __init__(self, client=None, base_url: str | None = None):
        if client is None:
            from google import genai  # lazy
            from google.genai import types
            opts = {}
            if base_url:
                opts["base_url"] = base_url
            retry = getattr(types, "HttpRetryOptions", None)
            if retry:
                opts["retry_options"] = retry(attempts=4)
            client = genai.Client(api_key=_key("GEMINI_API_KEY"), http_options=types.HttpOptions(**opts))
        self.client = client

    def run(self, model: str, system: str, user: str, tool: dict, max_tokens: int):
        from google.genai import types
        decl = types.FunctionDeclaration(name=tool["name"], description=tool["description"],
                                         parameters_json_schema=tool["input_schema"])
        config = types.GenerateContentConfig(
            system_instruction=system,
            tools=[types.Tool(function_declarations=[decl])],
            tool_config=types.ToolConfig(function_calling_config=types.FunctionCallingConfig(
                mode="ANY", allowed_function_names=[tool["name"]])),
            automatic_function_calling=types.AutomaticFunctionCallingConfig(disable=True),
            max_output_tokens=max_tokens,
        )
        resp = self.client.models.generate_content(model=model, contents=user, config=config)
        meta = getattr(resp, "usage_metadata", None)
        usage = {"in": getattr(meta, "prompt_token_count", 0) or 0,
                 "out": (getattr(meta, "candidates_token_count", 0) or 0)
                        + (getattr(meta, "thoughts_token_count", 0) or 0)}
        for call in resp.function_calls or []:
            if call.name == tool["name"]:
                return _findings(_tool_args(call.args, self.name), self.name), usage
        raise ProviderError(f"gemini: no {tool['name']} call")


PROVIDERS = {"anthropic": AnthropicProvider, "openai": OpenAIProvider, "gemini": GeminiProvider}


def get_provider(cfg: dict):
    name = cfg.get("provider")
    if name not in PROVIDERS:
        raise ProviderError(f"config: provider must be one of {sorted(PROVIDERS)}, got {name!r}")
    base_url = ((cfg.get("endpoints") or {}).get(name) or "").strip() or None
    return PROVIDERS[name](base_url=base_url)


def resolve_models(cfg: dict, tiers) -> dict:
    """Return {tier: model id} for the chosen provider. Fail loudly when an id is missing."""
    name = cfg.get("provider")
    table = (cfg.get("models") or {}).get(name) or {}
    out = {}
    for tier in sorted(set(tiers)):
        model = str(table.get(tier) or "").strip()
        if not model:
            raise ProviderError(f"config: models.{name}.{tier} is empty. Set the model id your account has.")
        out[tier] = model
    return out
