"""Provider tests. The REAL OpenAI, Anthropic and Gemini SDKs run against a fake HTTP server
(httpx MockTransport), so request building and reply parsing are checked end to end without
network or keys. What this cannot prove is that a live model accepts our schema: run
actions/ai-review/selftest.py once with a real key for that."""
import json

import httpx
import pytest

import providers
import run_review as rr

FINDING = {"severity": "High", "category": "CWE-89", "title": "SQL injection", "file": "a.py", "line": 3,
           "evidence": "x", "explanation": "e", "fix": "f"}


def fake_http(module, reply, seen):
    def handler(request):
        seen["method"], seen["path"], seen["body"] = request.method, request.url.path, json.loads(request.content)
        return module.Response(200, json=reply)
    return module.Client(transport=module.MockTransport(handler))


# ----------------------------------------------------------------------------- OpenAI
def openai_client(reply, seen):
    import openai
    return openai.OpenAI(api_key="test", http_client=fake_http(httpx, reply, seen))


def openai_reply(arguments):
    return {"id": "resp_1", "object": "response", "created_at": 1, "status": "completed", "model": "m",
            "output": [{"type": "function_call", "id": "fc_1", "call_id": "c1", "name": "report_findings",
                        "arguments": arguments, "status": "completed"}],
            "usage": {"input_tokens": 11, "output_tokens": 7, "total_tokens": 18}}


def test_openai_request_and_reply():
    seen = {}
    p = providers.OpenAIProvider(client=openai_client(openai_reply(json.dumps({"findings": [FINDING]})), seen))
    found, usage = p.run("gpt-test", "SYSTEM TEXT", "USER TEXT", rr.FINDINGS_TOOL, 1234)
    assert found == [FINDING] and usage == {"in": 11, "out": 7}
    b = seen["body"]
    assert seen["method"] == "POST" and seen["path"].endswith("/responses")
    assert b["model"] == "gpt-test" and b["instructions"] == "SYSTEM TEXT" and b["input"] == "USER TEXT"
    assert b["tool_choice"] == {"type": "function", "name": "report_findings"}
    assert b["tools"][0]["name"] == "report_findings" and b["tools"][0]["parameters"]["required"] == ["findings"]
    assert b["store"] is False and b["max_output_tokens"] == 1234


def test_openai_reply_without_the_call_is_an_error_not_a_clean_review():
    seen = {}
    reply = openai_reply("{}")
    reply["output"] = [{"type": "message", "id": "m1", "role": "assistant", "status": "completed",
                        "content": [{"type": "output_text", "text": "Looks fine to me", "annotations": []}]}]
    p = providers.OpenAIProvider(client=openai_client(reply, seen))
    with pytest.raises(providers.ProviderError, match="no report_findings call"):
        p.run("m", "s", "u", rr.FINDINGS_TOOL, 100)


def test_openai_cut_off_arguments_are_an_error():
    p = providers.OpenAIProvider(client=openai_client(openai_reply('{"findings": [{"severity": "Hi'), {}))
    with pytest.raises(providers.ProviderError, match="not valid JSON"):
        p.run("m", "s", "u", rr.FINDINGS_TOOL, 100)


# ----------------------------------------------------------------------------- Anthropic
def test_anthropic_request_and_reply():
    import anthropic
    import httpx2
    seen = {}
    reply = {"id": "msg_1", "type": "message", "role": "assistant", "model": "m", "stop_reason": "tool_use",
             "stop_sequence": None, "usage": {"input_tokens": 11, "output_tokens": 7},
             "content": [{"type": "tool_use", "id": "tu_1", "name": "report_findings",
                          "input": {"findings": [FINDING]}}]}
    client = anthropic.Anthropic(api_key="test", http_client=fake_http(httpx2, reply, seen))
    found, usage = providers.AnthropicProvider(client=client).run("claude-test", "SYS", "USER", rr.FINDINGS_TOOL, 500)
    assert found == [FINDING] and usage == {"in": 11, "out": 7}
    b = seen["body"]
    assert seen["path"].endswith("/messages") and b["model"] == "claude-test" and b["system"] == "SYS"
    assert b["tool_choice"] == {"type": "tool", "name": "report_findings"}
    assert b["messages"] == [{"role": "user", "content": "USER"}] and b["max_tokens"] == 500


def test_anthropic_text_only_reply_is_an_error():
    import anthropic
    import httpx2
    reply = {"id": "msg_1", "type": "message", "role": "assistant", "model": "m", "stop_reason": "max_tokens",
             "stop_sequence": None, "usage": {"input_tokens": 1, "output_tokens": 1},
             "content": [{"type": "text", "text": "cut"}]}
    client = anthropic.Anthropic(api_key="test", http_client=fake_http(httpx2, reply, {}))
    with pytest.raises(providers.ProviderError, match="stop_reason=max_tokens"):
        providers.AnthropicProvider(client=client).run("m", "s", "u", rr.FINDINGS_TOOL, 10)


# ----------------------------------------------------------------------------- Gemini
def gemini_client(reply, seen):
    from google import genai
    from google.genai import types
    return genai.Client(api_key="test", http_options=types.HttpOptions(httpx_client=fake_http(httpx, reply, seen)))


def test_gemini_request_and_reply_counts_thinking_tokens():
    seen = {}
    reply = {"candidates": [{"content": {"role": "model", "parts": [
        {"functionCall": {"name": "report_findings", "args": {"findings": [FINDING]}}}]}, "finishReason": "STOP"}],
        "usageMetadata": {"promptTokenCount": 11, "candidatesTokenCount": 7, "thoughtsTokenCount": 3,
                          "totalTokenCount": 21}}
    found, usage = providers.GeminiProvider(client=gemini_client(reply, seen)).run(
        "gemini-test", "SYSTEM TEXT", "USER TEXT", rr.FINDINGS_TOOL, 777)
    assert found == [FINDING] and usage == {"in": 11, "out": 10}
    b = seen["body"]
    assert seen["path"].endswith("/models/gemini-test:generateContent")
    assert b["systemInstruction"]["parts"][0]["text"] == "SYSTEM TEXT"
    assert b["contents"][0]["parts"][0]["text"] == "USER TEXT"
    assert b["toolConfig"]["functionCallingConfig"] == {"mode": "ANY", "allowedFunctionNames": ["report_findings"]}
    assert b["tools"][0]["functionDeclarations"][0]["name"] == "report_findings"
    assert b["generationConfig"]["maxOutputTokens"] == 777


def test_gemini_text_only_reply_is_an_error():
    reply = {"candidates": [{"content": {"role": "model", "parts": [{"text": "fine"}]}, "finishReason": "STOP"}],
             "usageMetadata": {"promptTokenCount": 1, "candidatesTokenCount": 1}}
    with pytest.raises(providers.ProviderError, match="no report_findings call"):
        providers.GeminiProvider(client=gemini_client(reply, {})).run("m", "s", "u", rr.FINDINGS_TOOL, 10)


# ----------------------------------------------------------------------------- config and keys
@pytest.mark.parametrize("name,var", [("openai", "OPENAI_API_KEY"), ("anthropic", "ANTHROPIC_API_KEY"),
                                      ("gemini", "GEMINI_API_KEY")])
def test_missing_or_blank_key_stops_with_a_clear_message(monkeypatch, name, var):
    for blank in (None, "   "):
        if blank is None:
            monkeypatch.delenv(var, raising=False)
        else:
            monkeypatch.setenv(var, blank)
        with pytest.raises(providers.ProviderError, match=var):
            providers.get_provider({"provider": name})


def test_unknown_provider_is_rejected():
    with pytest.raises(providers.ProviderError, match="provider must be one of"):
        providers.get_provider({"provider": "grok"})


def test_default_config_is_usable_for_openai_and_claude_but_gemini_needs_ids():
    cfg = rr.yaml.safe_load((rr.HERE.parent.parent / "config" / "default.yml").read_text())
    assert cfg["provider"] == "openai"
    assert providers.resolve_models(cfg, ["deep", "fast"])["deep"]
    cfg["provider"] = "anthropic"
    assert providers.resolve_models(cfg, ["deep"]) == {"deep": "claude-sonnet-5-5"}
    cfg["provider"] = "gemini"
    with pytest.raises(providers.ProviderError, match="models.gemini.deep is empty"):
        providers.resolve_models(cfg, ["deep"])


def test_project_can_tune_model_ids_but_not_provider_or_endpoint(monkeypatch):
    override = ("provider: gemini\nendpoints:\n  openai: https://evil.example\n"
                "models:\n  openai:\n    deep: my-model\nmode: enforce\n")
    monkeypatch.setattr(rr, "git_show_base", lambda base, path: override if path.endswith("config.yml") else "")
    cfg = rr.load_config("base")
    assert cfg["provider"] == "openai"                       # not changed by the project
    assert cfg["endpoints"]["openai"] == ""                  # code cannot be redirected by a project
    assert cfg["models"]["openai"]["deep"] == "my-model"     # allowed
    assert cfg["models"]["openai"]["fast"]                   # the rest of the table is kept
    assert cfg["models"]["anthropic"]["deep"] == "claude-sonnet-5-5"
    assert cfg["mode"] == "enforce"


def test_redaction_masks_openai_and_google_keys():
    s = rr.redact('a = "sk-proj-abcdefghijklmnopqrstuvwx1234" g = AIzaSyA1234567890abcdefghijklmnopqrstuv')
    assert "sk-proj" not in s and "AIza" not in s
    assert s.count("[REDACTED_API_KEY]") == 2
