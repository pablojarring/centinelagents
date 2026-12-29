import json
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

import centinelagents.llm as llm
import centinelagents.swarm.graph as swarm
from centinelagents.cli import app
from centinelagents.swarm.models import LLMVerdicts


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    for name in ("CENTINEL_MODEL", "CENTINEL_BASE_URL", "CENTINEL_OUTPUT", "CENTINEL_PRIVATE_ONLY"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def created(monkeypatch):
    calls = []
    monkeypatch.setattr("langchain.chat_models.init_chat_model", lambda model, **kw: calls.append((model, kw)) or SimpleNamespace())
    return calls


@pytest.mark.parametrize("model, url, option", [
    ("openai:qwen", "https://llm.bank.internal/v1", "base_url"),
    ("bedrock_converse:anthropic.claude-v1:0", "https://vpce-1.bedrock.internal", "base_url"),
    ("azure_openai:gpt", "https://bank.openai.azure.com", "azure_endpoint"),
])
def test_the_private_address_reaches_the_provider(monkeypatch, created, model, url, option):
    monkeypatch.setenv("CENTINEL_MODEL", model)
    monkeypatch.setenv("CENTINEL_BASE_URL", url)
    llm.get_llm()
    (name, options), = created
    assert name == model.split(":", 1)[1] and options["model_provider"] == model.split(":")[0] and options[option] == url
    assert llm.configured().destination == url.split("/")[2] and llm.configured().private


def test_an_address_that_the_provider_could_ignore_is_rejected(monkeypatch, created):
    # Seen for real: ChatAnthropicBedrock accepts base_url and sends the request to amazonaws.com.
    monkeypatch.setenv("CENTINEL_MODEL", "anthropic_bedrock:x")
    monkeypatch.setenv("CENTINEL_BASE_URL", "https://llm.bank.internal")
    with pytest.raises(llm.ModelError, match="could ignore it"):
        llm.get_llm()
    assert not created


@pytest.mark.parametrize("model, url, allowed", [
    ("anthropic:x", "", False), ("openai:x", "", False), ("groq:x", "", False),
    ("openai:x", "https://llm.bank.internal", True), ("bedrock_converse:x", "", True), ("ollama:x", "", True),
])
def test_private_only(monkeypatch, created, model, url, allowed):
    monkeypatch.setenv("CENTINEL_PRIVATE_ONLY", "1")
    monkeypatch.setenv("CENTINEL_MODEL", model)
    monkeypatch.setenv("CENTINEL_BASE_URL", url)
    monkeypatch.setenv("LANGSMITH_TRACING", "true")
    if allowed:
        llm.get_llm()
        import os

        assert os.environ["LANGSMITH_TRACING"] == "false"  # otherwise a copy of the code would go to LangSmith
    else:
        with pytest.raises(llm.ModelError, match="PRIVATE_ONLY"):
            llm.get_llm()
        assert not created


@pytest.mark.parametrize("env", [{"CENTINEL_MODEL": "claude"}, {"CENTINEL_BASE_URL": "ftp://x"}, {"CENTINEL_BASE_URL": "https://user:pass@x"}, {"CENTINEL_OUTPUT": "xml"},
                                 {"CENTINEL_PRIVATE_ONLY": "1"}])
def test_a_wrong_configuration_stops_before_reading_the_code(monkeypatch, tmp_path, env):
    for k, v in ({"CENTINEL_MODEL": "openai:x"} | env).items():
        monkeypatch.setenv(k, v)
    monkeypatch.setattr(swarm, "audit", lambda *a, **k: pytest.fail("it started"))
    result = CliRunner().invoke(app, ["audit", str(tmp_path), "--out-dir", str(tmp_path / "out")])
    assert result.exit_code == 2 and "pass@" not in result.output


def test_private_only_does_not_accept_the_agent_mode(monkeypatch, tmp_path):
    monkeypatch.setenv("CENTINEL_PRIVATE_ONLY", "1")
    assert CliRunner().invoke(app, ["audit", str(tmp_path), "--agent", "--out-dir", str(tmp_path / "out")]).exit_code == 2


def test_missing_package_says_what_to_install(monkeypatch):
    def fail(*a, **k):
        raise ImportError("Initializing ChatBedrockConverse requires the langchain-aws package.")

    monkeypatch.setattr("langchain.chat_models.init_chat_model", fail)
    monkeypatch.setenv("CENTINEL_MODEL", "bedrock_converse:x")
    with pytest.raises(llm.ModelError, match=r"centinelagents\[aws\]"):
        llm.get_llm()


VERDICT = json.dumps({"verdicts": [{"finding_id": "1", "verdict": "confirmed", "reason": "a {brace}"}]})


@pytest.mark.parametrize("text", [VERDICT, f"```json\n{VERDICT}\n```", f"<think>is it {{x}}?</think>\nHere it is:\n{VERDICT}\nDone."])
def test_answers_in_text_are_understood(text):
    assert llm.parse_answer(LLMVerdicts, text).verdicts[0].reason == "a {brace}"


def test_text_output_asks_again_once_with_the_reason(monkeypatch):
    monkeypatch.setenv("CENTINEL_OUTPUT", "text")
    seen, answers = [], ['{"verdicts": [{}]}', VERDICT]
    fake = SimpleNamespace(invoke=lambda messages: seen.append(messages) or SimpleNamespace(content=answers.pop(0)))
    out = llm.structured(fake, LLMVerdicts).invoke([("system", "Judge."), ("human", "code")])
    assert out.verdicts[0].finding_id == "1" and len(seen) == 2
    assert "finding_id" in seen[0][0][1] and seen[0][1] == ("human", "code") and "not valid" in seen[1][-1][1]


def test_model_command_recommends_the_format_that_works(monkeypatch):
    class Server:  # without structured output
        def with_structured_output(self, schema, method):
            raise ValueError("response_format is not supported; api_key=Zx81kQpLm92TtBvv")

        def invoke(self, messages):
            return SimpleNamespace(content='{"ready": true, "word": "centinel"}')

    monkeypatch.setenv("CENTINEL_MODEL", "openai:x")
    monkeypatch.setenv("CENTINEL_BASE_URL", "http://llm.bank.internal/v1")
    monkeypatch.setattr("langchain.chat_models.init_chat_model", lambda *a, **k: Server())
    result = CliRunner().invoke(app, ["model"])
    assert result.exit_code == 0 and "llm.bank.internal" in result.output and "CENTINEL_OUTPUT=text" in result.output
    assert "without encryption" in result.output and "Zx81" not in result.output
