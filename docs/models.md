# Choosing the model

| Mode | Needs | For |
|---|---|---|
| Your coding agent (`--agent`) | Claude Code, Codex or a similar one | Working on your computer |
| A model by API (`CENTINEL_MODEL`) | An API key, or the credentials of your cloud | CI, servers and unattended runs |
| Rules only | Nothing | Dependencies, network, cryptography inventory and mechanical fixes |

## With Claude Code or Codex, without an API key

Your own coding agent can do the reasoning with the subscription you already use. Install the command as in the [quick start](../README.md#try-it), and then the plugin:

| Agent | Install the plugin | Use it |
|---|---|---|
| Claude Code | `/plugin install centinel --marketplace pablojarring/centinelagents` | `/centinel:security-audit`, or ask for a security audit |
| Codex | `codex plugin marketplace add pablojarring/centinelagents`<br>`codex plugin add centinel@centinelagents` | Ask for a security audit, or name the skill `security-audit` |
| Any other that reads files and runs commands | Not needed | Ask it to run `centinel audit . --agent` and follow what it prints |

How it works: `centinel audit --agent` runs the rules, leaves the questions in files with the secrets removed, and stops. The agent writes its answers and runs the command again with `--continue`, until the report is ready. Centinel never sees or stores your session: it does not call the agent, the agent calls Centinel.

- **The answers are checked** like those of any model: a quoted line that does not exist is discarded, and a change that does not fix the problem is rejected.
- **It uses part of your plan.** `centinel plan .` says how many tasks it would take, and `--max-llm` limits them (60 by default).
- **Your agent has more permissions than an API model:** it can run commands, and it is going to read code that may contain instructions aimed at it. The tasks mark that code as data, but nothing guarantees that it will not be fooled. With code you do not trust, keep the approval of commands on or work in a container.
- An agent that reviews its own findings is less strict than a different one. The skill asks it to use a separate subagent for that when it can.

## With a model in your own cloud or network

Many companies cannot send their code to a public API. Centinel works with the model they have already approved:

| Where the model is | `CENTINEL_MODEL` | Also | Install |
|---|---|---|---|
| AWS Bedrock | `bedrock_converse:<model id>` | Your AWS credentials; `CENTINEL_BASE_URL` for a private endpoint | `centinelagents[aws]` |
| Google Vertex AI (Claude) | `google_anthropic_vertex:<model>` | Your Google credentials | `centinelagents[google]` |
| Azure OpenAI | `azure_openai:<deployment>` | `CENTINEL_BASE_URL`, `AZURE_OPENAI_API_KEY`, `OPENAI_API_VERSION` | `centinelagents[azure]` |
| vLLM, LiteLLM or another gateway | `openai:<model>` | `CENTINEL_BASE_URL`, `OPENAI_API_KEY` | `centinelagents[openai]` |
| Ollama | `ollama:<model>` | `CENTINEL_BASE_URL` if it is on another machine | `centinelagents[ollama]` |
| Public API | `anthropic:<model>` or `openai:<model>` | `ANTHROPIC_API_KEY` or `OPENAI_API_KEY` | `centinelagents[anthropic]` |

```bash
uv tool install "centinelagents[openai] @ git+https://github.com/pablojarring/centinelagents"
export CENTINEL_MODEL="openai:our-model" CENTINEL_BASE_URL="https://llm.example.com/v1"
export CENTINEL_PRIVATE_ONLY=1    # refuses to start if the code would go to the public API of a vendor
centinel model                    # says where the code would go, and checks that the model answers
```

- `CENTINEL_PRIVATE_ONLY=1` also turns off LangSmith tracing, which would send a copy of each question outside, and rejects `--agent`, because Centinel cannot check where your coding agent sends the code.
- `CENTINEL_BASE_URL` is only accepted with providers seen to respect it. One of the AWS packages ignores it and sends the request to Amazon without saying so.
- If your server has no structured output, `centinel model` tells you to set `CENTINEL_OUTPUT=text`.
- The report says which model was used and at what address.

A small model finds less than a large one. Compare them on a project whose problems you already know.
