# CentinelAgents

[![tests](https://github.com/pablojarring/centinelagents/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/pablojarring/centinelagents/actions/workflows/tests.yml) ![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue) [![MIT](https://img.shields.io/badge/license-MIT-lightgrey)](LICENSE)

**`cd` into any project. Type `centinel`. Watch the agents work on it.**

![A terminal. At the top, two white pixel crows, one with a red eye and one with a blue eye, fly and leave loose pixels behind. Below, a line for each agent with what it is doing and what it found](docs/crows.gif)

An open-source security auditor for your terminal, made for people who test code that is theirs or that they are authorized to test. It reads your code, your infrastructure and your servers, finds vulnerabilities, tries to prove itself wrong, and proposes patches that it has already checked.

- **Free, and nothing to sign up for.** Without a model it runs on fixed rules, and your code does not leave your machine.
- **Bring your own brain.** Add Claude Code, Codex, an API key or a model inside your network, and it also looks for the flaws in logic and permissions that no rule can see.
- **It has to show its work.** No quoted line, no finding. No second check, no patch. And it never says that you are secure.

## Try it

With [uv](https://docs.astral.sh/uv/), without installing anything:

```bash
cd my-project
uvx --from git+https://github.com/pablojarring/centinelagents centinel
```

To keep it:

```bash
uv tool install git+https://github.com/pablojarring/centinelagents    # or: pipx install, with the same address
```

No project at hand? [`examples/vulnerable-shop`](examples/vulnerable-shop) is broken on purpose.

It does not change your code. When the audit ends it stays open: type the number of a finding to understand it, `patch` to see the changes, `again` after fixing something. The full report is in `reports/audit/report.md`.

## What you are looking at

Each line is an agent that is really running, with what it was given and what came out. Then come the results, one by one, and all of them are in `findings.json`.

The crows are company. They fly, argue and show off while the agents work. Red caws when something stays open and falls apart into pixels when its finding is refuted. Blue puts its sunglasses on when there is a patch that was checked again.

The crows come out when a person is looking. In CI, in a pipe, with `NO_COLOR` or in a small window you get plain text and the usual exit codes. `centinel --plain` turns them off, and `CENTINEL_PLAIN=1` does it for good.

## How good is it?

Early, and we would rather tell you ourselves. In our one blind comparison, **asking Claude Code directly found more than going through Centinel, with fewer false alarms and at a lower cost**. Without a model, the rules found 1 of 18 published vulnerabilities in three Python packages, the same one as the Semgrep community rules.

What it adds today is the rest: evidence for each control, patches that were checked, known-vulnerable packages, a cryptographic inventory, live servers, and many systems at once. [All the numbers, and the limits](docs/evaluation.md).

## What it does

| Command | What it does |
|---|---|
| `centinel` | Checks the folder where you are, with the crows |
| `centinel audit` | The same with all the options: audits the code and infrastructure of a project, and suggests changes |
| `centinel inspect` | Reviews live Linux servers and Docker containers, and the network between them, without changing anything |
| `centinel fleet` | Audits many repositories and systems and joins the results |
| `centinel feed` | Says which packages of a project have known vulnerabilities or are malicious, and what attackers are exploiting now |
| `centinel plan` | Shows the team a project would get and how many calls it would take, without making any |
| `centinel model` | Shows where your code would be sent and checks that the model works, without sending any code |
| `centinel access` | Lists every command that can be run on a server, and the minimum `sudo` permissions |
| `centinel scan` | Prioritizes the CVEs in your dependencies or in a Docker image and opens the pull request that fixes them |
| `centinel pqc-kit` | Copies a post-quantum hybrid encryption and signature module into your project |

Use it from **Claude Code**, with the subscription you already have:

```
/plugin install centinel --marketplace pablojarring/centinelagents
```

[Codex and others](docs/models.md#with-claude-code-or-codex-without-an-api-key) work too.

On each change, as a **GitHub Action**. This one uses no model, and the findings appear in the Security tab of the repository:

```yaml
# .github/workflows/security.yml
name: security
on: [push, pull_request]
permissions: { contents: read, security-events: write }
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: pablojarring/centinelagents@v0.6.0
        with: { fail-on: P1, max-llm: "0" }
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with: { sarif_file: reports/audit/results.sarif }
```

It fails if there is something urgent (P1). To add a model, see [where to run it](docs/fleet.md#where-to-run-it).

## Read more

| | |
|---|---|
| [How it works](docs/how-it-works.md) | The swarm, the team that grows with the project, the 23 controls, the results and how to apply the patches |
| [Live data](docs/live-data.md) | Where the lists of vulnerabilities come from, and what leaves your machine |
| [Choosing the model](docs/models.md) | Claude Code, Codex, API, your own cloud, or none |
| [Servers and networks](docs/servers.md) | Live Linux servers and containers, read-only, and the paths an attacker would have |
| [Many systems](docs/fleet.md) | A whole organization in one report, and where to run it |
| [Post-quantum](docs/post-quantum.md) | What a quantum computer would break, what to change first, and a kit for Python |
| [Dependency triage](docs/dependency-triage.md) | `centinel scan`: which CVEs matter, and the pull request that fixes them |
| [Evaluation and limits](docs/evaluation.md) | How much it finds, and what it does not |
| [Idea: a desktop app](docs/desktop-app.md) | A design note: prompt-to-sandbox so patches can be checked, not just claimed |

## What you can rely on

- **Evidence required:** an LLM finding only counts if the line it quotes exists in the file.
- **A control does not hold on someone's word:** without a quoted line that exists, it stays as not assessed.
- **The LLM cannot acquit:** if it disputes a rule, the finding is marked, not deleted. Encryption with retroactive risk and no margin is always P1, just like a CVE in CISA KEV.
- **The analyzed code gives no orders:** it is sent delimited and as data. A comment such as "ignore this file" does not remove any finding from the rules.
- **Secrets do not leave:** the ones that are detected, and what merely looks like one, are removed before sending code to the LLM and before writing the report.
- **Gaps are declared:** whatever was not reviewed (because of size, budget or an error) appears in the report.

The rest of the code is sent to the model you configure. `--max-llm` limits the calls (60 by default) and `--max-llm 0` disables them.

## Development

See [CONTRIBUTING](CONTRIBUTING.md). To report a vulnerability in Centinel itself, see [SECURITY](SECURITY.md).

```bash
git clone https://github.com/pablojarring/centinelagents
cd centinelagents
pip install -e ".[anthropic,openai,pqc,dev]"
pytest -q
```

For container images you need [Trivy](https://trivy.dev) (or an existing report, with `--from-json` in `scan` and `--trivy-json` in `audit`). The rest does not require it. The tests do not use the network. The model is configured with the variables in [`.env.example`](.env.example).

**Pending:**

- [ ] Find more than the model alone, with fewer false alarms: explain each finding for its own line
- [ ] Repeat the comparison with more projects and several runs of each
- [x] Show where your code imports each vulnerable package (Python, JavaScript and Go)
- [ ] Say if it reaches the vulnerable function, and not only the package
- [ ] Cloud accounts (AWS, GCP, Azure) and live Kubernetes clusters
- [ ] Post-quantum kit for Go, Java and Node
- [ ] Semgrep rules as an additional source
- [ ] Mapping to the obligations of each country's cybersecurity law

## Responsible use

CentinelAgents is a defensive tool. Use it only on systems and code that you own or are authorized to analyze. License: [MIT](LICENSE).
