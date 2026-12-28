# CentinelAgents

An **AI agent swarm** that audits a whole codebase, its infrastructure and your live servers and containers, prioritizes its vulnerabilities by real risk, proposes changes that have already been checked, and prepares the **migration to post-quantum cryptography**.

> Status: in development.

| Command | What it does |
|---|---|
| `centinel audit` | Audits your code and infrastructure as code: vulnerabilities, cryptography vulnerable to quantum computers, migration plan and suggested changes |
| `centinel inspect` | Reviews live Linux servers and Docker containers, and the network between them, without changing anything |
| `centinel plan` | Shows the team that a project would get and how many LLM calls it would take, without making any |
| `centinel access` | Lists every command that can be run on a server, and the minimum `sudo` permissions |
| `centinel scan` | Prioritizes the CVEs in your dependencies or in a Docker image and opens the pull request that fixes them |
| `centinel pqc-kit` | Copies a post-quantum hybrid encryption and signature module into your project |

## With Claude Code or Codex, without an API key

Your own coding agent can do the reasoning with the subscription you already use. Install the command and the plugin:

```bash
uv tool install git+https://github.com/pablojarring/centinelagents
```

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

Three ways to use the same audit:

| Mode | Needs | For |
|---|---|---|
| `--agent` | Claude Code, Codex or a similar agent | Working on your computer |
| `CENTINEL_MODEL` | An API key | CI and unattended runs |
| Neither | Nothing | Rules, dependencies, network and mechanical fixes |

## Problem

Vulnerability scanners return hundreds of findings, and almost all of them show up as "critical". Security teams lose time deciding what to fix first, and many vulnerabilities that are being exploited in the real world stay in the queue. In Ecuador, the Organic Law for the Strengthening of Cybersecurity (in force since May 2026) adds the obligation to manage risks and mitigate vulnerabilities in a documented way.

There is a second, quieter problem: RSA, Diffie-Hellman and elliptic curves will stop protecting data once a sufficient quantum computer exists, and whoever captures encrypted traffic today will be able to read it then. NIST deprecates them after 2030 and disallows them after 2035 (IR 8547). Almost no organization even knows where it uses them.

## Auditing with the swarm

```bash
centinel audit ./my-project
```

```
recon ─┬─ rules ──────────┬─ plan ─┬─ dependencies ───┬─ consolidate ─┬─ skeptic × N ─ prioritize ─ fixer × N ─ validate ─ write_report
       └─ infrastructure ─┘        └─ specialist × N ─┘       ▲       └─ investigator × N ─┐
                                                              └────────────────────────────┘
```

| Agent | Job |
|---|---|
| **Rules** | Deterministic base. Analyzes Python through its syntax tree, and JavaScript/TypeScript, Java, Kotlin, Go, Rust, C#, PHP, Ruby, C/C++, nginx, HAProxy, SSH, Docker and GitHub Actions through patterns |
| **Network analyst** | Joins Compose, Kubernetes, Terraform and the live systems in a single model, and calculates the paths from outside to what matters |
| **Planner** | Measures the project and builds the team (see below) |
| **Dependencies** | Reuses `centinel scan` (Trivy, CISA KEV, EPSS) |
| **Specialists** (LLM) | Cryptography, injection, configuration, business logic, AI applications and privacy, in parallel. Only the ones the code needs |
| **Investigators** (LLM) | Each one receives some controls and follows them between files: lists, reads and searches in a read-only copy until it can prove an answer |
| **Skeptics** (LLM) | Try to refute each finding with its context. In large projects, three vote on each serious one |
| **Fixer** (LLM) | Proposes the smallest change that fixes each file |
| **Validator** | Analyzes each change again and rejects the ones that do not fix the problem, break the syntax or introduce another problem |

Without an LLM configured, the rules, the dependencies, the plan and the mechanical fixes still work. With an LLM you also get logic and authorization flaws, which no rule can see.

### A team the size of the project

The team is not fixed. The planner looks at lines, components, languages, entry points, containers, networks and machines, and at what each file does, and decides who is called:

| Size | Investigator steps | Waves | Skeptics per serious finding | Controls per investigator |
|---|---|---|---|---|
| Small (≤ 6 points) | 3 | 1 | 1 | 8 |
| Medium (≤ 40) | 5 | up to 2 | 1 | 5 |
| Large (≤ 200) | 6 | up to 3 | 3 | 3 |
| Very large | 8 | up to 4 | 3 | 2 |

One point is a thousand lines of code; each additional component, language, network, container or machine adds more. After each wave, a new serious finding opens an investigation of its variants, and it stops when nothing new appears. `--max-llm` is always the ceiling: if it is not enough to cover everything, the riskiest goes first and the report says what was left out.

### Control scorecard

The report answers for 23 controls, from least privilege, secrets, encryption, integrity and constant-time comparison to network segmentation, injection, supply chain, sessions, prompt injection, permissions in RAG, limited agency, re-identification, retention and automated decisions about people. For each one it says what it guarantees, against whom, and how we know:

| State | Meaning |
|---|---|
| Fails | There is a finding or a quoted line that shows it |
| Holds, with proof | An investigator quoted the line that enforces it, and the line exists |
| No failures found | The rules did not see it fail. It is not the same as being secure |
| Not assessed | The rules cannot judge it: it needs an LLM or a person. The report leaves the question written down |

## Servers, containers and networks

```bash
# A server, with the code it runs, and another one on the same network
centinel inspect ssh://audit@web1/srv/app ssh://audit@db1

# This machine and its containers
centinel inspect local

# A container and its code
centinel inspect docker://api/app

# Only the TLS of an address: version and post-quantum key exchange
centinel inspect tls://example.com:443

# Code and production together
centinel audit . --system ssh://audit@web1 --system ssh://audit@db1
```

It reviews accounts, `sudo`, SSH, pending updates, firewall, permissions, open ports, web server, database and Docker configuration, and what each container could do if it were compromised. With all of that, plus Compose, Kubernetes and Terraform, it draws the network and the paths an attacker would have:

```
outside →[port 8088] web →[network default] worker →[container engine socket] machine web1 →[same private network] machine db1
```

`--connect` also connects to the ports that the machines you name say they have open, to see which are reachable from where you are.

### Safe access

- **Fixed list:** only the commands shown by `centinel access` can be run. They only read, and neither the LLM nor the analyzed code can add others.
- **The LLM does not touch the server:** it works on a copy in memory, without secrets.
- **Secrets are not opened:** `/etc/shadow`, private keys, `.env`, cloud credentials and similar files are skipped, also through links. Of a container's environment variables, only the names are kept.
- **Your SSH, with strict checking:** it uses your keys and your `~/.ssh/config`. A server whose key you have not accepted before is rejected. It never asks for or stores passwords.
- **Without root:** `--sudo` is optional and `centinel access --user NAME` prints a policy with just the commands it needs. What could not be read appears in the report as not checked.
- **Everything is recorded** in `access-log.json`.

Belonging to the `docker` group is equivalent to being root: give that access knowingly, even to this tool.

### Results

In `reports/audit/`:

| File | Contents |
|---|---|
| `report.md` | Summary for management, control scorecard, network and attack paths, team, staged plan, findings, coverage, and everything that was discarded with the reason |
| `changes.patch` | Validated changes, for `git apply` |
| `cbom.json` | Cryptographic inventory in CycloneDX 1.6: which algorithm, where, and whether it withstands a quantum attack |
| `results.sarif` | For GitHub Code Scanning |
| `findings.json` | Everything, for further processing |
| `access-log.json` | Each command that was run on a live system |

### How much time do you have?

The priority of quantum findings comes from Mosca's inequality: if the years your data must stay secret plus the years you will take to migrate exceed the years left until a capable quantum computer exists, you are already late. Adjust the three to your case; the year is an assumption, not a forecast:

```bash
centinel audit . --data-years 25 --migration-years 4 --crqc-year 2033
```

Encryption and key agreement come before signatures, because they are the ones with retroactive risk.

### Applying the changes

```bash
# New branch, only if the tests pass with the changes in place
centinel audit . --fix --test-cmd "pytest -q"

# Also pushes the branch and opens the pull request
centinel audit . --open-pr --test-cmd "pytest -q"
```

It works in a temporary worktree: it does not touch your working copy or your current branch. `--test-cmd` runs the repository's code, so use it only with code you trust.

### In CI

```yaml
- run: centinel audit . --fail-on P1
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: reports/audit/results.sarif
```

To accept a risk, put `centinel: ignore RULE` in a comment on the line or on the one above. It will still appear in the report as silenced.

### What you can rely on

- **Evidence required:** an LLM finding only counts if the line it quotes exists in the file.
- **A control does not hold on someone's word:** without a quoted line that exists, it stays as not assessed.
- **The LLM cannot acquit:** if it disputes a rule, the finding is marked, not deleted. Encryption with retroactive risk and no margin is always P1, just like a CVE in CISA KEV.
- **The analyzed code gives no orders:** it is sent delimited and as data. A comment such as "ignore this file" does not remove any finding from the rules.
- **Secrets do not leave:** the ones that are detected, and what merely looks like one, are removed before sending code to the LLM and before writing the report.
- **Gaps are declared:** whatever was not reviewed (because of size, budget or an error) appears in the report.

The rest of the code is sent to the model provider you configure. `--max-llm` limits the calls (60 by default) and `--max-llm 0` disables them.

**Limits:** outside Python the rules are patterns and do not follow data across functions; validating a change shows that the finding disappears, not that your application still works; and the absence of a problem does not prove that it does not exist.

**What still needs a person:** this automates a large part of a security review, not the job of whoever is responsible for it. It does not attack the system to confirm that something is exploitable, does not monitor or respond to incidents, does not see phishing, physical access or processes, does not know what the business can tolerate, and does not decide which risks are accepted. It is a photograph of one moment: run it periodically.

## Post-quantum kit

```bash
centinel pqc-kit ./my_package    # requires cryptography>=48
```

```python
from centinel_pqc import EncryptionKey, decrypt, encrypt

private = EncryptionKey.generate()
blob = encrypt(b"medical record", private.public(), context=b"patients/v1")

# `legacy` reads what was encrypted before migrating; new data is already written in the hybrid format
plaintext = decrypt(blob, [private], context=b"patients/v1", legacy=old_rsa_decrypt)
```

It implements no cryptography of its own: it uses HPKE (RFC 9180) with ML-KEM-768 + X25519 and AES-256-GCM, and Ed25519 + ML-DSA-65 signatures, from the `cryptography` library. Because it is hybrid, an attacker has to break both algorithms. Each message states its suite and its key, so you can rotate keys and change algorithms without losing data.

The module has not been externally audited. Commission an audit before protecting critical data with it.

## Dependency triage

This is what `centinel scan` does:

1. **Scans**: runs Trivy on a repository or a Docker image.
2. **Enriches**: cross-checks each CVE with public sources: CVSS severity, the CISA KEV catalog (actively exploited vulnerabilities) and the EPSS exploitation probability.
3. **Prioritizes**: an agent evaluates the context (is the vulnerable package really used? is it exposed?) and sorts the findings by real risk, explaining its reasoning.
4. **Fixes**: an agent proposes the patch (update the dependency, change the base image) and can open a pull request.
5. **Reports**: generates a report for management and for the technical team, with traceability for every decision.

### Architecture

The flow is a [LangGraph](https://www.langchain.com/langgraph) graph:

```
 repo / image
      │
  [scan] ── Trivy
      │  normalized findings without duplicates
  [enrich] ── CISA KEV, FIRST EPSS
      │
  [prioritize] ── deterministic risk score + agent review (LLM)
      │
  [remediate] ── suggested fix by ecosystem (pip, npm, Maven, Go, OS…)
      │
  [patch] ── (optional) applies the fix on a branch and opens a pull request
      │
  [write_report] ── agent's executive summary + Markdown report
```

**Safe by default:** the agent starts from a risk score computed with transparent rules and can only adjust it. A CVE that is in CISA KEV never goes below P1, even if the model suggests it. Without an LLM configured, everything works in deterministic mode.

### Risk score (0–100)

| Factor | Points |
|---|---|
| Technical severity (CVSS × 5) | up to 50 |
| In CISA KEV (active exploitation) | +30 |
| Used in ransomware campaigns | +5 |
| EPSS exploitation probability | up to 10 |
| Has a fixed version | +5 |

P1 = in KEV or ≥ 55 · P2 ≥ 40 · P3 ≥ 25 · P4 the rest.

## Installation

```bash
git clone https://github.com/pablojarring/centinelagents
cd centinelagents
pip install -e ".[anthropic,openai,pqc,dev]"
```

For dependency CVEs you need [Trivy](https://trivy.dev) (or an existing report, with `--from-json` in `scan` and `--trivy-json` in `audit`). The rest of the audit does not require it.

### Configuring the model (optional)

Copy `.env.example` to `.env`, export the variables and choose the model with the `provider:model` format:

```bash
export CENTINEL_MODEL="anthropic:claude-sonnet-5-5"   # or openai:<model>
export ANTHROPIC_API_KEY="..."
```

## Using `centinel scan`

```bash
# Local repository or folder
centinel scan ./my-project

# Docker image
centinel scan python:3.9-slim --image

# Existing Trivy report, without querying external sources
centinel scan demo --from-json tests/fixtures/trivy_sample.json --offline --top 5
```

### Automatic fixes with a pull request

```bash
# Applies the fixes on a new branch with its commit
centinel scan ./my-project --fix

# Also pushes the branch and opens the pull request (requires `gh auth login`)
centinel scan ./my-project --open-pr
```

The remediation agent updates `requirements*.txt`, `package.json` and `pom.xml`, always to the highest fixed version that the package's CVEs call for. It works on a new branch, does not touch files with uncommitted changes, never force-pushes, and lists whatever needs manual review (operating system packages, transitive dependencies or versions defined through Maven properties). The PR includes the table of fixed CVEs, their priority and whether they are in CISA KEV.

The report is saved to `reports/report.md`. The command exits with code 1 if there are P1 findings, so it can be used as a gate in a CI/CD pipeline.

### With Docker

```bash
docker build -t centinelagents .
docker run --rm -v "$PWD:/work" -e CENTINEL_MODEL -e ANTHROPIC_API_KEY centinelagents scan /work
```

## Tests

```bash
pytest -q
```

## Roadmap

- [x] Project skeleton (Python, CLI, Docker, CI)
- [x] Trivy integration and normalization of findings
- [x] Enrichment with CISA KEV and EPSS
- [x] Prioritization agent with safety rules
- [x] Report with an executive summary for management and a technical plan
- [x] Remediation agent that opens pull requests (pip, npm, Maven)
- [x] Swarm that audits your own code, with a skeptic and validated changes
- [x] Cryptographic inventory (CBOM), migration plan and post-quantum kit
- [ ] Evaluation against a labeled vulnerability set: precision and coverage per agent
- [ ] Reachability analysis: does the code really use the vulnerable function?
- [x] Team that adapts to the size of the project, and scorecard of 23 controls
- [x] Infrastructure as code, live servers and containers, and attack paths between networks
- [x] Live check of whether a server negotiates X25519MLKEM768
- [x] Plugin for Claude Code and Codex that works without an API key
- [ ] Cloud accounts (AWS, GCP, Azure) and live Kubernetes clusters
- [ ] Continuous monitoring: compare each review with the previous one
- [ ] Post-quantum kit for Go, Java and Node
- [ ] Semgrep rules as an additional source
- [ ] PDF report and mapping to the obligations of the Cybersecurity Law
- [ ] Deployment as a service on Kubernetes

## Responsible use

CentinelAgents is a defensive tool. Use it only on systems and code that you own or are authorized to analyze.
