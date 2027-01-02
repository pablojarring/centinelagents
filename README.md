# CentinelAgents

![A terminal. In a corner, two small black ravens, one with a red eye and one with a blue eye, fight over an egg in front of the moon. Below, a line for each agent with what it is doing and what it found](docs/ravens.gif)

**`cd` into any project. Type `centinel`. See every agent at work, and what they find.**

The egg is your code. For each flaw that was found, the red raven flies at it and the blue one goes out to meet it. Blue only wins if there is a patch that was checked again. What stays open cracks the egg.

**An open-source security auditor made of AI agents.** It reads your code, your infrastructure and your servers, finds vulnerabilities, checks its own conclusions, proposes changes that have already been verified, and prepares the **migration to post-quantum cryptography**.

It works with the coding agent you already use (Claude Code, Codex), with an API key, with a model inside your own network, or without any model.

> Status: in development. In our first blind comparison, asking Claude Code directly for an audit found more than using it through Centinel, with less noise and at a lower cost. Read [the results](#how-much-it-finds) before relying on it.

- [The idea](#the-idea) · [Quick start](#quick-start) · [How it works](#how-it-works) · [Always up to date](#always-up-to-date) · [Choosing the model](#choosing-the-model) · [Many systems at once](#many-systems-at-once) · [Servers and networks](#servers-containers-and-networks) · [Post-quantum](#post-quantum-migration) · [What you can rely on](#what-you-can-rely-on) · [Limits](#limits)

## The idea

Three problems led to this project:

1. **Scanners find patterns, not reasons.** They return hundreds of "critical" alerts and miss what no pattern can see, such as an order that anyone can open by changing its number.
2. **A language model alone cannot be trusted with the answer.** It understands the code, but it also invents lines, forgets files and says "it looks secure" without proof.
3. **The cryptography in use has an expiry date.** RSA, Diffie-Hellman and elliptic curves will stop protecting data once a sufficient quantum computer exists, and whoever captures encrypted traffic today will be able to read it then. NIST deprecates them after 2030 and disallows them after 2035 (IR 8547). Few organizations know where they use them.

The approach is to **join both worlds and trust neither**:

| Principle | What it means here |
|---|---|
| **Fixed rules first, model second** | Everything that can be decided with certainty is decided by code. The model only gets the questions that need judgment |
| **No evidence, no finding** | The model must quote the exact line. If the line does not exist, the finding is discarded |
| **Whoever finds does not judge** | A different agent tries to refute each finding. It can lower it, but it cannot delete what a rule found |
| **A fix has to prove itself** | Each change is analyzed again. If the problem is still there, or there is a new one, it is rejected |
| **"I don't know" is an answer** | For each control the report says if it fails, if it holds *with proof*, or if nobody could tell. It never says that a system is secure |
| **The team fits the job** | A small library gets a few agents and one pass. A large system gets more, with several waves and votes |
| **What is known today, not what the model remembers** | A model only knows what was published before its training. The lists of vulnerabilities are updated before each audit |
| **The code gives no orders** | What it reads is data. It is never run, unless you ask for its tests with `--test-cmd`, and the secrets that are detected are removed before any model sees them |

## Quick start

```bash
uv tool install git+https://github.com/pablojarring/centinelagents    # or: pipx install, with the same address
cd my-project
centinel                                                               # without a model it is free, and no code leaves your machine
```

It checks the folder where you are, without changing your code, and stays open so that you can ask about each finding: type its number, `patch` to see the changes, `replay` to see the fight again or `again` after fixing something. To try it on something that is broken on purpose, use [`examples/vulnerable-shop`](examples/vulnerable-shop).

**What you see is the audit, not a decoration.** Each line is an agent that is really running, with what it was given and what came out. Every flight is a finding of `findings.json`, and the score counts all of them even when only the worst seven are shown. But it is a picture of the results: nobody attacks your code. If nothing is found, it says that this is not proof that there is nothing.

The ravens only come out when a person is looking. In CI, in a pipe, with `NO_COLOR` or in a small window you get plain text and the usual exit codes. `centinel --plain` turns them off, and `CENTINEL_PLAIN=1` does it for good.

The report is in `reports/audit/report.md`. To add the reasoning of a model, [use your coding agent](#with-claude-code-or-codex-without-an-api-key) or [configure one](#choosing-the-model).

| Command | What it does |
|---|---|
| `centinel` | Checks the folder where you are, with the ravens |
| `centinel audit` | The same with all the options: audits the code and infrastructure of a project, and suggests changes |
| `centinel inspect` | Reviews live Linux servers and Docker containers, and the network between them, without changing anything |
| `centinel fleet` | Audits many repositories and systems and joins the results |
| `centinel feed` | Says which packages of a project have known vulnerabilities or are malicious, and what attackers are exploiting now |
| `centinel plan` | Shows the team a project would get and how many calls it would take, without making any |
| `centinel model` | Shows where your code would be sent and checks that the model works, without sending any code |
| `centinel access` | Lists every command that can be run on a server, and the minimum `sudo` permissions |
| `centinel scan` | Prioritizes the CVEs in your dependencies or in a Docker image and opens the pull request that fixes them |
| `centinel pqc-kit` | Copies a post-quantum hybrid encryption and signature module into your project |

## How it works

An audit goes through seven stages. The ones in the middle use the model; the rest is ordinary code.

1. **Look.** It updates [what is known today](#always-up-to-date), reads the project without running it, removes the secrets, and builds a map: components, entry points, containers, networks and what each one can reach.
2. **Apply the rules.** For Python it follows data through the syntax tree. For the other languages and the infrastructure it uses patterns.
3. **Build the team.** It measures the project and decides how many agents it needs, which specialties, and how many times they will go over it.
4. **Investigate.** Specialists read the riskiest parts. Investigators take a question ("does every operation check who owns the object?") and follow it from file to file until they can prove an answer.
5. **Doubt.** Skeptics receive each finding with its context and try to refute it.
6. **Fix.** For what survives, it proposes the smallest change and verifies it.
7. **Explain.** It orders everything by real risk and writes the report, including what was not reviewed.

### The swarm

```
recon ─┬─ intelligence ───┐
       ├─ rules ──────────┼─ plan ─┬─ dependencies ───┬─ consolidate ─┬─ skeptic × N ─ prioritize ─ fixer × N ─ validate ─ write_report
       └─ infrastructure ─┘        └─ specialist × N ─┘       ▲       └─ investigator × N ─┐
                                                              └────────────────────────────┘
```

| Agent | Job |
|---|---|
| **Intelligence** | Updates the public lists of vulnerabilities, compares them with the packages of the project, and tells the others what is being attacked now |
| **Rules** | Deterministic base. Analyzes Python through its syntax tree, and JavaScript/TypeScript, Java, Kotlin, Go, Rust, C#, PHP, Ruby, C/C++, nginx, HAProxy, SSH, Docker and GitHub Actions through patterns |
| **Network analyst** | Joins Compose, Kubernetes, Terraform and the live systems in a single model, and calculates the paths from outside to what matters |
| **Planner** | Measures the project and builds the team (see below) |
| **Dependencies** | Orders the vulnerable packages by real risk. If [Trivy](https://trivy.dev) is installed, it also adds container images and their system packages |
| **Specialists** (LLM) | Cryptography, injection, configuration, business logic, AI applications and privacy, in parallel. Only the ones the code needs |
| **Investigators** (LLM) | Each one receives some controls and follows them between files: lists, reads and searches in a read-only copy until it can prove an answer |
| **Skeptics** (LLM) | Try to refute each finding with its context. In large projects, three vote on each serious one |
| **Fixer** (LLM) | Proposes the smallest change that fixes each file |
| **Validator** | Analyzes each change again and rejects the ones that do not fix the problem, break the syntax or introduce another problem |

Without an LLM configured, the rules, the dependencies, the plan and the mechanical fixes still work. With an LLM you also get logic and authorization flaws, which no rule can see.

### Always up to date

Before each audit, Centinel downloads what changed since the last time from two public sources:

| Source | What it gives |
|---|---|
| [OSV](https://osv.dev), from Google | Vulnerabilities and malicious packages of PyPI, npm, Go, Maven, crates.io, Packagist, RubyGems, NuGet and GitHub Actions. It includes the advisories of GitHub, PyPA, Go and Rust |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), from the United States government | Vulnerabilities that are being used in real attacks |

- **It is used twice.** The exact versions in your lock files are compared with the lists. And the agents that read your code are told which weaknesses are being exploited and what was just published about the packages you use, so they look for the same mistake in *your* code. For a serious one, an investigator checks if your code really uses the vulnerable part.
- **Your list of packages stays with you.** The whole list of vulnerabilities is downloaded and compared on your machine. One thing does go out: the CVE numbers that were found, without package or project names, are sent to [FIRST](https://www.first.org/epss/) to ask how likely each one is to be exploited. `--offline` avoids it.
- **It is fast.** The first time it downloads the list of each ecosystem (from less than 1 MB to 226 MB, npm). Then only the changes, at most once per hour: about 270 records and two seconds for three days of npm.
- **It says how old its data is.** The report has the date of each list. Without network it uses the last copy and warns you, and a list that could never be downloaded is reported as not checked, not as clean.
- **New vulnerabilities reopen old reviews.** `centinel fleet` reviews a project again, even without changes in its code, when something new affects its packages.

We compared it with [Google's own scanner](https://github.com/google/osv-scanner) on the dependency files of 16 open-source projects, with 7,116 packages. Of the 2,709 records that Google's finds, Centinel found all except 7, which belong to local packages of those projects that it leaves out on purpose.

In a network without internet, serve a copy of both sources and set `CENTINEL_OSV_URL` and `CENTINEL_KEV_URL`.

### Example: template injection

A page greets you by name. Someone writes `{{7*7}}` as their name, and the page answers "Hello 49": the server ran it. With other text, that becomes control of the server.

```python
render_template_string("<h1>Hello " + name + "</h1>")              # P1: the name becomes part of the program
render_template_string("<h1>Hello {{ name }}</h1>", name=name)     # Centinel's patch: the name is only data
```

Centinel detects it in Python (Jinja2, Mako), JavaScript (EJS, Nunjucks, Pug, Handlebars), PHP (Twig, Blade, Smarty), Ruby (ERB), Java (FreeMarker, Velocity, SpEL), Go and C#. For the most common form in Flask it also writes the patch. We ran that application before and after: the calculation and the system command that worked before are shown as plain text.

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

### Applying the changes

```bash
# New branch, only if the tests pass with the changes in place
centinel audit . --fix --test-cmd "pytest -q"

# Also pushes the branch and opens the pull request
centinel audit . --open-pr --test-cmd "pytest -q"
```

It works in a temporary worktree: it does not touch your working copy or your current branch. `--test-cmd` runs the repository's code, so use it only with code you trust.

## Choosing the model

| Mode | Needs | For |
|---|---|---|
| Your coding agent (`--agent`) | Claude Code, Codex or a similar one | Working on your computer |
| A model by API (`CENTINEL_MODEL`) | An API key, or the credentials of your cloud | CI, servers and unattended runs |
| Rules only | Nothing | Dependencies, network, cryptography inventory and mechanical fixes |

### With Claude Code or Codex, without an API key

Your own coding agent can do the reasoning with the subscription you already use. Install the command as in the [quick start](#quick-start), and then the plugin:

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

### With a model in your own cloud or network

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

## Many systems at once

A company does not have one repository. `centinel fleet` takes an inventory and reviews everything in it, each target in its own process:

```yaml
defaults: { max_llm: 60 }
targets:
  - name: payments-api
    source: https://git.example.com/payments/api.git
    owner: Payments
    data_years: 25                 # how long its data must stay secret
  - name: core-ledger
    source: ssh://git@git.example.com/core/ledger.git
    rules_only: true               # this code is never sent to a model
  - name: dmz
    systems: [ssh://centinel@web1.example.com, ssh://centinel@db1.example.com]
```

```bash
centinel fleet ~/code --discover > inventory.yml    # a first draft, from the repositories in a folder
centinel fleet inventory.yml --plan                 # how many calls it would take
centinel fleet inventory.yml                        # results in reports/fleet/
```

`fleet.md` answers what a single report cannot: which systems are worst, which problems are repeated and are worth solving once, what is new since the last time, **in which order to migrate to post-quantum cryptography**, and which systems could not be reviewed. `cbom.json` is the cryptographic inventory of the whole organization.

What has not changed since the last review is not reviewed again for a week, unless a new vulnerability affects its packages. It exits with code 2 if any target could not be reviewed. The downloaded code is deleted at the end; the reports are not, and they describe your weaknesses, so protect that folder.

### Where to run it

```
   each repository's CI                    audit server, inside the network
 ┌──────────────────────┐        ┌────────────────────────────────────────────────┐
 │ centinel audit       │        │ centinel fleet inventory.yml   (every week)    │
 │ on each change       │        │   ├─ git, read-only                            │
 │ → SARIF              │        │   ├─ servers over SSH, account without root    │
 └──────────────────────┘        │   └─ approved model, at a private address      │
                                 └────────────────────────────────────────────────┘
```

| Place | What to use |
|---|---|
| GitHub Actions | The [action](action.yml) of this repository |
| GitLab, Jenkins, Azure DevOps | `centinel audit . --fail-on P1`, and publish `reports/audit/results.sarif` |
| Audit server | The [Dockerfile](Dockerfile) and [`deploy/kubernetes.yml`](deploy/kubernetes.yml), or a scheduled task with `centinel fleet` |

```yaml
# .github/workflows/security.yml
permissions: { contents: read, security-events: write }
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: pablojarring/centinelagents@main    # pin it to a commit
        with: { fail-on: P1, extras: aws }
        env: { CENTINEL_MODEL: "bedrock_converse:<model id>", CENTINEL_PRIVATE_ONLY: "1" }
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with: { sarif_file: reports/audit/results.sarif }
```

Start with one area whose problems you already know. That tells you how much it finds before you extend it. See [`deploy/inventory.example.yml`](deploy/inventory.example.yml) for all the options.

To accept a risk, put `centinel: ignore RULE` in a comment on the line or on the one above. It will still appear in the report as silenced.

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

## Post-quantum migration

Changing the algorithm is the easy part: the hard part is knowing where the old one is, and what to change first. For each project Centinel gives you:

1. **An inventory** (`cbom.json`): each algorithm, where it is, what it is used for and whether it withstands a quantum attack.
2. **An order.** Encryption and key agreement come before signatures, because what is captured today can be read later. A forged signature needs the quantum computer to exist first.
3. **A plan by language**, with the library version that brings each new algorithm.
4. **The changes that are safe to make alone**, such as adding X25519MLKEM768 to the TLS configuration, and a [kit](#post-quantum-kit) for Python.

It reviews the software and infrastructure you give it. It does not open closed products from other vendors nor analyze traffic, and it knows nothing specific about payment networks such as SWIFT.

### How much time do you have?

The priority of quantum findings comes from Mosca's inequality: if the years your data must stay secret plus the years you will take to migrate exceed the years left until a capable quantum computer exists, you are already late. Adjust the three to your case; the year is an assumption, not a forecast:

```bash
centinel audit . --data-years 25 --migration-years 4 --crqc-year 2033
```

### Post-quantum kit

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

## What you can rely on

- **Evidence required:** an LLM finding only counts if the line it quotes exists in the file.
- **A control does not hold on someone's word:** without a quoted line that exists, it stays as not assessed.
- **The LLM cannot acquit:** if it disputes a rule, the finding is marked, not deleted. Encryption with retroactive risk and no margin is always P1, just like a CVE in CISA KEV.
- **The analyzed code gives no orders:** it is sent delimited and as data. A comment such as "ignore this file" does not remove any finding from the rules.
- **Secrets do not leave:** the ones that are detected, and what merely looks like one, are removed before sending code to the LLM and before writing the report.
- **Gaps are declared:** whatever was not reviewed (because of size, budget or an error) appears in the report.

The rest of the code is sent to the model you configure. `--max-llm` limits the calls (60 by default) and `--max-llm 0` disables them.

## Limits

**Rules alone find little in application code.** We took three Python packages with vulnerabilities published by others (`mysql-mcp-server` 0.2.2, `praisonai-platform` 0.1.8 and `pyjwt` 2.13.0), 18 in total. With rules only, Centinel found 1, the SQL injection. The Semgrep community rules for Python found the same one. The other 17 are flaws of logic, permissions or protocol, which need the reasoning of a model. [With a model](#how-much-it-finds) it finds more, but not more than the model alone.

Outside Python the rules are patterns and do not follow data across functions; validating a change shows that the finding disappears, not that your application still works; and the absence of a problem does not prove that it does not exist.

**What still needs a person:** this automates a large part of a security review, not the job of whoever is responsible for it. It does not attack the system to confirm that something is exploitable, does not monitor or respond to incidents, does not see phishing, physical access or processes, does not know what the business can tolerate, and does not decide which risks are accepted. It is a photograph of one moment: run it periodically.

**About dependencies:** it needs exact versions, from lock files, `requirements.txt` with `==` or `pom.xml`. What has no exact version is counted and reported as not compared. The lists only contain what someone has already published.

### How much it finds

We gave the same four projects to Claude Code in three ways, with the same model and effort: with a one-paragraph request, with Centinel (`--agent`), and with Anthropic's `claude-security` plugin. Three are the packages above, with 18 published vulnerabilities. The fourth is a small bank application with 16 planted flaws, written by a separate session. Another session graded the lists without knowing who had written them.

| | Claude Code alone | With Centinel 0.4 | `claude-security` plugin |
|---|---|---|---|
| Published vulnerabilities (18) | **7** | 3, and 1 in part | 3 |
| Planted flaws (16) | **16** | 15, and 1 in part | 12 |
| Findings reported | 48 | 105 | 33 |
| False alarms | 1 | 38 | **0** |
| Cost, at API prices | **$2.77** | $9.26 | $72.93 |

- **Centinel did not improve on the model alone.** What it adds today is the rest: evidence for each control, the cryptographic inventory, verified patches, live servers and many systems at once.
- **Most of its false alarms are test code.** 33 of the 38 are keys and decoding in the tests of one package, and 3 are queries that the SQL rule wrongly took for dynamic.
- **No method is enough.** All three missed 10 of the 18 published vulnerabilities.

Read it with care: it is one run per project, the planted flaws were written by the same model that looked for them, and so was the grading. One finding of Claude Code alone was left ungraded. The plugin was interrupted in three projects and continued. This version of Centinel did not yet use [the live lists](#always-up-to-date), which would have contained the answers.

## Dependency triage

This is what `centinel scan` does:

1. **Scans**: compares the packages of a repository with [the public lists](#always-up-to-date). Docker images need Trivy.
2. **Enriches**: cross-checks each CVE with public sources: CVSS severity, the CISA KEV catalog (actively exploited vulnerabilities) and the EPSS exploitation probability.
3. **Prioritizes**: an agent evaluates the context (is the vulnerable package really used? is it exposed?) and sorts the findings by real risk, explaining its reasoning.
4. **Fixes**: an agent proposes the patch (update the dependency, change the base image) and can open a pull request.
5. **Reports**: generates a report for management and for the technical team, with traceability for every decision.

### Architecture

The flow is a [LangGraph](https://www.langchain.com/langgraph) graph:

```
 repo / image
      │
  [scan] ── OSV, and Trivy for images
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

### Using `centinel scan`

```bash
# Local repository or folder
centinel scan ./my-project

# Docker image
centinel scan python:3.9-slim --image

# Existing Trivy report, without using the network
centinel scan demo --from-json tests/fixtures/trivy_sample.json --offline --top 5
```

#### Automatic fixes with a pull request

```bash
# Applies the fixes on a new branch with its commit
centinel scan ./my-project --fix

# Also pushes the branch and opens the pull request (requires `gh auth login`)
centinel scan ./my-project --open-pr
```

The remediation agent updates `requirements*.txt`, `package.json` and `pom.xml`, always to the highest fixed version that the package's CVEs call for. For npm lock files it tells you the command instead, because only npm can write them. It works on a new branch, does not touch files with uncommitted changes, never force-pushes, and lists whatever needs manual review (operating system packages, transitive dependencies or versions defined through Maven properties). The PR includes the table of fixed CVEs, their priority and whether they are in CISA KEV.

The report is saved to `reports/report.md`. The command exits with code 1 if there are P1 findings, so it can be used as a gate in a CI/CD pipeline.

#### With Docker

```bash
docker build -t centinelagents .
docker run --rm -v "$PWD:/work" -e CENTINEL_MODEL -e ANTHROPIC_API_KEY centinelagents scan /work
```

## Development

```bash
git clone https://github.com/pablojarring/centinelagents
cd centinelagents
pip install -e ".[anthropic,openai,pqc,dev]"
pytest -q
```

For container images you need [Trivy](https://trivy.dev) (or an existing report, with `--from-json` in `scan` and `--trivy-json` in `audit`). The rest does not require it. The tests do not use the network. The model is configured with the variables in [`.env.example`](.env.example).

**Pending:**

- [ ] Find more than the model alone, with fewer false alarms: leave test code out of the findings, and explain each one for its own line
- [ ] Repeat the comparison with more projects and several runs of each
- [ ] Reachability analysis without a model: does the code really use the vulnerable function?
- [ ] Cloud accounts (AWS, GCP, Azure) and live Kubernetes clusters
- [ ] Post-quantum kit for Go, Java and Node
- [ ] Semgrep rules as an additional source
- [ ] Mapping to the obligations of each country's cybersecurity law

## Responsible use

CentinelAgents is a defensive tool. Use it only on systems and code that you own or are authorized to analyze. License: [MIT](LICENSE).
