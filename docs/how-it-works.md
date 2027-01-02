# How it works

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

## The seven stages

An audit goes through seven stages. The ones in the middle use the model; the rest is ordinary code.

1. **Look.** It updates [what is known today](live-data.md), reads the project without running it, removes the secrets, and builds a map: components, entry points, containers, networks and what each one can reach.
2. **Apply the rules.** For Python it follows data through the syntax tree. For the other languages and the infrastructure it uses patterns.
3. **Build the team.** It measures the project and decides how many agents it needs, which specialties, and how many times they will go over it.
4. **Investigate.** Specialists read the riskiest parts. Investigators take a question ("does every operation check who owns the object?") and follow it from file to file until they can prove an answer.
5. **Doubt.** Skeptics receive each finding with its context and try to refute it.
6. **Fix.** For what survives, it proposes the smallest change and verifies it.
7. **Explain.** It orders everything by real risk and writes the report, including what was not reviewed.

## The swarm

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
| **Dependencies** | Orders the vulnerable packages by real risk, and says where your code imports each one (Python, JavaScript and Go). This never lowers a priority. If [Trivy](https://trivy.dev) is installed, it also adds container images and their system packages |
| **Specialists** (LLM) | Cryptography, injection, configuration, business logic, AI applications and privacy, in parallel. Only the ones the code needs |
| **Investigators** (LLM) | Each one receives some controls and follows them between files: lists, reads and searches in a read-only copy until it can prove an answer |
| **Skeptics** (LLM) | Try to refute each finding with its context. In large projects, three vote on each serious one |
| **Fixer** (LLM) | Proposes the smallest change that fixes each file |
| **Validator** | Analyzes each change again and rejects the ones that do not fix the problem, break the syntax or introduce another problem |

Without an LLM configured, the rules, the dependencies, the plan and the mechanical fixes still work. With an LLM you also get logic and authorization flaws, which no rule can see.

## Example: template injection

A page greets you by name. Someone writes `{{7*7}}` as their name, and the page answers "Hello 49": the server ran it. With other text, that becomes control of the server.

```python
render_template_string("<h1>Hello " + name + "</h1>")              # P1: the name becomes part of the program
render_template_string("<h1>Hello {{ name }}</h1>", name=name)     # Centinel's patch: the name is only data
```

Centinel detects it in Python (Jinja2, Mako), JavaScript (EJS, Nunjucks, Pug, Handlebars), PHP (Twig, Blade, Smarty), Ruby (ERB), Java (FreeMarker, Velocity, SpEL), Go and C#. For the most common form in Flask it also writes the patch. We ran that application before and after: the calculation and the system command that worked before are shown as plain text.

## A team the size of the project

The team is not fixed. The planner looks at lines, components, languages, entry points, containers, networks and machines, and at what each file does, and decides who is called:

| Size | Investigator steps | Waves | Skeptics per serious finding | Controls per investigator |
|---|---|---|---|---|
| Small (≤ 6 points) | 3 | 1 | 1 | 8 |
| Medium (≤ 40) | 5 | up to 2 | 1 | 5 |
| Large (≤ 200) | 6 | up to 3 | 3 | 3 |
| Very large | 8 | up to 4 | 3 | 2 |

One point is a thousand lines of code; each additional component, language, network, container or machine adds more. After each wave, a new serious finding opens an investigation of its variants, and it stops when nothing new appears. `--max-llm` is always the ceiling: if it is not enough to cover everything, the riskiest goes first and the report says what was left out.

## Control scorecard

The report answers for 23 controls, from least privilege, secrets, encryption, integrity and constant-time comparison to network segmentation, injection, supply chain, sessions, prompt injection, permissions in RAG, limited agency, re-identification, retention and automated decisions about people. For each one it says what it guarantees, against whom, and how we know:

| State | Meaning |
|---|---|
| Fails | There is a finding or a quoted line that shows it |
| Holds, with proof | An investigator quoted the line that enforces it, and the line exists |
| No failures found | The rules did not see it fail. It is not the same as being secure |
| Not assessed | The rules cannot judge it: it needs an LLM or a person. The report leaves the question written down |

## Results

In `reports/audit/`:

| File | Contents |
|---|---|
| `report.md` | Summary for management, control scorecard, network and attack paths, team, staged plan, findings, coverage, and everything that was discarded with the reason |
| `changes.patch` | Validated changes, for `git apply` |
| `cbom.json` | Cryptographic inventory in CycloneDX 1.6: which algorithm, where, and whether it withstands a quantum attack |
| `results.sarif` | For GitHub Code Scanning |
| `findings.json` | Everything, for further processing |
| `access-log.json` | Each command that was run on a live system |

## Applying the changes

```bash
# New branch, only if the tests pass with the changes in place
centinel audit . --fix --test-cmd "pytest -q"

# Also pushes the branch and opens the pull request
centinel audit . --open-pr --test-cmd "pytest -q"
```

It works in a temporary worktree: it does not touch your working copy or your current branch. `--test-cmd` runs the repository's code, so use it only with code you trust.
