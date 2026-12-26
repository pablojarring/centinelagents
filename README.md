# CentinelAgents

An **AI agent swarm** that audits a whole codebase, prioritizes its vulnerabilities by real risk, proposes changes that have already been checked, and prepares the **migration to post-quantum cryptography**.

> Status: in development.

| Command | What it does |
|---|---|
| `centinel audit` | Audits your code: vulnerabilities, cryptography vulnerable to quantum computers, migration plan and suggested changes |
| `centinel scan` | Prioritizes the CVEs in your dependencies or in a Docker image and opens the pull request that fixes them |
| `centinel pqc-kit` | Copies a post-quantum hybrid encryption and signature module into your project |

## Problem

Vulnerability scanners return hundreds of findings, and almost all of them show up as "critical". Security teams lose time deciding what to fix first, and many vulnerabilities that are being exploited in the real world stay in the queue. In Ecuador, the Organic Law for the Strengthening of Cybersecurity (in force since May 2026) adds the obligation to manage risks and mitigate vulnerabilities in a documented way.

There is a second, quieter problem: RSA, Diffie-Hellman and elliptic curves will stop protecting data once a sufficient quantum computer exists, and whoever captures encrypted traffic today will be able to read it then. NIST deprecates them after 2030 and disallows them after 2035 (IR 8547). Almost no organization even knows where it uses them.

## Auditing with the swarm

```bash
centinel audit ./my-project
```

```
recon ─┬─ rules ───────────┐
       ├─ dependencies ────┤
       └─ specialist × N ──┴─ consolidate ─ skeptic × N ─ prioritize ─ fixer × N ─ validate ─ write_report
```

| Agent | Job |
|---|---|
| **Rules** | Deterministic base. Analyzes Python through its syntax tree, and JavaScript/TypeScript, Java, Kotlin, Go, Rust, C#, PHP, Ruby, C/C++, nginx, HAProxy, SSH, Docker and GitHub Actions through patterns |
| **Dependencies** | Reuses `centinel scan` (Trivy, CISA KEV, EPSS) |
| **Specialists** (LLM) | Cryptography, injection, configuration and business logic, in parallel, over all the code |
| **Skeptic** (LLM) | Tries to refute each finding with its context |
| **Fixer** (LLM) | Proposes the smallest change that fixes each file |
| **Validator** | Analyzes each change again and rejects the ones that do not fix the problem, break the syntax or introduce another problem |

Without an LLM configured, the rules, the dependencies, the plan and the mechanical fixes still work. With an LLM you also get logic and authorization flaws, which no rule can see.

### Results

In `reports/audit/`:

| File | Contents |
|---|---|
| `report.md` | Summary for management, staged plan, findings, coverage, and everything that was discarded with the reason |
| `changes.patch` | Validated changes, for `git apply` |
| `cbom.json` | Cryptographic inventory in CycloneDX 1.6: which algorithm, where, and whether it withstands a quantum attack |
| `results.sarif` | For GitHub Code Scanning |
| `findings.json` | Everything, for further processing |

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
- **The LLM cannot acquit:** if it disputes a rule, the finding is marked, not deleted. Encryption with retroactive risk and no margin is always P1, just like a CVE in CISA KEV.
- **The analyzed code gives no orders:** it is sent delimited and as data. A comment such as "ignore this file" does not remove any finding from the rules.
- **Secrets do not leave:** the ones that are detected are removed before sending code to the LLM and before writing the report.
- **Gaps are declared:** whatever was not reviewed (because of size, budget or an error) appears in the report.

The rest of the code is sent to the model provider you configure. `--max-llm` limits the calls (60 by default) and `--max-llm 0` disables them.

**Limits:** outside Python the rules are patterns and do not follow data across functions; validating a change shows that the finding disappears, not that your application still works; and the absence of a problem does not prove that it does not exist.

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
- [ ] Live check of whether a server negotiates X25519MLKEM768
- [ ] Post-quantum kit for Go, Java and Node
- [ ] Semgrep rules as an additional source
- [ ] PDF report and mapping to the obligations of the Cybersecurity Law
- [ ] Deployment as a service on Kubernetes

## Responsible use

CentinelAgents is a defensive tool. Use it only on systems and code that you own or are authorized to analyze.
