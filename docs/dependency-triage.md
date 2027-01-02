# Dependency triage

This is what `centinel scan` does:

1. **Scans**: compares the packages of a repository with [the public lists](live-data.md). Docker images need Trivy.
2. **Enriches**: cross-checks each CVE with public sources: CVSS severity, the CISA KEV catalog (actively exploited vulnerabilities) and the EPSS exploitation probability.
3. **Prioritizes**: an agent evaluates the context (is the vulnerable package really used? is it exposed?) and sorts the findings by real risk, explaining its reasoning.
4. **Fixes**: an agent proposes the patch (update the dependency, change the base image) and can open a pull request.
5. **Reports**: generates a report for management and for the technical team, with traceability for every decision.

## Architecture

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

## Risk score (0–100)

| Factor | Points |
|---|---|
| Technical severity (CVSS × 5) | up to 50 |
| In CISA KEV (active exploitation) | +30 |
| Used in ransomware campaigns | +5 |
| EPSS exploitation probability | up to 10 |
| Has a fixed version | +5 |

P1 = in KEV or ≥ 55 · P2 ≥ 40 · P3 ≥ 25 · P4 the rest.

## Using `centinel scan`

```bash
 Local repository or folder
centinel scan ./my-project

 Docker image
centinel scan python:3.9-slim --image

 Existing Trivy report, without using the network
centinel scan demo --from-json tests/fixtures/trivy_sample.json --offline --top 5
```

### Automatic fixes with a pull request

```bash
 Applies the fixes on a new branch with its commit
centinel scan ./my-project --fix

 Also pushes the branch and opens the pull request (requires `gh auth login`)
centinel scan ./my-project --open-pr
```

The remediation agent updates `requirements*.txt`, `package.json` and `pom.xml`, always to the highest fixed version that the package's CVEs call for. For npm lock files it tells you the command instead, because only npm can write them. It works on a new branch, does not touch files with uncommitted changes, never force-pushes, and lists whatever needs manual review (operating system packages, transitive dependencies or versions defined through Maven properties). The PR includes the table of fixed CVEs, their priority and whether they are in CISA KEV.

The report is saved to `reports/report.md`. The command exits with code 1 if there are P1 findings, so it can be used as a gate in a CI/CD pipeline.

### With Docker

```bash
docker build -t centinelagents .
docker run --rm -v "$PWD:/work" -e CENTINEL_MODEL -e ANTHROPIC_API_KEY centinelagents scan /work
```
