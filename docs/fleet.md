# Many systems at once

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

## Where to run it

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
| GitHub Actions | The [action](../action.yml) of this repository |
| GitLab, Jenkins, Azure DevOps | `centinel audit . --fail-on P1`, and publish `reports/audit/results.sarif` |
| Audit server | The [Dockerfile](../Dockerfile) and [`deploy/kubernetes.yml`](../deploy/kubernetes.yml), or a scheduled task with `centinel fleet` |

```yaml
 .github/workflows/security.yml
permissions: { contents: read, security-events: write }
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: pablojarring/centinelagents@v0.6.0
        with: { fail-on: P1, extras: aws }
        env: { CENTINEL_MODEL: "bedrock_converse:<model id>", CENTINEL_PRIVATE_ONLY: "1" }
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with: { sarif_file: reports/audit/results.sarif }
```

Start with one area whose problems you already know. That tells you how much it finds before you extend it. See [`deploy/inventory.example.yml`](../deploy/inventory.example.yml) for all the options.

To accept a risk, put `centinel: ignore RULE` in a comment on the line or on the one above. It will still appear in the report as silenced.
