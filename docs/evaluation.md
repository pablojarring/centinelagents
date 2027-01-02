# How much it finds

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

Read it with care: it is one run per project, the planted flaws were written by the same model that looked for them, and so was the grading. One finding of Claude Code alone was left ungraded. The plugin was interrupted in three projects and continued. This version of Centinel did not yet use [the live lists](live-data.md), which would have contained the answers.

## Limits

**Rules alone find little in application code.** We took three Python packages with vulnerabilities published by others (`mysql-mcp-server` 0.2.2, `praisonai-platform` 0.1.8 and `pyjwt` 2.13.0), 18 in total. With rules only, Centinel found 1, the SQL injection. The Semgrep community rules for Python found the same one. The other 17 are flaws of logic, permissions or protocol, which need the reasoning of a model. [With a model](evaluation.md) it finds more, but not more than the model alone.

Outside Python the rules are patterns and do not follow data across functions; validating a change shows that the finding disappears, not that your application still works; and the absence of a problem does not prove that it does not exist.

**What still needs a person:** this automates a large part of a security review, not the job of whoever is responsible for it. It does not attack the system to confirm that something is exploitable, does not monitor or respond to incidents, does not see phishing, physical access or processes, does not know what the business can tolerate, and does not decide which risks are accepted. It is a photograph of one moment: run it periodically.

**About dependencies:** it needs exact versions, from lock files, `requirements.txt` with `==` or `pom.xml`. What has no exact version is counted and reported as not compared. The lists only contain what someone has already published. "No import found" does not mean that a package is safe: another package can use it, or it can be loaded by its name.
