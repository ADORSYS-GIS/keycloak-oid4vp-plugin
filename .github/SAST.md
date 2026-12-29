# Static application security testing (SAST)

The [SAST workflow](workflows/sast.yml) runs the shared `sast-semgrep.yml` template from
`ADORSYS-GIS/adorsys-ci-cd-templates`, pinned to a commit SHA. See the template's
[SAST documentation](https://github.com/ADORSYS-GIS/adorsys-ci-cd-templates/blob/main/docs/sast.md).

One scan covers the whole repository with Semgrep's community rules. That includes the Java
plugin, the TypeScript admin UI, the login theme's JavaScript, the `demo/` and `e2e/` code,
and the GitHub Actions workflows. [`.semgrepignore`](../.semgrepignore) excludes test
directories and known test material. FreeMarker templates are not covered.

## When it runs

The workflow runs on pull requests to `main`, on pushes to `main`, weekly on `main`, and
manually from the Actions tab.

## Where to find results

Results appear in the `semgrep` check on the pull request or commit. Each annotation shows
the file, the line, the message, and the Semgrep rule ID.

- On a pull request, the check lists findings in the files the pull request changes.
- On `main`, the check lists findings across the whole repository.
- On a pull request from a fork, findings are written to the workflow log instead of a check.

A failed scan on `main` sends a notification to Discord.

## Severity

| Semgrep / SARIF level | Severity         | Effect                  |
| --------------------- | ---------------- | ----------------------- |
| `error`               | High or Critical | Fails the SAST workflow |
| `warning`             | Medium           | Reported only           |
| `note`                | Low              | Reported only           |

A manual run on a branch other than `main` is advisory. The scan blocks merging only after
a repository administrator adds `SAST / scan` to the required status checks of the `main` ruleset.

## Triage

- **Pull requests:** the author triages each reported finding before merging, and the
  reviewer confirms the decision.
- **`main`:** the ADORSYS GIS Team reviews the weekly scan and any Discord failure
  notification, and assigns each new finding to an owner.

Resolve each finding in one of these ways:

1. **Fix it.** See [Remediation](#remediation).
2. **Suppress a false positive.** See [False positives](#false-positives).
3. **Accept the risk.** See [Accepted risks](#accepted-risks).

If the workflow fails without findings, check the job log. Semgrep downloads its rules on
each run, so an outage can fail the scan. Rerun the workflow once the service recovers.

## Remediation

- **High or Critical on a pull request:** fix it in that pull request, even if the finding
  predates the change.
- **High or Critical on `main`:** track it with an owner and a target date, and fix it in a
  dedicated pull request.
- **Medium or Low:** fix it in the same pull request, or track it in an issue with an owner.
- Add a regression test for a confirmed vulnerability where practical.

This repository is public. If a finding is exploitable, discuss it privately with the
ADORSYS GIS Team and keep exploit details out of issues and pull requests.

## False positives

Suppress a false positive with a `nosemgrep` comment on the line directly above the flagged
line. Always name the rule ID and give the reason:

```java
// nosemgrep: <rule-id> -- <reason>
```

Use the comment syntax of the file, such as `//` in Java and TypeScript or `#` in YAML.
Do not use a bare `nosemgrep`, which hides every rule on that line.

To exclude a whole file that cannot hold a comment, add its path to `.semgrepignore` with a
comment explaining why. The reviewer checks the reason before approving the pull request.

## Accepted risks

A real finding that cannot be fixed yet may be accepted for up to 90 days. Record the
reason, the approver, and the expiry date in an issue, or privately if the finding is
exploitable. Then suppress the finding:

```java
// nosemgrep: <rule-id> -- accepted, expires <YYYY-MM-DD>
```

Semgrep does not enforce the expiry date. During the weekly review, search the repository
for `nosemgrep:` comments marked `accepted`, and fix or renew any that are close to expiring.

## Running the scan locally

Run the same `semgrep scan --config auto` command that the pinned template uses, with the
Semgrep version pinned there. Use a clean checkout so local build output is not scanned.

## Known limitations

- The shared template treats a failure to publish results as advisory after three retries.
  If the `semgrep` check is missing from a successful run, inspect the job log for a
  reviewdog warning before treating the run as clean.
- `--config auto` fetches the current community rules on each run, so a new rule can report
  findings in unchanged code. It also enables Semgrep's usage metrics.
