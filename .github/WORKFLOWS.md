# GitHub Actions workflow review

Reviewed on 2026-12-29 for [#322](https://github.com/ADORSYS-GIS/keycloak-oid4vp-plugin/issues/322).
Update this record when a workflow gains a trigger or a write permission.

## Permissions

Every workflow declares its `GITHUB_TOKEN` permissions explicitly. Most only read the
repository. These jobs have write access:

- `docs.yml` publishes GitHub Pages from `main`.
- `release.yml` creates the GitHub release.
- `eudiplo-compatibility.yml` authenticates to the AI gateway with OIDC and comments on pull
  requests during validation runs.
- `opencode.yaml` authenticates to the AI gateway with OIDC and lets OpenCode push changes and
  post to pull requests or issues.

## Triggers

- **Pull requests:** all pull request triggers use `pull_request`. For a pull request from a
  fork, GitHub gives the job a read-only token and no secrets or OIDC token. No workflow uses
  `pull_request_target` or `workflow_run`, and both OpenCode workflows skip fork pull requests.
- **EUDIPLO compatibility:** pull request and manual runs validate the workflow. The scheduled
  run's prompt describes a baseline update pull request, but the workflow has never been able
  to push one. Adding that needs `contents: write` and a step that commits only the allowed
  files.
- **OpenCode comments:** `issue_comment` runs with this repository's permissions, even for a
  comment on a fork pull request. `authorize-comment` allows the review only when the
  commenter has write access, the comment contains `/oc` or `/opencode`, and the pull request
  comes from this repository.

## Action pinning

Every external action and reusable workflow referenced here is pinned to a full commit SHA.
Dependabot updates these pins, except `anomalyco/opencode/github`, whose updates cannot be
validated automatically. When adding an action, pin it the same way, note its release
version in a comment, and confirm that the SHA matches the upstream release tag.

## Remaining risks

| Risk | Mitigation |
| --- | --- |
| The shared `opencode-review.yml` workflow in `ADORSYS-GIS/ai-governance` uses unpinned actions, and its review job receives write and OIDC access. | The shared workflow is pinned to a commit SHA, and fork pull requests are excluded. Pinning its inner actions needs a change in `ai-governance`. |
| `anomalyco/opencode/github@v1.16.2` downloads and runs the latest OpenCode installer, so pinning the action does not pin the code it runs. Later OpenCode releases removed this action. | Install a pinned OpenCode version directly, or retire the OpenCode workflows. |
| OpenCode can run shell commands with access to the job's `GITHUB_TOKEN` and gateway token. The edit restrictions in `eudiplo-compatibility.yml` do not limit shell access, and its scheduled run reads content from the external EUDIPLO repository. | User-triggered runs require write access. The `main` ruleset requires an approving review, so a pushed branch still needs review before merging. |
| Every run of `eudiplo-compatibility.yml` receives `pull-requests: write`, although only pull request validation runs use it, because a job's permissions cannot depend on the event. | Fork pull requests are skipped, and OpenCode requires the actor to have write access. |
| Release tags are not protected, so anyone with write access can publish a release. | A repository administrator can add a tag ruleset for `v*` or move the release secrets into a protected environment. |
| `opencode-review.yml` shares review sessions publicly by default on public repositories. | The repository is already public. Disabling sharing needs a change in `ai-governance`. |
