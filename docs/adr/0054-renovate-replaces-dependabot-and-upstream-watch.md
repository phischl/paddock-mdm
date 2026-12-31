# 0054 — Renovate replaces Dependabot version updates and the upstream watch
Status: Accepted (architect, 2026-11-14; maintainer decisions Q11 of 2026-11-09 and §3.4 of 2026-11-14; plan
`docs/plans/M12h-2-supply-chain-and-mfa-enrolment.md`). Supersedes the "Upstream version watch" part (II) of ADR 0037.

## Context

Two mechanisms keep dependencies current today:

- **Dependabot version updates** (`.github/dependabot.yml`): Go modules in five directories, npm in `server/web`,
  GitHub Actions and the Compose directory, weekly, grouped minor+patch.
- **The upstream watch** (ADR 0037 II, `tools/upstreamwatch`, workflow `upstream-watch.yml`): one issue per outdated
  pin that Dependabot cannot see: the images pinned by tag and digest in `deploy/compose/versions.env`, the compiler's
  Himmelblau default, the fleetd build and the Fleet NVD release URLs. Issues, not pull requests, because every pin
  carried a gate a person had to run before merging.

In practice the maintainers bundle the issues into one bump PR within days. Patch
bumps cost a person's time every week, and Dependabot and the watch disagree on grouping and timing. ADR 0037 rejected
Renovate because it was a new dependency with write access that nobody had approved; the maintainer has approved it
(Q11) and decided on 2026-11-14: patch-level updates including image digests are grouped weekly and merged
automatically once CI is fully green; minor and major updates arrive as pull requests for review.

Dependabot **security alerts** are a separate GitHub feature (the dependency graph) and are not part of this decision.

## Options

- **A — Keep Dependabot and the watch.** − The weekly manual bundle stays; no automerge for the pins the watch covers.
- **B — Mend's hosted Renovate GitHub App.** + No workflow to maintain. − A third party holds a permanent
  installation token with contents and pull-request write access; its runtime and version are outside the
  repository's control.
- **C — Self-hosted Renovate in a GitHub Actions workflow, authenticated as a GitHub App owned by the maintainer, the
  action pinned by commit SHA and the Renovate image pinned by digest.** + The token is minted per run
  (`actions/create-github-app-token`) and expires after an hour; the configuration and version are reviewed in the
  repository; covers every manager in one place (gomod, npm, github-actions, docker digests, custom regex managers for
  `versions.env`, the Himmelblau pin and the Fleet NVD URL). − One new workflow, one GitHub App and its private key
  as a repository secret; the maintainer creates the App. **Chosen.**

## Decision

1. Renovate runs self-hosted (option C) from `.github/workflows/renovate.yml`, weekly (Monday 04:00 UTC) and on
   `workflow_dispatch`, with the configuration in `renovate.json5` at the repository root, against `main`.
2. **Grouping and merging.** One group `patch-weekly` for every `patch` and `digest` update across all managers:
   automerge through GitHub's native auto-merge once every required check is green. One pull request per dependency
   for `minor` and `major`, never automerged, labelled `dependencies`. Updates of `postgres`, `goauthentik/server`,
   `openbao/openbao`, `rustfs/rustfs`, `fleetdm/fleet`, `fleetdm/fleetctl` and the Himmelblau pin are never
   automerged, whatever their level: each carries a gate (restore drill, I2, the WORM gate, F0–F4, the identity VM
   gates) that CI does not run.
3. The `@playwright/test` package and `PLAYWRIGHT_IMAGE` move in one group; TypeScript majors stay ignored (as in
   Dependabot today).
4. **Automerge and the main ruleset.** `main` requires a pull request with a code-owner review. Automerge of the
   `patch-weekly` group needs the Renovate App as a bypass actor of that review rule, set by the maintainer; until it
   is set the group pull request is merged by a maintainer after green CI (the current practice).
5. Dependabot version updates (`.github/dependabot.yml`), `tools/upstreamwatch`, `upstream-watch.yml` and the
   `make upstream-check` target are removed once Renovate's dependency dashboard lists every pin that the watch
   covers (coverage test in the plan). Dependabot security alerts stay on.

## Consequences

- + Patch-level upkeep needs no person when CI is green; one tool, one dashboard, one grouping.
- + Every pin of `versions.env` becomes a pull request with a resolved digest instead of an issue.
- − A GitHub App with write access exists (least privilege: contents, pull requests, issues, workflows read-only is
  not enough because Renovate updates workflow pins: `workflows: write`); its key is a repository secret and must be
  rotated like other secrets.
- − Automerge trusts CI. CI runs lint, unit and integration tests, the secret scan, trivy and the web build on every
  pull request, and acceptance only on pull requests to `main` — the Renovate group targets `main`, so acceptance
  runs too. Pins with gates outside CI are excluded (decision 2).
- Re-evaluate when CI coverage changes or a bad automerged patch reaches a release.

## Amendment 2026-11-14 b — no GitHub App, no automerge (maintainer decision)

Status of this amendment: **Accepted** except point 4, which is **Proposed** (open design choice, recommendation given).

The maintainer decided: no GitHub App, no bypass of the code-owner review rule, no automerge. Renovate only opens
grouped pull requests; a maintainer merges them within days once CI is fully green. This replaces decisions 1, 2
(automerge parts) and 4, and changes decision 5.

**Constraints of the workflow token (`GITHUB_TOKEN`)**, which is all Renovate gets now:

- Events caused by `GITHUB_TOKEN` start no workflow run, except `workflow_dispatch` and `repository_dispatch`
  (GitHub Actions documentation, "Triggering a workflow from a workflow"). A pull request Renovate opens or updates
  therefore runs **no** `pull_request` CI on its own.
- `GITHUB_TOKEN` cannot be granted the `workflows` permission, so it cannot push changes to `.github/workflows/`:
  Renovate cannot update the SHA pins of GitHub Actions.
- Creating pull requests with `GITHUB_TOKEN` requires the repository setting "Allow GitHub Actions to create and approve
  pull requests" (a setting, not an App or a secret; set by the maintainer).

**Decisions.**

1. Renovate runs from `.github/workflows/renovate.yml` with `GITHUB_TOKEN` (`contents: write`, `pull-requests: write`,
   `issues: write` for the dependency dashboard), weekly and on `workflow_dispatch`. No App, no new secret.
2. Grouping without automerge: one group `patch-weekly` (patch and digest), one PR per minor or major update, the gated
   pins of decision 2 always separate; `automerge: false` everywhere.
3. The `github-actions` ecosystem stays with **Dependabot version updates** (its pull requests trigger CI and it may
   update workflow files); `.github/dependabot.yml` keeps exactly that block. Renovate's `github-actions` manager is
   disabled. Decision 5 accordingly removes only the other Dependabot blocks and the upstream watch.
4. **CI for Renovate's pull requests — open, for the orchestrating maintainer to choose:**
   - **(A) Dispatch CI from the Renovate workflow.** `ci.yml` gains `workflow_dispatch` (input `base`, default `main`)
     and treats a dispatch like a pull request to `base` in its pull-request-only steps; the Renovate workflow, after
     its run, dispatches `ci.yml` once for every open `renovate/*` branch whose head commit has no CI run yet. The check
     runs attach to the head commit and satisfy the required checks. + Fully automatic, no secret. − `ci.yml` gains a
     trigger and an event-dependent branch in several jobs; a later push by Renovate to an open branch needs the next
     Renovate run to be dispatched again.
   - **(B) Close and reopen.** The maintainer (with a personal token) closes and reopens each Renovate pull request
     before merging; `reopened` is a `pull_request` event by a user and runs the full CI. + No workflow change. − A
     manual step per pull request (merging is manual anyway).
   - (C) A personal access token or App for Renovate — excluded by the maintainer.
   **Recommendation: (B) for alpha.11** (no change to the CI workflow that guards every pull request, and the merge is a
   manual step anyway); revisit (A) if Renovate's volume makes the extra step costly. PDK-1023 implements decisions 1–3
   and whichever of (A) or (B) is chosen; until the choice it implements (B), which needs no code.

## Amendment 2026-12-17 — ShellCheck as a digest-pinned tooling image (architect, PDK-1428)

Status of this amendment: **Accepted** (the maintainer accepts the new container image, main §M62).

**Context.** `make lint-shell` ran whatever `shellcheck` was on the `PATH`: the package of the `ubuntu-24.04` runner
image in CI, which moves with runner updates, and usually nothing at all on a developer host, where every lane helped
itself with an ad-hoc `koalaman/shellcheck` run. ShellCheck 0.12.0 reports 27 SC2337, 7 SC2336 and 12 SC2329 on a tree
that 0.10.0 accepts (PDK-1385a), so the version decides whether the lint is green, and nothing pinned it. It was the
only linter of `make lint` outside the pins this ADR keeps current.

**Options.**

- **A — Keep the host binary.** + Nothing to pull. − The version drifts with the runner image and differs per
  developer host; new checks arrive unannounced; Renovate cannot see it.
- **B — Download the upstream release binary, pinned by version and SHA-256.** + No container. − Download and
  verification code of our own, one checksum per architecture, and a custom Renovate manager that cannot update the
  checksums, so every bump is manual work.
- **C — The upstream image `koalaman/shellcheck`, pinned by tag and index digest in `deploy/compose/versions.env`.**
  + The same mechanism as golangci-lint, gitleaks and Trivy; the existing custom manager for `*_IMAGE` lines covers it
  without a configuration change; multi-architecture (amd64, arm64); the image holds one static binary (8 MB).
  − `make lint-shell` needs Docker and, once per digest, registry access; `make lint` needs both already. **Chosen.**
- **D — `koalaman/shellcheck-alpine`.** Adds a shell and a package manager the lint does not use. Rejected.

**Decisions.**

1. **Image and pin.** `SHELLCHECK_IMAGE=koalaman/shellcheck:v0.12.0@sha256:58f379f5dc85dd049c9795f66706745f7cf9c8638f5149f4a5b87c0d42de4149`
   in `deploy/compose/versions.env` below `# Build and tooling images` (never part of the operator bundle). The digest
   is the multi-architecture image index (`docker buildx imagetools inspect`, resolved 2026-12-17; linux/amd64 manifest
   `sha256:f619045892a01fc24fca1f0e496db18fc4f8db6f71bd691d3042ad33bfac6514`, which is also what the tag `stable`
   serves). 0.12.0 is the current stable release; the tree is clean under it once PDK-1385a is merged, and stays
   clean under 0.10.0.
2. **One way to run it.** `make lint-shell` runs ShellCheck only from `SHELLCHECK_IMAGE`, locally and in CI, with the
   flags it had (`-x -P SCRIPTDIR`, `-s sh` or `-s bash` by shebang). There is **no** fallback to a host `shellcheck`:
   a fallback is the drift this amendment removes. Without Docker, or when Docker cannot run the image, the target
   fails and says so.
3. **Least privilege.** The container gets the repository as a read-only mount and nothing else: `--network none`,
   `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges`, the caller's uid and gid. A linter needs no
   network and no write access; the file list is still built on the host with `git ls-files`.
4. **Upkeep.** The generic custom manager of `renovate.json5` for `*_IMAGE` lines covers the pin (`make renovate-check`
   proves it), and the upstream watch gets a row with the gate `make lint-shell`. No package rule: CI runs that gate
   itself, so the pin is not a gated pin in the sense of decision 2. A bump that brings new checks fails `lint` on its
   own pull request, and the scripts are fixed there; never by lowering the pin or by a blanket `disable`.
   Dependabot does not see `versions.env` and is not changed.
5. **License.** ShellCheck is GPL-3.0. It is run as a separate tool on the source tree and is neither linked nor
   distributed, as golangci-lint; `docs/compliance/third-party.md` lists it under the build and test tools.

**Consequences.**

- + CI and every developer host lint with the same ShellCheck build; a new check arrives as a reviewed pull request.
- + No runner package and no host installation is involved any more.
- − `make lint-shell` alone now needs Docker (it needed only a host binary before) and a first pull from Docker Hub.
- − Rootless Docker and SELinux-enforcing hosts are not covered by the mount as specified (uid mapping, labels), as
  for the other tooling images of the Makefile.
- Re-evaluate if upstream stops publishing the image for a release, or if Docker Hub pulls become unreliable in CI.
