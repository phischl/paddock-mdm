# Supply chain

## Dependency updates

Renovate (`.github/workflows/renovate.yml`, configuration `renovate.json5`) runs every Monday at 04:00 UTC and on
demand (`workflow_dispatch`). It keeps the dependency dashboard issue, opens one `patch-weekly` pull request with all
patch and digest updates, and one pull request per minor or major update. Nothing merges itself: automerge is off
everywhere. GitHub Actions stay with Dependabot.

Pins with a gate a person runs before merging carry the label `gated-pin` (see `deploy/compose/versions.env`).

### Merging a Renovate pull request

Pull requests that the workflow opens with `GITHUB_TOKEN` do not start the CI workflows. Before merging one:

1. Close and reopen it: `gh pr close <number> && gh pr reopen <number>`.
2. Wait until every required check is green on the head commit.
3. Merge it.

### Precondition

The repository setting "Allow GitHub Actions to create and approve pull requests" must be enabled. Without it the
workflow cannot open pull requests and fails; do not work around it with another token.

### Coverage check

`make renovate-check` (part of `make lint`) fails when a line of `deploy/compose/versions.env` or the compiler's
Himmelblau default is not matched by a `customManagers` pattern of `renovate.json5`. `renovate.json5` must stay within
JSON with comments and trailing commas (quoted keys), because the check parses it that way. The `GITLEAKS_DEFAULT_CONFIG_*`
lines are intentionally unmanaged: they follow `GITLEAKS_IMAGE` through `make scan-secrets-check`.

Renovate matches every `matchStrings` entry against the whole file content, with the flags exactly as written, so an
anchored pattern (`^…$`) needs `(?m)` to match a line. The check does the same and additionally fails when a custom
manager extracts no dependency from any of its files (PDK-1130c). To see what Renovate itself extracts, run the pinned
image from the repository root (image reference as in `.github/workflows/renovate.yml`):

```
docker run --rm -v "$PWD:/repo" -w /repo -e LOG_LEVEL=debug ghcr.io/renovatebot/renovate:44@sha256:<digest> \
  renovate --platform=local --dry-run=extract
```

A line `No dependencies found in file for custom regex manager` in the output is a manager that extracts nothing.

## Package sources of the images

The images install Debian packages from the pinned Debian base only, with one exception: the pgBackRest image
(`deploy/compose/pgbackrest/Dockerfile`) installs `pgbackrest` from the PostgreSQL project's apt repository (PGDG,
`https://apt.postgresql.org/pub/repos/apt`, suite `trixie-pgdg`, component `main`), because Debian's pgBackRest does not
support PostgreSQL 19 (ADR 0064, amendment 2026-12-10 point 1).

- **Version:** `PGBACKREST_VERSION` in `deploy/compose/versions.env`, the exact package version. Renovate updates it
  (datasource `deb` on the same suite); the build installs exactly that version and checks `pgbackrest version`.
- **Pin:** `deploy/compose/pgbackrest/pgdg.pref` gives PGDG priority 1 for every package and 990 for `pgbackrest` and
  `libpq5` only, so everything else stays Debian's. The build prints `apt-cache policy` and fails when the priorities
  differ.
- **Key:** `deploy/compose/pgbackrest/pgdg.asc`, referenced with `signed-by`. It is the file the pinned official
  `postgres` image trusts (`/usr/local/share/keyrings/postgres.gpg.asc`), checked against
  `https://www.postgresql.org/media/keys/ACCC4CF8.asc`: the same key, fingerprint
  `B97B 0AFC AA1A 47F0 44F2 44A0 7FCC 7D46 ACCC 4CF8` (the postgresql.org file carries two further third-party
  certifications, which apt does not use). The build fails unless the file holds exactly this one key; the newest
  self-signature sets no expiry date. A new key is a change of this file and of the fingerprint in the Dockerfile,
  taken and compared the same way.
- **SBOM, scan, signing:** unchanged; the image's SBOM lists the PGDG packages with their versions.

## Embedded repository keys

| File | What it is | Where it comes from |
| ---- | ---------- | ------------------- |
| `agent/internal/reconcile/himmelblau.gpg` | Himmelblau apt repository signing key "Himmelblau Build (2025)", fingerprint `E87F D8D4 63A5 E481 4B9C DBA9 0CC0 D400 2C42 5E03`, expires 2027-10-22 | `https://packages.himmelblau-idm.org/himmelblau.asc`, dearmored; embedded in the agent, which writes it to `/etc/apt/keyrings/himmelblau.gpg` |
| `deploy/compose/pgbackrest/pgdg.asc` | PostgreSQL apt repository (PGDG) signing key "PostgreSQL Debian Repository", fingerprint `B97B 0AFC AA1A 47F0 44F2 44A0 7FCC 7D46 ACCC 4CF8`; no expiry | the pinned official `postgres` image, compared with postgresql.org (see "Package sources of the images") |

After the expiry apt refuses the repository on every device, so identity package installs and updates fail fleet-wide
until a device runs an agent with a new keyring.

### Expiry check

`TestEmbeddedKeysNotNearExpiry` (`agent/internal/reconcile/keyring_expiry_test.go`, part of `make test`) reads every key
file in its table `embeddedKeyFiles` and fails when the primary key expires in fewer than 270 days: two release cycles
plus the time devices need to pick up an agent release through staged rollout. A key without an expiry passes. The test
logs the number of checked files and each key's ID and expiry date; a run that checked no file fails. Only the primary
key's expiry is read (the OpenPGP reader of `pkg/openpgpkey` does not expose subkey expiry); `himmelblau.gpg` has no
subkey. `TestEmbeddedKeyExpiryBound` runs the same check with a fixed clock and proves that 269 days before the expiry
it is red.

`TestEveryKeyFileIsChecked` fails for every `*.gpg` or `*.asc` file in `git ls-files` that is neither in
`embeddedKeyFiles` nor in `exemptKeyFiles` (with a reason). A new key file is added to the table in one line.

The upstream-watch list (ADR 0054) compares pinned versions with upstream releases and cannot express a key expiry;
the check above is the only guard.

### When the check fails

1. Fetch the published key and compare: `gpg --show-keys himmelblau.asc`. Same fingerprint and expiry means upstream has
   not extended it yet.
2. Upstream publishes a new or extended key: check the fingerprint against a second source (release notes, the
   maintainers), replace the file (`gpg --dearmor`), update the fingerprint in `login.go` and
   `TestHimmelblauKeyFingerprint`, and ship an agent release with a `changelog.d` fragment. Devices get the keyring with
   the agent update through the staged rollout; the agent writes it on the next reconcile.
3. Upstream has not published one: ask upstream, following the maintainer's rules for upstream contributions (read
   their contribution rules first; the maintainer approves the text). Do not fetch keys at run time on devices.

## OpenSSF Scorecard

The workflow `.github/workflows/scorecard.yml` runs the OpenSSF Scorecard on every push to `main`, weekly (Monday
05:30 UTC), when a branch protection rule changes and on demand. It publishes the result (the README badge and
`scorecard.dev`) and uploads it to the repository's security tab (Security, Code scanning). It never fails a build.
Both actions are pinned by commit SHA; Renovate keeps the pins current.

### Targets (plan M12h-2 decision 6)

- Overall score: at least 7.0 in 0.1.0-alpha.11, at least 8.0 by the first beta.
- Binding score 10 for `Token-Permissions`, `Pinned-Dependencies`, `Dangerous-Workflow`, `Binary-Artifacts`,
  `Dependency-Update-Tool`, `Security-Policy`, `License` and `SAST`. A finding in one of these checks is fixed, not
  accepted.

### Accepted checks below 10

| Check                | Reason |
| -------------------- | ------ |
| `Code-Review`        | Solo maintainer; pull requests are merged by the maintainer with administrator rights. |
| `Contributors`       | The project has a single contributing organization. |
| `Maintained`         | Scores low while the repository is young. |
| `CII-Best-Practices` | The project is not registered for the OpenSSF Best Practices badge. |
| `Fuzzing`            | Parser fuzzing is outline only (M12h-2 non-goal). |
| `Signed-Releases`    | Releases are signed with minisign, which Scorecard does not detect. |

### Recorded score

| Date | Overall | Target-10 checks | Note |
| ---- | ------- | ---------------- | ---- |
| open | open    | open             | Filled in by the maintainer after the first run on `main`: the workflow cannot run before the merge. |

The workflow files were reviewed against the target-10 checks before the first run: every workflow declares
`permissions` at the top, every action is pinned by commit SHA and no workflow downloads or installs unpinned
