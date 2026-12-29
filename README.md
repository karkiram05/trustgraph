# TrustGraph

[![CI](https://github.com/karkiram05/trustgraph/actions/workflows/ci.yml/badge.svg)](https://github.com/karkiram05/trustgraph/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](pyproject.toml)

Attack-path analysis for CI/CD identity and cloud trust. It reads GitHub
Actions workflows and, optionally, AWS IAM policies, builds a directed
graph of who can act as whom and what they can reach, and reports concrete
attack paths instead of "this permission looks broad" on its own -- it
says this permission is broad, it's reachable from a compromised CI step,
and it leads to this specific resource.

```
workflow permissions + OIDC federation + IAM trust policy
                    ↓
            trust graph (networkx)
                    ↓
   attack-path detection + severity by reachability
                    ↓
        findings, explanations, remediation
```

## Why this exists

The failure mode I'm targeting is specific and well documented: a GitHub
Actions job requests an OIDC cloud credential (`id-token: write`) while
also holding broad `GITHUB_TOKEN` permissions, or trusts that token with a
wildcard IAM condition, or runs a third-party action pinned to a mutable
tag instead of a commit SHA. Any one of those turns "a dependency got
compromised" into "our AWS account got compromised" -- these are real
recurring incident patterns, not made-up ones. TrustGraph finds them
statically and, where the data's there, traces the actual path to a named
cloud resource instead of just flagging the permission on its own.

## What's here (and what isn't, on purpose)

| | |
|---|---|
| ✅ | GitHub Actions workflow parser (permissions, OIDC requests, pinning of step actions, job-level reusable workflows and `docker://` images) |
| ✅ | AWS IAM trust policy parser (OIDC federation, audience/subject conditions) |
| ✅ | AWS IAM permission-policy parser + reachability check against a resource catalog -- Allow/Deny, explicit-deny-wins, wildcard matching on Action and Resource, so a role→resource mapping can be computed instead of hand-typed (identity-based policies only, see `docs/architecture.md`) |
| ✅ | A real trust graph (networkx) modeling repo → workflow → action / OIDC → role → resource |
| ✅ | 4 detection rules, each tied to a documented real-world anti-pattern (`docs/detection-rules.md`) |
| ✅ | Severity that depends on actual graph reachability, not a static per-rule score |
| ✅ | Full attack-path explanations and concrete remediation (`trustgraph explain`, `trustgraph fix`) |
| ✅ | Evaluated against **all 188 workflow files of 12 public repositories**, pinned by commit and kept in the repo, with every intermediate table and an independent re-check of each finding (`docs/results.md`) |
| ✅ | Hardened for scanning repos you don't trust: refuses to write output through symlinks, skips symlinks out of the target, strips terminal escape sequences from output, caps input file size |
| ✅ | A GitHub Action (`uses: karkiram05/trustgraph@<sha>`) with a severity gate and SARIF output, so findings show up in GitHub code scanning |
| ✅ | 69 pytest tests across parsers, rules, graph building, the detection engine, the CLI, SARIF output, and hostile-input handling |
| ✅ | GitHub Actions CI: tests on Python 3.11 to 3.13, the action tested against both examples, a scan of this repo's own workflows, Bandit and pip-audit |
| ✅ | Threat model of the tool itself (`docs/threat-model.md`) |
| ⛔ | Live validation of a finding against a real environment -- this is Phase 1: static analysis only, zero credentials, zero API calls, zero side effects. Phase 2 (TrustLab, a disposable local lab that actually attempts a finding end-to-end) is planned but not built yet -- see the roadmap in `docs/architecture.md` |
| ⛔ | Folding SCPs / permission boundaries / resource-based policies into the reachability check above -- each is a separate, harder problem; see `docs/architecture.md` |

## Use it in your own repository

Add this workflow as `.github/workflows/trustgraph.yml`. It fails the check
on any HIGH or CRITICAL finding and puts every finding in the repo's
**Security → Code scanning** tab, pointing at the exact line.

```yaml
name: TrustGraph
on: [push, pull_request]
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false
      - uses: karkiram05/trustgraph@99d868f578cc3ef2baec94a8c555a5660b26235c  # v0.2.0
        with:
          fail-on: high          # critical, high, medium, low or none
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: trustgraph.sarif
```

TrustGraph is pinned to a commit above, the way it tells you to pin
everything else. Pin `checkout` and `upload-sarif` the same way in a real
pipeline; the scan will flag them until you do. If you keep IAM trust
policies in the repo, put them in `trust-policies/*.json` and the scan
links them to the workflows that can assume them.

## Try it with zero local setup (GitHub Codespaces)

This repo has a `.devcontainer/` config. Click **Code → Codespaces → Create
codespace on main** on GitHub, or open the repo in a devcontainer-compatible
editor. It automatically creates a venv, installs dependencies, installs the
package, and runs a first scan against the bundled vulnerable example as a
smoke test -- no manual steps.

## Quickstart

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
pip install -e .

# Scan the deliberately-vulnerable example
trustgraph scan examples/vulnerable-project --repo-name my-org/vulnerable-project
trustgraph explain TG-001 --in examples/vulnerable-project
trustgraph fix TG-001 --in examples/vulnerable-project

# Compare against the corrected version -- same shape, hardened
trustgraph scan examples/hardened-project --repo-name my-org/hardened-project
```

Or, equivalently, run `./setup.sh` from the repo root (also what the
Codespaces devcontainer runs automatically).

`scan` looks for `.github/workflows/*.yml` and `trust-policies/*.json`
under the target directory, plus an optional `resources.json` mapping IAM
role names to the cloud resources they can reach, and/or
`permission-policies/*.json` + `known-resources.json` to work that mapping
out from the role's actual permissions instead of typing it by hand. Point
it at any repo checkout:

```bash
trustgraph scan /path/to/some/repo --repo-name org/repo
```

Useful options:

| Option | What it does |
|---|---|
| `--fail-on high` | Exit 1 if any finding is HIGH or worse (default `none`: report only) |
| `--sarif out.sarif` | Write SARIF 2.1.0 for GitHub code scanning or any SARIF viewer |
| `--json out.json` | Write the full findings, attack paths and evidence as JSON |

Exit codes: `0` nothing at or above `--fail-on`, `1` blocking findings,
`2` bad input (no workflows found, unreadable or oversized file).

## Example: before / after

`examples/vulnerable-project` has a deploy workflow with `id-token: write`
alongside `contents: write` and `actions: write`, a trust policy scoped to
`repo:my-org/*:*` with no audience restriction, and two unpinned action
references. Scanning it:

```
Scanned 1 workflow(s), 1 trust policy.

SECURITY OVERVIEW

  CRITICAL   4
  MEDIUM     1

[CRITICAL] TG-001  Overpowered GitHub Actions token
[CRITICAL] TG-002  Overly broad OIDC trust condition
[CRITICAL] TG-004  Unpinned third-party action: some-random-org/build-action
[CRITICAL] TG-005  Unpinned third-party action: aws-actions/configure-aws-credentials
[MEDIUM]   TG-003  OIDC audience not pinned in trust policy
```

`trustgraph explain TG-001` prints the full attack path:

```
repo:my-org/vulnerable-project
      ↓
workflow:.../deploy.yml
      ↓
oidc:token.actions.githubusercontent.com
      ↓
role:production-deploy-role
      ↓
resource:prod-customer-data-s3-bucket
      ↓
resource:prod-rds-database
```

`examples/hardened-project` is the same workflow shape with scoped job-level
permissions, SHA-pinned actions, and a trust policy scoped to a specific
branch with a pinned audience. Scanning it: `No findings. ✓`

## Real-world evaluation

TrustGraph was run against every workflow file (188) in 12 public
repositories, including Django, Flask, pip, React, Next.js, FastAPI and
terraform-provider-aws, each pinned to a commit and stored in
`data/raw/real_workflows/`.

- **20 findings in 6 repositories** (4 HIGH, 16 MEDIUM), each confirmed
  against the raw YAML by a script that doesn't use TrustGraph's parser.
  They include `tj-actions/changed-files` used by tag, the action whose
  tags were hijacked in March 2025 (CVE-2025-30066), and two unpinned
  actions in React's crates.io publish job, which holds an OIDC token.
- **Of 174 third-party references, 156 are pinned**; FastAPI, Typer,
  Next.js, Flask and pip pin every one.
- **The real data found three bugs in TrustGraph**: reusable workflows and
  container images were never checked, references back into the scanned
  repo were counted as third-party (7 false positives), and OIDC elevation
  was judged per workflow instead of per job. All three are fixed and
  tested.

![Findings by repository](docs/figures/findings_by_repo.png)

Full write-up, including what this evaluation can't cover, in
[`docs/results.md`](docs/results.md).

## Data

| | Path |
|---|---|
| Raw workflows (pinned, checksummed) | `data/raw/real_workflows/` + `manifest.json` |
| Clean inventories | `data/clean/action_references.csv` (868 `uses:` references), `job_permissions.csv` (402 jobs), `parse_errors.csv` |
| Results | `data/processed/findings.csv`, `summary_by_repo.csv`, `summary.json` |
| Charts | `docs/figures/` |

```bash
python scripts/fetch_real_workflows.py      # re-download the pinned files, verify SHA-256
python scripts/evaluate_real_workflows.py   # scan and write data/clean/ + data/processed/
python scripts/verify_findings.py           # re-check every finding without TrustGraph's parser
python scripts/make_charts.py               # draw docs/figures/
```

![Trust graph of the vulnerable example](docs/figures/attack_path_example.png)

## Documentation

- `docs/architecture.md` -- module map, design decisions, and what Phase 1
  deliberately doesn't do (with the reasoning, not just a list)
- `docs/detection-rules.md` -- each rule, why it matters, its severity
  model, and its input requirements
- `docs/threat-model.md` -- STRIDE analysis of TrustGraph itself
- `docs/results.md` -- the real-world evaluation, including honest limits

## Roadmap

Phase 1 (this) is the static analysis engine. Deliberately deferred:

- **Phase 2 -- TrustLab**: a disposable local lab (Kali container + mock CI
  runner + mock OIDC/STS) that actually attempts one specific finding
  end-to-end with a harmless "prove it" flag-capture, turning "this looks
  exploitable on paper" into "this was demonstrated."
- **Phase 3**: a Kubernetes profile (`kind`), a graph visualization
  dashboard (React Flow), and a single `make demo` tying scan → lab
  validation → visualization together.

See `docs/architecture.md` for the full reasoning behind the phased
sequencing and the specific gaps each phase closes.

## Development

```bash
pip install -r requirements-dev.txt && pip install -e .
python -m pytest                     # 69 tests
bandit -r trustgraph -q              # static security analysis
pip-audit -r requirements.txt        # runtime dependencies, no exceptions
pip-audit -r requirements-dev.txt --ignore-vuln GHSA-rr9w-vmjp-9cg9   # see ci.yml for why
```

Runtime dependencies are pinned in `requirements.txt`; the GitHub Action
installs with those pins as constraints. Test, audit and chart tools are in
`requirements-dev.txt`.

## Changelog

See [`CHANGELOG.md`](CHANGELOG.md).

## License

MIT -- see `LICENSE`.
