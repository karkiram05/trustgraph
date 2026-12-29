# Changelog

## 0.2.0 (2026-12-29)

- GitHub Action: `uses: karkiram05/trustgraph@v0.2.0` scans a repository in its own pipeline.
- `--sarif` writes SARIF 2.1.0, so findings appear in GitHub code scanning at the exact file and line.
- `--fail-on` turns the scan into a CI gate. Exit codes are now 0 (clean), 1 (blocking findings), 2 (bad input).
- Every finding records the file it came from (`location` in the JSON output).
- CI runs on Python 3.11, 3.12 and 3.13, tests the action against both examples and scans this repository's own workflows.
- Dependencies split into `requirements.txt` (runtime) and `requirements-dev.txt`. PyYAML 6.0.5, networkx 3.6.1, click 8.5.1, pytest 9.2.0, bandit 1.9.4, pip-audit 2.10.1.
- Python 3.10 dropped: it reached end of life in October 2026, and networkx 3.6 needs 3.11.

## 0.1.0 (2026-10-05)

- Static scan of GitHub Actions workflows and AWS IAM trust and permission policies.
- Four detection rules with severity based on graph reachability.
- `explain` and `fix` commands.
- Evaluation on 188 workflows from 12 public repositories.
