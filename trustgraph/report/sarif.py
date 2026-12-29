"""SARIF 2.1.0 output, so findings show up in GitHub code scanning."""
from __future__ import annotations

from pathlib import Path

from trustgraph import __version__
from trustgraph.detections.base import Finding, Severity

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFO_URI = "https://github.com/karkiram05/trustgraph"

RULES = {
    "overpermissioned-token": (
        "Overpowered GitHub Actions token",
        "A job requests an OIDC cloud token while also holding write scopes on GITHUB_TOKEN.",
    ),
    "wildcard-oidc-trust": (
        "Overly broad OIDC trust condition",
        "An IAM role trusts GitHub's OIDC provider with a subject wildcard.",
    ),
    "missing-audience-restriction": (
        "OIDC audience not pinned",
        "An IAM role trust policy does not restrict the token audience.",
    ),
    "unpinned-action": (
        "Unpinned third-party action",
        "A third-party action, reusable workflow or image is referenced by a mutable ref.",
    ),
}

LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}

SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.0",
    Severity.LOW: "2.0",
}


def _relative_uri(location: str, root: Path) -> str:
    path = Path(location)
    try:
        path = path.resolve().relative_to(root.resolve())
    except ValueError:
        pass
    return path.as_posix()


def _line_of(location: str, needle: str | None) -> int:
    if not needle:
        return 1
    try:
        lines = Path(location).read_text(errors="replace").splitlines()
    except OSError:
        return 1
    for number, line in enumerate(lines, 1):
        if needle in line:
            return number
    return 1


def _needle(finding: Finding) -> str | None:
    ev = finding.evidence
    if finding.rule_id == "unpinned-action":
        return ev.get("uses")
    if finding.rule_id == "overpermissioned-token":
        return "id-token"
    if finding.rule_id == "wildcard-oidc-trust":
        patterns = ev.get("subject_patterns") or []
        return patterns[0] if patterns else None
    return None


def to_sarif(findings: list[Finding], root: Path) -> dict:
    rule_ids = sorted({f.rule_id for f in findings} | set(RULES))
    rules = []
    for rule_id in rule_ids:
        name, text = RULES.get(rule_id, (rule_id, rule_id))
        rules.append({
            "id": rule_id,
            "name": name,
            "shortDescription": {"text": name},
            "fullDescription": {"text": text},
            "helpUri": f"{INFO_URI}/blob/main/docs/detection-rules.md",
            "properties": {"tags": ["security", "ci-cd", "supply-chain"]},
        })

    results = []
    for f in findings:
        result = {
            "ruleId": f.rule_id,
            "level": LEVEL[f.severity],
            "message": {"text": f"{f.title}. {f.problem} {f.result}"},
            "properties": {
                "security-severity": SECURITY_SEVERITY[f.severity],
                "trustgraph-id": f.id,
                "attack-path": f.path,
            },
            "partialFingerprints": {
                "trustgraph/v1": f"{f.rule_id}:{_relative_uri(f.location, root)}:{_needle(f) or ''}",
            },
        }
        if f.location:
            result["locations"] = [{
                "physicalLocation": {
                    "artifactLocation": {"uri": _relative_uri(f.location, root)},
                    "region": {"startLine": _line_of(f.location, _needle(f))},
                },
            }]
        results.append(result)

    return {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "TrustGraph",
                "version": __version__,
                "informationUri": INFO_URI,
                "rules": rules,
            }},
            "results": results,
        }],
    }
