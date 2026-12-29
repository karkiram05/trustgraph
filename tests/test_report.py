import json
import shutil

import pytest
from click.testing import CliRunner

from tests.conftest import EXAMPLES_DIR
from trustgraph.cli.main import cli


@pytest.fixture
def vulnerable(tmp_path):
    target = tmp_path / "vulnerable-project"
    shutil.copytree(EXAMPLES_DIR / "vulnerable-project", target)
    return target


@pytest.fixture
def hardened(tmp_path):
    target = tmp_path / "hardened-project"
    shutil.copytree(EXAMPLES_DIR / "hardened-project", target)
    return target


def scan(target, *extra):
    return CliRunner().invoke(cli, ["scan", str(target), "--repo-name", f"my-org/{target.name}", *extra])


def test_sarif_has_one_result_per_finding_with_a_file_and_line(vulnerable, tmp_path):
    out = tmp_path / "out.sarif"
    result = scan(vulnerable, "--sarif", str(out))
    assert result.exit_code == 0

    sarif = json.loads(out.read_text())
    findings = json.loads((vulnerable / ".trustgraph" / "findings.json").read_text())
    assert sarif["version"] == "2.1.0"
    results = sarif["runs"][0]["results"]
    assert len(results) == len(findings)

    rule_ids = {r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
    for r in results:
        assert r["ruleId"] in rule_ids
        location = r["locations"][0]["physicalLocation"]
        uri = location["artifactLocation"]["uri"]
        assert not uri.startswith("/"), "paths must be relative to the scanned repo"
        assert (vulnerable / uri).is_file()
        assert location["region"]["startLine"] >= 1


def test_sarif_points_at_the_line_of_the_unpinned_action(vulnerable, tmp_path):
    out = tmp_path / "out.sarif"
    scan(vulnerable, "--sarif", str(out))
    results = json.loads(out.read_text())["runs"][0]["results"]
    unpinned = next(r for r in results if r["ruleId"] == "unpinned-action")
    location = unpinned["locations"][0]["physicalLocation"]
    lines = (vulnerable / location["artifactLocation"]["uri"]).read_text().splitlines()
    assert "uses:" in lines[location["region"]["startLine"] - 1]


def test_sarif_for_a_clean_repo_has_no_results(hardened, tmp_path):
    out = tmp_path / "out.sarif"
    result = scan(hardened, "--sarif", str(out))
    assert result.exit_code == 0
    assert json.loads(out.read_text())["runs"][0]["results"] == []


def test_fail_on_high_exits_1_when_there_are_critical_findings(vulnerable):
    result = scan(vulnerable, "--fail-on", "high")
    assert result.exit_code == 1
    assert "at or above HIGH" in result.output


def test_fail_on_counts_only_findings_at_or_above_the_threshold(tmp_path):
    target = tmp_path / "medium-only"
    workflow = target / ".github" / "workflows" / "ci.yml"
    workflow.parent.mkdir(parents=True)
    workflow.write_text(
        "on: push\n"
        "permissions:\n  contents: read\n"
        "jobs:\n  build:\n    runs-on: ubuntu-latest\n"
        "    steps:\n      - uses: some-org/lint-action@v1\n"
    )
    assert scan(target, "--fail-on", "high").exit_code == 0
    assert scan(target, "--fail-on", "medium").exit_code == 1


def test_default_never_fails_on_findings(vulnerable):
    assert scan(vulnerable).exit_code == 0


def test_hardened_project_passes_the_strictest_gate(hardened):
    assert scan(hardened, "--fail-on", "low").exit_code == 0


def test_bad_input_exits_2_not_1(tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    result = CliRunner().invoke(cli, ["scan", str(empty), "--fail-on", "high"])
    assert result.exit_code == 2


def test_every_finding_records_its_file(vulnerable):
    scan(vulnerable)
    findings = json.loads((vulnerable / ".trustgraph" / "findings.json").read_text())
    assert findings
    assert all(f["location"] for f in findings)
