import pytest
from pathlib import Path
from auditor.researcher import UIUXResearcher

def test_researcher_ui_evaluation(tmp_path):
    repo = tmp_path / "test_repo"
    repo.mkdir()

    # Create an HTML file with an accessibility violation (img without alt)
    html_file = repo / "index.html"
    html_file.write_text('<div><img src="logo.png"></div>', encoding="utf-8")

    # Create a CSS file with responsive potential issue
    css_file = repo / "style.css"
    css_file.write_text('.box { position: absolute; width: 500px; }', encoding="utf-8")

    researcher = UIUXResearcher(str(repo))
    findings = researcher.evaluate()

    assert len(findings) >= 2
    accessibility_finding = next((f for f in findings if "alt" in f["message"]), None)
    assert accessibility_finding is not None
    assert accessibility_finding["severity"] == "Medium"
    assert accessibility_finding["file"] == "index.html"

def test_researcher_deep_research_protocol_empty(tmp_path):
    repo = tmp_path / "test_repo_clean"
    repo.mkdir()

    # Create a clean Python file with a nested loop
    py_file = repo / "algo.py"
    py_file.write_text(
        "def compute(items):\n"
        "    res = []\n"
        "    for i in items:\n"
        "        for j in items:\n"
        "            res.append(i * j)\n"
        "    return res\n",
        encoding="utf-8"
    )

    researcher = UIUXResearcher(str(repo))
    initial_findings = []
    findings = researcher.deep_research_protocol(initial_findings)

    perf_finding = next((f for f in findings if f["type"] == "Performance"), None)
    assert perf_finding is not None
    assert "nested loop" in perf_finding["message"]
    assert perf_finding["file"] == "algo.py"

def test_researcher_deep_research_protocol_skipped_when_serious_findings(tmp_path):
    repo = tmp_path / "test_repo_serious"
    repo.mkdir()

    py_file = repo / "algo.py"
    py_file.write_text(
        "def compute(items):\n"
        "    for i in items:\n"
        "        for j in items:\n"
        "            pass\n",
        encoding="utf-8"
    )

    researcher = UIUXResearcher(str(repo))
    serious_findings = [{"type": "Security", "severity": "Critical", "message": "SQL Injection"}]
    findings = researcher.deep_research_protocol(serious_findings)

    # Should not add performance heuristic findings if serious findings already exist
    assert len(findings) == 1
    assert findings[0]["severity"] == "Critical"
