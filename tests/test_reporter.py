import os
import tempfile
from pathlib import Path
import subprocess
import sys

from auditor.reporter import AuditorReporter
from auditor.analyzer import Analyzer
from auditor.researcher import UIUXResearcher
from auditor.scanner import StackScanner

def test_reporter_markdown_generation():
    findings = [
        {
            "category": "Security Vulnerability",
            "type": "Secret",
            "description": "Hardcoded API Key detected",
            "file": "app.py",
            "line": 10,
            "snippet": "api_key = 'secret1234567890'"
        },
        {
            "type": "UI/UX",
            "severity": "Medium",
            "file": "index.html",
            "line": 5,
            "message": "Image element missing 'alt' attribute (Accessibility / WCAG violation)."
        },
        {
            "type": "Performance",
            "severity": "Low",
            "file": "utils.py",
            "line": 20,
            "message": "Potential nested loop structure detected (O(n^2) or higher algorithmic complexity)."
        }
    ]

    stack_info = {
        "manifests": ["requirements.txt", "package.json"],
        "languages": ["Python", "JavaScript"]
    }

    with tempfile.TemporaryDirectory() as tmpdir:
        reporter = AuditorReporter(tmpdir, findings, stack_info)
        md = reporter.generate_markdown()

        # Verify all 6 mandatory sections are present
        assert "# 1. Executive Summary" in md
        assert "# 2. Stack Identification & Architecture" in md
        assert "# 3. Detailed Vulnerability & Issue Analysis" in md
        assert "# 4. UI/UX & Accessibility Review" in md
        assert "# 5. Performance & Algorithmic Deep Research" in md
        assert "# 6. Remediation & Action Plan" in md

        assert "api_key = 'secret1234567890'" in md
        assert "Image element missing 'alt'" in md
        assert "requirements.txt" in md

def test_cli_execution():
    with tempfile.TemporaryDirectory() as tmpdir:
        # Create a dummy python file with a secret
        test_file = Path(tmpdir) / "main.py"
        test_file.write_text("api_key = 'sk_" "live_1234567890abcdefghijkl123'\n")

        output_report = Path(tmpdir) / "report.md"

        # Execute CLI command via subprocess
        cmd = [sys.executable, "-m", "auditor.cli", tmpdir, "-o", str(output_report)]
        result = subprocess.run(cmd, capture_output=True, text=True)

        assert result.returncode == 0
        assert output_report.exists()

        content = output_report.read_text(encoding="utf-8")
        assert "# 1. Executive Summary" in content
        assert "# 6. Remediation & Action Plan" in content
        assert "sk_" "live_" in content
