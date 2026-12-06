import os
import re
from typing import List, Dict, Any, Tuple

# Security patterns and logic gap patterns
SECRET_PATTERNS = [
    (re.compile(r"api[_-]?key\s*[:=]\s*['\"][\w\-]{16,}['\"]", re.IGNORECASE), "Hardcoded API Key detected"),
    (re.compile(r"password\s*[:=]\s*['\"].+?['\"]", re.IGNORECASE), "Hardcoded Password detected"),
    (re.compile(r"sk_live_[0-9a-zA-Z]{24,}", re.IGNORECASE), "Stripe Live Secret Key detected"),
    (re.compile(r"ghp_[0-9a-zA-Z]{36}", re.IGNORECASE), "GitHub Personal Access Token detected"),
    (re.compile(r"bearer\s+[a-zA-Z0-9_\-\.]{20,}", re.IGNORECASE), "Hardcoded Bearer Token detected"),
]

INJECTION_PATTERNS = [
    (re.compile(r"\bexec\s*\(", re.IGNORECASE), "Potential Arbitrary Code Execution (exec)"),
    (re.compile(r"\beval\s*\(", re.IGNORECASE), "Potential Arbitrary Code Evaluation (eval)"),
    (re.compile(r"cursor\.execute\s*\(\s*f?['\"].*?%s|format\(|\.format\(", re.IGNORECASE), "Potential SQL Injection via string formatting"),
    (re.compile(r"os\.system\s*\(", re.IGNORECASE), "Potential Command Injection via os.system"),
    (re.compile(r"subprocess\.(run|Popen|call)\s*\(.*shell\s*=\s*True", re.IGNORECASE), "Command Injection risk with shell=True"),
]

LOGIC_GAP_PATTERNS = [
    (re.compile(r"\bopen\s*\(.+?\)(?!\s*as\s+)", re.IGNORECASE), "Resource Leak: File opened without context manager (with statement)"),
    (re.compile(r"setTimeout\s*\(\s*function\s*\(\s*\)\s*\{\s*\}\s*,\s*0\s*\)", re.IGNORECASE), "Unhandled promise / timing anti-pattern"),
    (re.compile(r"\bexcept\s*:\s*pass", re.IGNORECASE), "Bare except clause swallowing exceptions silently"),
    (re.compile(r"except\s+Exception\s*:\s*pass", re.IGNORECASE), "Generic exception suppression without logging"),
    (re.compile(r"^\s*except\s*:", re.IGNORECASE), "Bare except clause swallowing exceptions silently"),
    (re.compile(r"^\s*except\s+Exception\s*:", re.IGNORECASE), "Generic exception suppression without logging"),
]

class Analyzer:
    def __init__(self, repo_path: str):
        self.repo_path = os.path.abspath(repo_path)

    def analyze_file(self, file_path: str) -> List[Dict[str, Any]]:
        findings = []
        
        # Prevent path traversal by resolving absolute path and verifying it is inside repo_path
        full_path = os.path.abspath(os.path.join(self.repo_path, file_path))
        try:
            common = os.path.commonpath([self.repo_path, full_path])
        except ValueError:
            return findings

        if common != self.repo_path:
            return findings

        if not os.path.exists(full_path) or not os.path.isfile(full_path):
            return findings

        # Guard against reading huge files or binaries
        try:
            with open(full_path, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()
        except Exception:
            return findings

        for idx, line in enumerate(lines, 1):
            # Check for secrets
            for pattern, desc in SECRET_PATTERNS:
                if pattern.search(line):
                    findings.append({
                        "category": "Security Vulnerability",
                        "type": "Secret",
                        "description": desc,
                        "file": file_path,
                        "line": idx,
                        "snippet": line.strip()
                    })

            # Check for injections
            for pattern, desc in INJECTION_PATTERNS:
                if pattern.search(line):
                    findings.append({
                        "category": "Security Vulnerability",
                        "type": "Injection",
                        "description": desc,
                        "file": file_path,
                        "line": idx,
                        "snippet": line.strip()
                    })

            # Check for logic gaps / resource leaks / unhandled patterns line-by-line
            for pattern, desc in LOGIC_GAP_PATTERNS:
                if pattern.search(line):
                    findings.append({
                        "category": "Logic Gap",
                        "type": "Resource Leak / Error Handling",
                        "description": desc,
                        "file": file_path,
                        "line": idx,
                        "snippet": line.strip()
                    })

        return findings

    def analyze_repository(self, file_paths: List[str]) -> List[Dict[str, Any]]:
        all_findings = []
        for fp in file_paths:
            all_findings.extend(self.analyze_file(fp))
        return all_findings
