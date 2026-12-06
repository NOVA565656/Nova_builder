import os
import re
from pathlib import Path
from typing import List, Dict, Any

class UIUXResearcher:
    """
    Evaluates repositories for UI/UX issues, accessibility, responsive design,
    and performs deep research/performance evaluations when zero critical findings exist.
    """

    UI_MANIFESTS = {"package.json", "requirements.txt", "pyproject.toml", "Cargo.toml", "go.mod"}
    UI_EXTENSIONS = {".html", ".css", ".scss", ".jsx", ".tsx", ".vue", ".svelte", ".js", ".ts"}

    def __init__(self, repo_path: str):
        self.repo_path = Path(repo_path)

    def evaluate(self, files: List[Path] = None) -> List[Dict[str, Any]]:
        """
        Scans UI files for potential accessibility, layout, or UX issues.
        """
        findings = []
        target_files = files if files is not None else self._gather_files()

        for file_path in target_files:
            if file_path.suffix.lower() not in self.UI_EXTENSIONS:
                continue

            try:
                content = file_path.read_text(encoding="utf-8", errors="ignore")
                rel_path = str(file_path.relative_to(self.repo_path))

                # Check for accessibility issues (e.g., img without alt in HTML/JSX)
                if file_path.suffix.lower() in {".html", ".jsx", ".tsx", ".vue", ".svelte"}:
                    # Match any img tag and check if alt attribute is present
                    img_matches = re.finditer(r'<img\s+[^>]*>', content, re.IGNORECASE)
                    for match in img_matches:
                        img_tag = match.group(0)
                        # Check using a flexible regex pattern for alt attribute
                        alt_match = re.search(r'\balt\s*=\s*[\"\']?[^\"\']*[\"\']?', img_tag, re.IGNORECASE)
                        if not alt_match:
                            line_no = content[:match.start()].count('\n') + 1
                            findings.append({
                                "type": "UI/UX",
                                "severity": "Medium",
                                "file": rel_path,
                                "line": line_no,
                                "message": "Image element missing 'alt' attribute (Accessibility / WCAG violation)."
                            })

                # Check for hardcoded absolute font sizes or viewport units that might break mobile
                if file_path.suffix.lower() in {".css", ".scss"}:
                    for line_idx, line in enumerate(content.splitlines(), start=1):
                        if "position: absolute" in line and "px" in line:
                            findings.append({
                                "type": "UI/UX",
                                "severity": "Low",
                                "file": rel_path,
                                "line": line_idx,
                                "message": "Absolute positioning with fixed pixels may cause responsive layout breaking."
                            })

            except Exception:
                continue

        return findings

    def deep_research_protocol(self, findings: List[Dict[str, Any]], files: List[Path] = None) -> List[Dict[str, Any]]:
        """
        Executes a zero-finding deep research protocol when regular analysis returns no high/critical findings.
        Searches for performance bottlenecks, algorithmic inefficiencies, and architectural optimizations.
        """
        serious_findings = [f for f in findings if f.get("severity") in {"Critical", "High"}]
        research_findings = list(findings)

        if not serious_findings:
            target_files = files if files is not None else self._gather_files()
            for file_path in target_files:
                if file_path.suffix.lower() not in {".py", ".js", ".ts", ".go", ".rs"}:
                    continue

                try:
                    content = file_path.read_text(encoding="utf-8", errors="ignore")
                    rel_path = str(file_path.relative_to(self.repo_path))

                    # Check for O(n^2) or nested loops in Python / JS
                    lines = content.splitlines()
                    for idx, line in enumerate(lines, start=1):
                        stripped = line.strip()
                        # Simple heuristic for nested for loops
                        if stripped.startswith("for ") or stripped.startswith("while "):
                            # Check subsequent indented lines for another loop
                            indent = len(line) - len(line.lstrip())
                            for sub_idx in range(idx, min(idx + 15, len(lines))):
                                sub_line = lines[sub_idx]
                                sub_indent = len(sub_line) - len(sub_line.lstrip())
                                sub_stripped = sub_line.strip()
                                if sub_indent > indent and (sub_stripped.startswith("for ") or sub_stripped.startswith("while ")):
                                    research_findings.append({
                                        "type": "Performance",
                                        "severity": "Low",
                                        "file": rel_path,
                                        "line": idx,
                                        "message": "Potential nested loop structure detected (O(n^2) or higher algorithmic complexity)."
                                    })
                                    break
                except Exception:
                    continue

        return research_findings

    def _gather_files(self) -> List[Path]:
        all_files = []
        ignore_dirs = {".git", "node_modules", ".venv", "__pycache__", ".pytest_cache", "dist", "build"}
        for root, dirs, files in os.walk(self.repo_path):
            dirs[:] = [d for d in dirs if d not in ignore_dirs]
            for file in files:
                all_files.append(Path(root) / file)
        return all_files
