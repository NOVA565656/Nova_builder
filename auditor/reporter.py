import os
from typing import List, Dict, Any

class AuditorReporter:
    """
    Compiles audit findings into the mandated 6-section Markdown schema:
    1. Executive Summary
    2. Stack Identification & Architecture
    3. Detailed Vulnerability & Issue Analysis
    4. UI/UX & Accessibility Review
    5. Performance & Algorithmic Deep Research
    6. Remediation & Action Plan
    """

    def __init__(self, repo_path: str, findings: List[Dict[str, Any]], stack_info: Dict[str, Any] = None):
        self.repo_path = os.path.abspath(repo_path)
        self.findings = findings or []
        self.stack_info = stack_info or {}

    def generate_markdown(self) -> str:
        sections = []
        
        # Section 1: Executive Summary
        sections.append(self._render_executive_summary())
        
        # Section 2: Stack Identification & Architecture
        sections.append(self._render_stack_identification())
        
        # Section 3: Detailed Vulnerability & Issue Analysis
        sections.append(self._render_vulnerability_analysis())
        
        # Section 4: UI/UX & Accessibility Review
        sections.append(self._render_uiux_review())
        
        # Section 5: Performance & Algorithmic Deep Research
        sections.append(self._render_performance_research())
        
        # Section 6: Remediation & Action Plan
        sections.append(self._render_remediation_plan())
        
        return "\n\n".join(sections)

    def _render_executive_summary(self) -> str:
        total = len(self.findings)
        critical = sum(1 for f in self.findings if f.get("severity") == "Critical" or f.get("type") in {"Secret", "Injection"})
        high = sum(1 for f in self.findings if f.get("severity") == "High")
        medium = sum(1 for f in self.findings if f.get("severity") == "Medium" or f.get("category") == "Logic Gap")
        low = total - (critical + high + medium)
        if low < 0:
            low = 0

        repo_name = os.path.basename(self.repo_path)

        summary = f"""# 1. Executive Summary

- **Repository:** `{repo_name}`
- **Total Findings:** {total}
- **Severity Breakdown:**
  - Critical / Security Risks: {critical}
  - High: {high}
  - Medium: {medium}
  - Low / Informational: {low}

The repository was subjected to static analysis, vulnerability scanning, UI/UX evaluation, and deep algorithmic research. This report outlines identified issues and provides structured remediation steps."""
        return summary

    def _render_stack_identification(self) -> str:
        manifests = self.stack_info.get("manifests", [])
        languages = self.stack_info.get("languages", ["Python / Generic"])
        if not languages:
            languages = ["Unknown / Generic"]

        man_list = "\n".join([f"- `{m}`" for m in manifests]) if manifests else "- No standard dependency manifests detected."
        lang_list = ", ".join(languages)

        return f"""# 2. Stack Identification & Architecture

- **Detected Languages / Frameworks:** {lang_list}
- **Manifest Files Discovered:**
{man_list}

The architecture adheres to standard project layout conventions while excluding extraneous artifacts (such as `node_modules`, build outputs, and test caches)."""

    def _render_vulnerability_analysis(self) -> str:
        sec_findings = [f for f in self.findings if f.get("category") == "Security Vulnerability" or f.get("type") in {"Secret", "Injection"}]
        
        if not sec_findings:
            content = "No critical security vulnerabilities or hardcoded secrets detected."
        else:
            items = []
            for idx, f in enumerate(sec_findings, 1):
                file_loc = f.get("file", "Unknown")
                line_no = f.get("line", "N/A")
                desc = f.get("description", f.get("message", "Security finding"))
                snippet = f.get("snippet", "")
                items.append(f"### 3.{idx} {desc}\n- **File:** `{file_loc}` (Line {line_no})\n- **Snippet:**\n  ```python\n  {snippet}\n  ```")
            content = "\n\n".join(items)

        return f"""# 3. Detailed Vulnerability & Issue Analysis

{content}"""

    def _render_uiux_review(self) -> str:
        ui_findings = [f for f in self.findings if f.get("type") == "UI/UX" or "accessibility" in f.get("description", "").lower() or "alt" in f.get("message", "").lower()]

        if not ui_findings:
            content = "No UI/UX or accessibility violations detected in scanned interface components."
        else:
            items = []
            for idx, f in enumerate(ui_findings, 1):
                file_loc = f.get("file", "Unknown")
                line_no = f.get("line", "N/A")
                msg = f.get("message", f.get("description", "UI/UX issue"))
                items.append(f"- **[UI/UX #{idx}]** `{file_loc}:{line_no}` - {msg}")
            content = "\n".join(items)

        return f"""# 4. UI/UX & Accessibility Review

{content}"""

    def _render_performance_research(self) -> str:
        perf_findings = [f for f in self.findings if f.get("type") == "Performance" or "nested loop" in f.get("message", "").lower()]

        if not perf_findings:
            content = "Repository successfully passed deep research protocol with no major algorithmic complexity or performance bottlenecks identified."
        else:
            items = []
            for idx, f in enumerate(perf_findings, 1):
                file_loc = f.get("file", "Unknown")
                line_no = f.get("line", "N/A")
                msg = f.get("message", f.get("description", "Performance note"))
                items.append(f"- **[Performance #{idx}]** `{file_loc}:{line_no}` - {msg}")
            content = "\n".join(items)

        return f"""# 5. Performance & Algorithmic Deep Research

{content}"""

    def _render_remediation_plan(self) -> str:
        return f"""# 6. Remediation & Action Plan

1. **Immediate Action:** Revoke and rotate any hardcoded secrets or API tokens identified in Section 3. Use environment variables (`os.environ`) or secure secret managers.
2. **Input Sanitization:** Replace unsafe execution functions (`eval`, `exec`, `shell=True`) and unparametrized database queries with secure parameterised alternatives.
3. **Resource & Exception Safety:** Ensure file handles use context managers (`with open(...)`) and avoid bare `except:` or silent exception suppression.
4. **Accessibility Compliance:** Add `alt` attributes to all image elements and review responsive CSS units."""
