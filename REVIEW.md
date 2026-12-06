
## Milestone 1: Project Skeleton & Offline Test Setup
- no issues

## Milestone 2: Stack Detection & Exclusion Guardrails
- no issues

## Milestone 3: Multi-Dimensional Analysis Engine
- [high] auditor/analyzer.py: The Analyzer.analyze_file method does not verify that the supplied file_path is within the repository directory, allowing path traversal and reading of arbitrary files outside the intended repo.
- [medium] auditor/analyzer.py: Multi‑line detection for file‑open without context manager and bare except clauses sets line number to 1 and uses a generic snippet, causing inaccurate reporting and false positives.

## Milestone 4: UI/UX & Zero-Finding Deep Research Protocol
- [medium] auditor/researcher.py: The regex for detecting missing 'alt' attributes in image tags is too strict and fails to match cases with spaces, quoted attribute values, or self‑closing tags (e.g., <img src="x" alt = "y" />). This leads to false negatives in accessibility findings.
- [low] auditor/researcher.py: The nested‑loop detection heuristic in deep_research_protocol is simplistic: it only checks the next 15 lines for an indented loop, may produce false positives/negatives, and can miss deeper nesting structures. This reduces reliability of performance findings.
- [medium] auditor/researcher.py: The deep_research_protocol treats findings with severity 'Medium' as 'serious', preventing the deep research protocol from running when medium‑severity issues exist, contrary to the intended behavior described in the docstring.

## Milestone 5: Strict Reporting Schema & CLI Entrypoint
- [high] auditor/cli.py: Path traversal in the repo_path argument allows an attacker to specify a path outside the intended repository, causing the scanner to read arbitrary files.
- [high] auditor/cli.py: The --output argument is user‑controlled and is used directly in open() without validation, enabling path traversal to write to arbitrary files outside the target directory.
- [medium] auditor/reporter.py: User‑supplied finding data (description, snippet, file location, line number) is inserted directly into markdown strings without escaping, which can lead to markdown injection or XSS when the markdown is later rendered as HTML.
