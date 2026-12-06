# github-production-auditor

An autonomous code and security auditor agent that inspects repositories for vulnerabilities, logic bugs, UI/UX issues, and performance bottlenecks, enforcing a strict markdown reporting schema.

Language: python
Test command: `pytest -v`

## Milestones

### 1. Project Skeleton & Offline Test Setup
Initialize project structure, dependencies, configuration management, and a passing test suite.
Files: requirements.txt, pyproject.toml, tests/test_skeleton.py
Verified by: pytest -v

### 2. Stack Detection & Exclusion Guardrails
Implement manifest scanning to identify tech stacks while ignoring irrelevant directories like node_modules and lock files.
Files: auditor/scanner.py, tests/test_scanner.py
Verified by: pytest -v

### 3. Multi-Dimensional Analysis Engine
Build static analysis checks for security vulnerabilities (secrets, injections) and logic gaps (unhandled promises, resource leaks).
Files: auditor/analyzer.py, tests/test_analyzer.py
Verified by: pytest -v

### 4. UI/UX & Zero-Finding Deep Research Protocol
Implement runtime/static UI evaluation and the fallback performance/feature research protocol for clean repos.
Files: auditor/researcher.py, tests/test_researcher.py
Verified by: pytest -v

### 5. Strict Reporting Schema & CLI Entrypoint
Compile all audit findings into the mandated 6-section Markdown schema and expose via a clean CLI.
Files: auditor/reporter.py, auditor/cli.py, tests/test_reporter.py
Verified by: pytest -v
