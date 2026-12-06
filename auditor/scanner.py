import os
from pathlib import Path
from typing import Dict, List, Set

DEFAULT_IGNORED_DIRS: Set[str] = {
    "node_modules",
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    ".pytest_cache",
    ".builder",
}

MANIFEST_MAPPING: Dict[str, str] = {
    "package.json": "Node.js / JavaScript",
    "requirements.txt": "Python",
    "pyproject.toml": "Python",
    "Cargo.toml": "Rust",
    "go.mod": "Go",
    "pom.xml": "Java / Maven",
    "build.gradle": "Java / Gradle",
    "Gemfile": "Ruby",
    "composer.json": "PHP",
}

LOCK_FILES: Set[str] = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "Cargo.lock",
    "go.sum",
    "Gemfile.lock",
    "composer.lock",
}


class StackScanner:
    def __init__(self, root_dir: str | Path, ignored_dirs: Set[str] = None):
        self.root_dir = Path(root_dir).resolve()
        self.ignored_dirs = ignored_dirs if ignored_dirs is not None else DEFAULT_IGNORED_DIRS

    def should_ignore(self, path: Path) -> bool:
        """Check if any part of the path matches ignored directories or lock files."""
        parts = path.relative_to(self.root_dir).parts
        for part in parts:
            if part in self.ignored_dirs:
                return True
        if path.name in LOCK_FILES:
            return True
        return False

    def scan_manifests(self) -> List[str]:
        """Scan repository for manifest files, ignoring configured exclusions."""
        detected_stacks: Set[str] = set()

        if not self.root_dir.exists():
            return []

        for root, dirs, files in os.walk(self.root_dir):
            root_path = Path(root)

            # Filter out ignored directories in-place to prevent os.walk from descending into them
            dirs[:] = [d for d in dirs if not self.should_ignore(root_path / d)]

            for file in files:
                file_path = root_path / file
                if self.should_ignore(file_path):
                    continue

                if file in MANIFEST_MAPPING:
                    detected_stacks.add(MANIFEST_MAPPING[file])

        return sorted(list(detected_stacks))

    def collect_source_files(self, extensions: Set[str] = None) -> List[Path]:
        """Collect source code files in the repository, adhering to exclusion guardrails."""
        if extensions is None:
            extensions = {".py", ".js", ".ts", ".jsx", ".tsx", ".rs", ".go", ".java", ".rb", ".php", ".html", ".css", ".md"}

        source_files: List[Path] = []

        if not self.root_dir.exists():
            return source_files

        for root, dirs, files in os.walk(self.root_dir):
            root_path = Path(root)
            dirs[:] = [d for d in dirs if not self.should_ignore(root_path / d)]

            for file in files:
                file_path = root_path / file
                if self.should_ignore(file_path):
                    continue

                if file_path.suffix.lower() in extensions:
                    source_files.append(file_path)

        return sorted(source_files)
