import tempfile
from pathlib import Path
from auditor.scanner import StackScanner


def test_scanner_manifest_detection():
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)

        # Create some manifest files
        (tmp_path / "package.json").write_text("{}")
        (tmp_path / "requirements.txt").write_text("pytest")

        # Create an ignored directory with a manifest inside it
        ignored_dir = tmp_path / "node_modules" / "some-lib"
        ignored_dir.mkdir(parents=True)
        (ignored_dir / "package.json").write_text("{}")

        # Create a lock file that should be ignored or not map to main stack
        (tmp_path / "package-lock.json").write_text("{}")

        scanner = StackScanner(tmp_path)
        stacks = scanner.scan_manifests()

        assert "Node.js / JavaScript" in stacks
        assert "Python" in stacks
        # Ensure node_modules manifest didn't duplicate or pollute incorrectly
        assert len(stacks) == 2


def test_scanner_exclusion_guardrails():
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)

        # Valid source file
        valid_file = tmp_path / "main.py"
        valid_file.write_text("print('hello')")

        # Ignored directory source file
        ignored_dir = tmp_path / "node_modules"
        ignored_dir.mkdir()
        ignored_file = ignored_dir / "index.js"
        ignored_file.write_text("console.log('hi');")

        # Lock file
        lock_file = tmp_path / "yarn.lock"
        lock_file.write_text("lockfile")

        scanner = StackScanner(tmp_path)
        source_files = scanner.collect_source_files()

        relative_paths = [f.relative_to(tmp_path) for f in source_files]

        assert Path("main.py") in relative_paths
        assert Path("node_modules/index.js") not in relative_paths
        assert Path("yarn.lock") not in relative_paths
