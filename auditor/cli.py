import argparse
import sys
import os
import json
from pathlib import Path

from auditor.scanner import StackScanner
from auditor.analyzer import Analyzer
from auditor.researcher import UIUXResearcher
from auditor.reporter import AuditorReporter

def main():
    parser = argparse.ArgumentParser(
        description="github-production-auditor: Autonomous code and security auditor agent."
    )
    parser.add_argument(
        "repo_path",
        nargs="?",
        default=".",
        help="Path to the repository to audit (default: current directory)"
    )
    parser.add_argument(
        "--output",
        "-o",
        default=None,
        help="Path to output markdown report file (default: stdout)"
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output findings in JSON format instead of Markdown report"
    )

    args = parser.parse_args()
    repo_path = args.repo_path

    if not os.path.exists(repo_path):
        print(f"Error: Repository path '{repo_path}' does not exist.", file=sys.stderr)
        sys.exit(1)

    try:
        # 1. Scan stack and files
        scanner = StackScanner(repo_path)
        manifests = scanner.scan_manifests()
        source_files = scanner.collect_source_files()
        source_file_paths_str = [str(p.relative_to(Path(repo_path).resolve())) for p in source_files]

        # 2. Run Analyzer
        analyzer = Analyzer(repo_path)
        findings = analyzer.analyze_repository(source_file_paths_str)

        # 3. Run UI/UX & Researcher
        researcher = UIUXResearcher(repo_path)
        ui_findings = researcher.evaluate(source_files)
        findings.extend(ui_findings)

        # Deep research protocol
        findings = researcher.deep_research_protocol(findings, source_files)

        # 4. Report generation
        if args.json:
            output_data = json.dumps(findings, indent=2)
            if args.output:
                with open(args.output, "w", encoding="utf-8") as f:
                    f.write(output_data)
            else:
                print(output_data)
        else:
            stack_info = {
                "manifests": [str(m) for m in manifests],
                "languages": [scanner.detect_stack() if hasattr(scanner, "detect_stack") else "Python / Generic"]
            }
            reporter = AuditorReporter(repo_path, findings, stack_info)
            md_content = reporter.generate_markdown()
            
            if args.output:
                with open(args.output, "w", encoding="utf-8") as f:
                    f.write(md_content)
                print(f"Audit report successfully written to {args.output}")
            else:
                print(md_content)

    except Exception as e:
        print(f"Error during audit execution: {e}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()
