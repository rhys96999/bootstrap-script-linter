from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass
from pathlib import Path


@dataclass
class Finding:
    path: Path
    line: int
    severity: str
    rule: str
    message: str

    def format(self) -> str:
        return f"{self.path}:{self.line} {self.severity} {self.rule} {self.message}"


SECRET_WORDS = re.compile(r"(password|passwd|secret|token|api[_-]?key)", re.IGNORECASE)


def has_strict_mode(lines: list[str]) -> bool:
    for line in lines[:20]:
        stripped = line.strip()
        if stripped.startswith("set ") and ("-e" in stripped or "errexit" in stripped):
            return True
    return False


def has_pipefail(lines: list[str]) -> bool:
    for line in lines[:20]:
        stripped = line.strip()
        if stripped.startswith("set ") and "pipefail" in stripped:
            return True
    return False


def line_has_timeout_for_curl(line: str) -> bool:
    return "--max-time" in line or "--connect-timeout" in line or "-m " in line


def line_has_region_for_aws(line: str) -> bool:
    return "--region" in line or "AWS_REGION=" in line or "AWS_DEFAULT_REGION=" in line


def lint_path(path: Path) -> list[Finding]:
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    findings: list[Finding] = []

    if not has_strict_mode(lines):
        findings.append(Finding(path, 1, "WARN", "missing-set-e", "script should enable errexit for bootstrap failure visibility"))

    if not has_pipefail(lines):
        findings.append(Finding(path, 1, "INFO", "missing-pipefail", "consider set -o pipefail for pipelines in bootstrap scripts"))

    for number, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        if "curl " in line and not line_has_timeout_for_curl(line):
            findings.append(Finding(path, number, "WARN", "curl-without-timeout", "curl should use --max-time or --connect-timeout"))

        if re.search(r"(^|[;&|]\s*)aws\s+", line) and not line_has_region_for_aws(line):
            findings.append(Finding(path, number, "WARN", "aws-without-region", "aws command should set --region or AWS_REGION"))

        if "|| true" in line and re.search(r"\b(aws|curl|mysql|psql|systemctl|jq|sed|mv|cp)\b", line):
            findings.append(Finding(path, number, "WARN", "critical-command-ignored", "critical bootstrap command is followed by || true"))

        if stripped.startswith("echo ") and SECRET_WORDS.search(stripped):
            findings.append(Finding(path, number, "WARN", "possible-secret-echo", "avoid echoing values that may include secrets"))

        if "169.254.169.254/latest/meta-data" in line:
            window = "\n".join(lines[max(0, number - 8) : number + 2])
            if "latest/api/token" not in window and "X-aws-ec2-metadata-token" not in window:
                findings.append(Finding(path, number, "INFO", "metadata-without-imdsv2", "metadata call has no nearby IMDSv2 token usage"))

    return findings


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Lint cloud bootstrap shell scripts for risky patterns.")
    parser.add_argument("paths", nargs="+", help="Shell scripts to scan.")
    parser.add_argument("--fail-on-warn", action="store_true", help="Exit non-zero when WARN findings are present.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    all_findings: list[Finding] = []

    for raw_path in args.paths:
        path = Path(raw_path)
        if not path.exists():
            print(f"{path}:0 ERROR missing-file file does not exist", file=sys.stderr)
            return 2
        all_findings.extend(lint_path(path))

    for finding in all_findings:
        print(finding.format())

    if args.fail_on_warn and any(f.severity == "WARN" for f in all_findings):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
