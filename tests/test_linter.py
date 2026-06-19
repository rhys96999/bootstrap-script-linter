from pathlib import Path

from bootstrap_linter.cli import lint_path


def test_linter_finds_bootstrap_risks(tmp_path: Path):
    script = tmp_path / "userdata.sh"
    script.write_text(
        "\n".join(
            [
                "#!/usr/bin/env bash",
                "curl https://example.invalid",
                "aws s3 ls",
                "systemctl restart app || true",
            ]
        ),
        encoding="utf-8",
    )

    rules = {finding.rule for finding in lint_path(script)}

    assert "missing-set-e" in rules
    assert "curl-without-timeout" in rules
    assert "aws-without-region" in rules
    assert "critical-command-ignored" in rules
