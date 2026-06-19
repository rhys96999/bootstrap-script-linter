# Bootstrap Script Linter

A small static checker for risky shell patterns in cloud-init, UserData, and one-shot bootstrap scripts.

It is intentionally simple: it scans shell scripts for production bootstrap footguns that are easy to miss in review.

## Checks

- Missing `set -e` or `set -euo pipefail`
- `curl` without a timeout
- `aws` commands without an explicit `--region`
- Critical commands followed by `|| true`
- Potential secret logging through `echo`
- Metadata service calls without IMDSv2 token usage nearby

## Install

```bash
python3 -m pip install .
```

For local development:

```bash
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -e .
```

## Usage

```bash
bootstrap-lint examples/userdata.sh
bootstrap-lint path/to/scripts/*.sh
```

Example:

```text
examples/userdata.sh:4 WARN missing-set-euo-pipefail script should enable strict shell mode
examples/userdata.sh:8 WARN curl-without-timeout curl should use --max-time or --connect-timeout
```

## Scope

This tool is a review helper, not a shell parser or security scanner. It catches pragmatic risks and leaves final judgment to the engineer.

## About Seshnova

This linter is maintained by [Seshnova](https://www.seshnova.com), a UK telecoms software company building modern voice, billing, and operational platforms.

## License

MIT
