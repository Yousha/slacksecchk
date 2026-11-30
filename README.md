# SlackSecChk

SlackSecChk is a C-based security-audit utility for Slackware Linux. It checks a selected set of system files and configuration settings against security-hardening recommendations.

[![Build and Test](https://github.com/Yousha/slacksecchk/actions/workflows/action.yml/badge.svg?branch=main)](https://github.com/Yousha/slacksecchk/actions/workflows/action.yml) [![Dependabot Updates](https://github.com/Yousha/slacksecchk/actions/workflows/dependabot/dependabot-updates/badge.svg?branch=main)](https://github.com/Yousha/slacksecchk/actions/workflows/dependabot/dependabot-updates) [![CodeQL](https://github.com/Yousha/slacksecchk/actions/workflows/github-code-scanning/codeql/badge.svg?branch=main)](https://github.com/Yousha/slacksecchk/actions/workflows/github-code-scanning/codeql)

## Features

- Checks system file and directory permissions.
- Reviews password and account policies.
- Checks services, packages, logging, SSH, firewall, and kernel settings.
- Uses Slackware package records and service scripts.
- Organizes checks into focused Slackware security modules.
- Parses security and PAM configurations, ignoring comments and invalid records.
- Checks effective SSH settings, host keys, and kernel sysctls.
- Enforces a 30-second timeout on external commands.
- Records structured findings with stable rule IDs.
- Displays system metadata and audit summaries, with secure JSON reports.
- Audits user directories, trust files, cron, accounts, logs, and firewall policies.

## Requirements

- Slackware Linux
- Root privileges
- GCC and GNU Make to build from source.

## Screenshots

![SlackSecChk CLI screenshot captured on Slackware 15.0 x64](resources/images/screenshots/1.png)

## Build

Clone the repository:

```bash
git clone https://github.com/Yousha/slacksecchk.git
cd slacksecchk
```

Build the executable:

```bash
make
```

The executable is created at `artifacts/slacksecchk`.

Or:

```bash
make clean && make ARCH=x86
make clean && make ARCH=x64
```

`ARCH=native` is the default.

Useful Make targets:

| Command | Description |
| --- | --- |
| `make` | Build the optimized executable. |
| `make debug` | Clean and build with debug symbols. |
| `make clean` | Remove generated build files. |
| `make test` | Build and run fixture-based unit tests plus the isolated smoke test. |
| `make test-sanitize` | Clean, rebuild, and run all tests with AddressSanitizer and UndefinedBehaviorSanitizer. |
| `make checksums` | Generate a fresh `Checksums.sha256` manifest for the working tree. |
| `sudo make install` | Install to `/usr/local/bin/slacksecchk` (requires root privileges). |
| `sudo make uninstall` | Remove the installed executable (requires root privileges). |

## Usage

Run the executable from the repository:

```bash
sudo ./artifacts/slacksecchk
```

Or, after installation:

```bash
sudo slacksecchk
```

### Command-line options

| Option | Description |
| --- | --- |
| `-h`, `--help` | Display command-line help and exit. |
| `-V`, `--version` | Display the application version and exit. |
| `--color=auto` | Enable colors only when standard output is a suitable terminal. |
| `--color=always` | Force ANSI colors, including when output is redirected. |
| `--color=never`, `--no-color` | Disable ANSI colors. |
| `--format=text` | Human-readable output (default). |
| `--format=json` | Emit a JSON report with summary counters and structured findings. |
| `--format=sarif` | Emit a SARIF 2.1.0 report for code-scanning and CI integrations. |
| `--inventory` | Emit a standalone JSON system inventory without running audit rules. Combine with `--format=json` to include inventory in an audit report. |
| `--remediation-plan` | Emit a JSON dry-run plan containing reviewed recommendations for failed findings. It never changes system files or service state. |

### Machine-readable output

Use \`--format=json\` to emit a single JSON summary document instead of terminal text:

\`\`\`bash
sudo slacksecchk --format=json
\`\`\`

### Remediation plans

Generate a manual remediation plan from failed findings that have curated, rule-specific guidance:

```bash
sudo slacksecchk --remediation-plan
```

### System inventory

Collect a standalone system snapshot without running security checks:

```bash
sudo slacksecchk --inventory
```

Combine inventory with the normal structured audit report:

```bash
sudo slacksecchk --format=json --inventory
```

## Testing

Build and run the smoke tests with:

```bash
make test
```

The security checks are Slackware-specific. The Ubuntu job validates the x86 build output and test execution; it does not imply that the audit rules support Ubuntu or other GNU/Linux distributions.

## Contributing

Contributions are welcome. Please create a feature branch, include tests for behavior changes, and open a pull request.

## License

This project is licensed under the GPL-3.0. See [LICENSE](LICENSE) for details.

## Contact

For questions or feedback, please use the [GitHub issues](https://github.com/Yousha/slacksecchk/issues) page.
