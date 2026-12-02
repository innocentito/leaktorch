# LeakTorch 🔦

**A powerful Git repository secret scanner for detecting accidentally committed secrets**

LeakTorch helps you find API keys, tokens, passwords, and other sensitive information that may have been accidentally committed to your git repositories. It scans both current files and git history to ensure no secrets are lurking in your codebase.

## Features

✨ **Comprehensive Detection**
- 40+ built-in secret patterns (AWS keys, GitHub tokens, API keys, private keys, etc.)
- Entropy analysis for detecting unknown secret types
- Scans current files AND full git history

🎯 **Smart Scanning**
- Configurable severity levels (CRITICAL, HIGH, MEDIUM, LOW)
- Intelligent file filtering (skips binaries, node_modules, etc.)
- Deduplication to avoid duplicate findings

🌐 **Flexible Input**
- Scan local repositories
- Scan remote repositories (GitHub, GitLab, Bitbucket)
- No need to clone repos manually

📊 **Multiple Output Formats**
- Colorized console output
- JSON export
- Markdown reports
- CSV export
- Summary reports

🔧 **Extensible Architecture**
- Easy to add custom secret patterns
- Modular design for easy customization
- Well-documented API for integration

## Installation

### From Source

```bash
git clone https://github.com/innocentito/leaktorch.git
cd leaktorch
pip install -e .
```

### Directly from GitHub

```bash
pip install git+https://github.com/innocentito/leaktorch.git
```

Requires Python 3.10+ and `git` on the `PATH`.

## Quick Start

### Basic Usage

```bash
# Scan a local repository
leaktorch /path/to/your/repo

# Scan a remote repository
leaktorch https://github.com/user/repo

# Skip git history for faster scanning
leaktorch /path/to/repo --no-history
```

### Export Reports

```bash
# Export to JSON
leaktorch /path/to/repo -o report.json

# Export to Markdown
leaktorch /path/to/repo -o report.md --format markdown

# Export to CSV
leaktorch /path/to/repo -o report.csv --format csv
```

### Advanced Options

```bash
# Verbose output with custom entropy threshold
leaktorch /path/to/repo -v --entropy 5.0

# Only show critical findings
leaktorch /path/to/repo --severity CRITICAL

# Only fail (exit code 1) for HIGH and CRITICAL findings
leaktorch /path/to/repo --fail-on HIGH

# Quiet mode (minimal output)
leaktorch /path/to/repo --quiet -o report.json

# List all available detection patterns
leaktorch --list-patterns
```

## Detected Secret Types

LeakTorch detects 40+ types of secrets including:

### Cloud Providers
- AWS Access Keys & Secret Keys
- Azure Connection Strings
- Google API Keys & OAuth tokens
- Heroku API Keys

### Version Control
- GitHub Personal Access Tokens
- GitLab Personal Access Tokens
- Generic Git credentials

### Payment Services
- Stripe API Keys (Live & Test)
- PayPal/Braintree tokens

### Communication
- Slack Tokens & Webhooks
- Twilio API Keys
- SendGrid API Keys
- Mailgun API Keys
- Telegram Bot Tokens
- Discord Bot Tokens

### Databases
- MongoDB connection strings
- MySQL connection strings
- PostgreSQL connection strings
- JDBC connection strings

### Authentication
- JWT Tokens
- Bearer Tokens
- OAuth tokens

### Encryption Keys
- RSA Private Keys
- SSH Private Keys
- PGP Private Keys
- EC Private Keys

### Package Managers
- NPM Tokens
- PyPI Tokens

### Generic Patterns
- API Keys
- Secrets
- Tokens
- Passwords in code

## Project Structure

```
leaktorch/
├── leaktorch/
│   ├── __init__.py          # Package initialization
│   ├── scanner.py           # Core scanning engine
│   ├── patterns.py          # Secret pattern definitions
│   ├── finding.py           # Finding data structure
│   ├── git_handler.py       # Git operations
│   ├── gitignore_checker.py # .gitignore status via git check-ignore
│   ├── reporters.py         # Output formatters
│   ├── logger.py            # Logging setup
│   ├── exceptions.py        # Exception hierarchy
│   ├── utils.py             # Helper functions
│   └── cli.py               # CLI entry point
├── tests/                   # pytest suite
├── setup.py                 # Package setup
├── requirements.txt         # Dependencies
└── README.md                # This file
```

## API Usage

You can also use LeakTorch programmatically in your Python projects:

```python
from leaktorch import SecretScanner, PatternRegistry, ConsoleReporter

# Initialize scanner
scanner = SecretScanner(scan_history=True)

# Scan a repository (raises RepositoryError if it cannot be opened)
findings = scanner.scan_repository('/path/to/repo')

# Get statistics
stats = scanner.get_statistics()

# Generate report (secrets are masked unless mask_secrets=False)
reporter = ConsoleReporter()
reporter.report(findings, stats)

# Export to JSON
from leaktorch import JSONReporter
json_reporter = JSONReporter()
json_reporter.save(findings, stats, 'report.json')
```

### Custom Patterns

Add your own secret patterns:

```python
from leaktorch import PatternRegistry, PatternConfig

registry = PatternRegistry()

# Add a custom pattern
registry.register(PatternConfig(
    name='My Custom API Key',
    pattern=r'myapi_[0-9a-f]{32}',
    severity='HIGH',
    description='Custom API key for my service'
))

# Key/value pattern: only the named group "secret" is reported, masked and
# entropy-checked, not the key name
registry.register(PatternConfig(
    name='My Service Password',
    pattern=r'myservice_password\s*=\s*["\']?(?P<secret>[^"\'\s]{12,})',
    severity='HIGH',
    ignore_case=True,   # patterns are case-sensitive by default
    min_entropy=3.0     # skip low-randomness values like "aaaaaaaaaaaa"
))

# Use with scanner
scanner = SecretScanner(pattern_registry=registry)
```

## Configuration

### Entropy Threshold

The generic patterns (`api_key = ...`, `secret = ...`, `token = ...`) only report
values that look random enough. The Shannon entropy of the **value** (not the key
name) must reach the pattern's `min_entropy`:

- Default: `3.5` (random 32-character alphanumeric keys score about 4.2–5.0)
- Hex-only values get a threshold 0.5 lower, as hex carries fewer bits per character
- `--entropy X` overrides the threshold for all these patterns
- Lower values: More sensitive (more findings, more false positives)
- Higher values: Less sensitive (fewer findings, fewer false positives)

### Whitelist

Accepted findings can be listed in a `.leaktorch-ignore` file in the repository
root (local repositories only), or in any file passed with `--whitelist FILE`.
Entries are separated by `---`. A finding is whitelisted if it matches every key
of one entry:

```
# Test fixture with a fake key
type: Generic API Key
file: tests/fixtures/*.py
---
file: docs/example.env
line: 3
---
match: the-exact-secret-value
```

Allowed keys: `type` (pattern name), `file` (repo-relative path, globs allowed),
`line`, `match` (the secret value). Unknown keys are an error, so a typo can never
silently whitelist everything.

### .gitignore Awareness

For local repositories, every finding in the working tree is marked as protected
(ignored by git) or not. LeakTorch asks `git check-ignore`, so the result matches
git exactly: nested `.gitignore` files, `.git/info/exclude`, negations and anchored
patterns. A file that matches an ignore pattern but is tracked anyway is **not**
protected. By default findings in ignored files are hidden; show them with
`--include-gitignored`.

### File Filtering

LeakTorch automatically skips:
- Binary files (images, videos, executables)
- Package manager directories (node_modules, vendor)
- Build directories (dist, build, target)
- Python virtualenvs (any directory containing `pyvenv.cfg`)
- Lock files (package-lock.json, yarn.lock)

Directories are matched as whole path segments, so `build` skips `build/` but not
`rebuild/`. Test directories are scanned; findings there get a reduced severity.

You can customize filtering:

```python
from leaktorch import FileFilter

# Add custom extensions to skip
FileFilter.add_skip_extension('.custom')

# Add custom directories to skip (whole segments, globs allowed)
FileFilter.add_skip_path('my-ignore-dir')
```

## Exit Codes

LeakTorch uses exit codes to indicate scan results:

- `0`: No findings at or above `--fail-on` (default `LOW`, i.e. none at all)
- `1`: Findings at or above `--fail-on`
- `2`: Error, nothing was scanned (path missing, not a git repository, clone failed, invalid whitelist)
- `130`: Interrupted by user (Ctrl+C)

This makes it easy to integrate with CI/CD pipelines:

```bash
leaktorch /path/to/repo --fail-on HIGH
case $? in
    0) echo "No secrets found!" ;;
    1) echo "Secrets detected! Review findings."; exit 1 ;;
    *) echo "Scan failed."; exit 2 ;;
esac
```

## CI/CD Integration

### GitHub Actions

```yaml
name: Secret Scan

on: [push, pull_request]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0  # Full history for scanning
      
      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: '3.12'
      
      - name: Install LeakTorch
        run: pip install git+https://github.com/innocentito/leaktorch.git
      
      - name: Scan for secrets
        run: leaktorch . --no-banner -o report.json
      
      - name: Upload report
        if: failure()
        uses: actions/upload-artifact@v4
        with:
          name: secret-scan-report
          path: report.json
```

### GitLab CI

```yaml
secret_scan:
  stage: test
  image: python:3.12
  variables:
    GIT_DEPTH: 0  # Full history for scanning
  script:
    - pip install git+https://github.com/innocentito/leaktorch.git
    - leaktorch . --no-banner -o report.json
  artifacts:
    when: on_failure
    paths:
      - report.json
```

## Best Practices

1. **Scan regularly**: Integrate LeakTorch into your CI/CD pipeline
2. **Scan before pushing**: Run manual scan before pushing changes
3. **Review history**: Always scan with `--no-history` disabled initially
4. **Address findings immediately**: Rotate exposed credentials ASAP
5. **Use .gitignore**: Prevent sensitive files from being committed
6. **Environment variables**: Store secrets in environment variables, not code
7. **Secret management**: Use services like AWS Secrets Manager, HashiCorp Vault

## Performance Tips

- Use `--no-history` for quick scans of large repositories
- Adjust `--entropy` threshold based on your needs
- Use `--severity CRITICAL` to focus on the most important findings
- Scan specific paths instead of entire repositories when possible

## Contributing

Contributions are welcome! Here's how you can help:

1. **Add new patterns**: Submit PRs with new secret detection patterns
2. **Improve detection**: Enhance existing patterns to reduce false positives
3. **Report bugs**: Open issues for any bugs you find
4. **Documentation**: Help improve documentation and examples
5. **Features**: Suggest or implement new features


