# OWASP Top 10 Vulnerability Detector

A comprehensive static analysis tool for detecting OWASP Top 10 (2021) vulnerabilities in Python code.

## OWASP Top 10 (2021) Coverage

1. **A01:2021 - Broken Access Control**
2. **A02:2021 - Cryptographic Failures**
3. **A03:2021 - Injection**
4. **A04:2021 - Insecure Design**
5. **A05:2021 - Security Misconfiguration**
6. **A06:2021 - Vulnerable and Outdated Components**
7. **A07:2021 - Identification and Authentication Failures**
8. **A08:2021 - Software and Data Integrity Failures**
9. **A09:2021 - Security Logging and Monitoring Failures**
10. **A10:2021 - Server-Side Request Forgery (SSRF)**

## Installation

```bash
pip install -r requirements.txt
```

## Usage

Scan a single file:
```bash
python scanner.py --file path/to/file.py
```

Scan a directory:
```bash
python scanner.py --dir path/to/directory
```

Generate JSON report:
```bash
python scanner.py --dir path/to/directory --output report.json
```

## Features

- Pattern-based detection for common vulnerability patterns
- AST (Abstract Syntax Tree) analysis for deep code inspection
- Detailed vulnerability reports with severity levels
- Support for Python codebases
- Extensible architecture for adding new detection rules

## Example Output

```
[CRITICAL] A03:2021 - SQL Injection detected in file.py:42
  Pattern: cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
  Recommendation: Use parameterized queries
```

## License

MIT
