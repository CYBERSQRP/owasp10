#!/usr/bin/env python3
"""
OWASP Top 10 Vulnerability Scanner
Main CLI tool for scanning code for security vulnerabilities
"""
import argparse
import json
import os
import sys
from pathlib import Path
from typing import List, Dict

try:
    from colorama import init, Fore, Style
    init(autoreset=True)
    COLORS_AVAILABLE = True
except ImportError:
    COLORS_AVAILABLE = False
    # Fallback if colorama not available
    class Fore:
        RED = ''
        YELLOW = ''
        GREEN = ''
        CYAN = ''
        RESET = ''

    class Style:
        BRIGHT = ''
        RESET_ALL = ''

from detectors import (
    BrokenAccessControlDetector,
    CryptoFailuresDetector,
    InjectionDetector,
    InsecureDesignDetector,
    SecurityMisconfigDetector,
    VulnerableComponentsDetector,
    AuthFailuresDetector,
    IntegrityFailuresDetector,
    LoggingFailuresDetector,
    SSRFDetector,
    Vulnerability
)


class OWASPScanner:
    """Main scanner class that coordinates all detectors"""

    def __init__(self):
        self.detectors = [
            BrokenAccessControlDetector(),
            CryptoFailuresDetector(),
            InjectionDetector(),
            InsecureDesignDetector(),
            SecurityMisconfigDetector(),
            VulnerableComponentsDetector(),
            AuthFailuresDetector(),
            IntegrityFailuresDetector(),
            LoggingFailuresDetector(),
            SSRFDetector(),
        ]
        self.all_vulnerabilities: List[Vulnerability] = []
        self.stats = {
            'files_scanned': 0,
            'vulnerabilities_found': 0,
            'critical': 0,
            'high': 0,
            'medium': 0,
            'low': 0
        }

    def scan_file(self, file_path: str) -> List[Vulnerability]:
        """Scan a single file"""
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()

            vulnerabilities = []
            for detector in self.detectors:
                vulns = detector.analyze_file(file_path, content)
                vulnerabilities.extend(vulns)

            self.stats['files_scanned'] += 1
            return vulnerabilities

        except Exception as e:
            print(f"{Fore.YELLOW}Warning: Could not scan {file_path}: {e}{Style.RESET_ALL}")
            return []

    def scan_directory(self, directory: str, extensions: List[str] = None) -> List[Vulnerability]:
        """Recursively scan a directory"""
        if extensions is None:
            extensions = ['.py', '.js', '.ts', '.java', '.php', '.rb', '.go']

        vulnerabilities = []
        directory_path = Path(directory)

        for file_path in directory_path.rglob('*'):
            if file_path.is_file() and file_path.suffix in extensions:
                # Skip common directories
                if any(skip in str(file_path) for skip in ['venv', 'node_modules', '.git', '__pycache__']):
                    continue

                vulns = self.scan_file(str(file_path))
                vulnerabilities.extend(vulns)

        return vulnerabilities

    def update_stats(self, vulnerabilities: List[Vulnerability]):
        """Update statistics"""
        self.stats['vulnerabilities_found'] = len(vulnerabilities)
        for vuln in vulnerabilities:
            severity_lower = vuln.severity.lower()
            if severity_lower in self.stats:
                self.stats[severity_lower] += 1

    def print_results(self, vulnerabilities: List[Vulnerability]):
        """Print vulnerabilities to console with color coding"""
        if not vulnerabilities:
            print(f"\n{Fore.GREEN}✓ No vulnerabilities detected!{Style.RESET_ALL}")
            return

        # Sort by severity
        severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
        vulnerabilities.sort(key=lambda v: (severity_order.get(v.severity, 4), v.file_path, v.line_number))

        print(f"\n{Style.BRIGHT}{'='*80}{Style.RESET_ALL}")
        print(f"{Style.BRIGHT}OWASP Top 10 Vulnerability Scan Results{Style.RESET_ALL}")
        print(f"{Style.BRIGHT}{'='*80}{Style.RESET_ALL}\n")

        current_file = None
        for vuln in vulnerabilities:
            # Print file header
            if vuln.file_path != current_file:
                current_file = vuln.file_path
                print(f"\n{Fore.CYAN}{Style.BRIGHT}File: {vuln.file_path}{Style.RESET_ALL}")

            # Color code by severity
            if vuln.severity == 'CRITICAL':
                severity_color = Fore.RED + Style.BRIGHT
            elif vuln.severity == 'HIGH':
                severity_color = Fore.RED
            elif vuln.severity == 'MEDIUM':
                severity_color = Fore.YELLOW
            else:
                severity_color = Fore.GREEN

            print(f"\n  {severity_color}[{vuln.severity}]{Style.RESET_ALL} {vuln.category} - Line {vuln.line_number}")
            print(f"  {Fore.YELLOW}Description:{Style.RESET_ALL} {vuln.description}")
            print(f"  {Fore.CYAN}Code:{Style.RESET_ALL} {vuln.code_snippet[:100]}...")
            print(f"  {Fore.GREEN}Fix:{Style.RESET_ALL} {vuln.recommendation}")

        # Print summary
        print(f"\n{Style.BRIGHT}{'='*80}{Style.RESET_ALL}")
        print(f"{Style.BRIGHT}Summary{Style.RESET_ALL}")
        print(f"{Style.BRIGHT}{'='*80}{Style.RESET_ALL}")
        print(f"Files scanned: {self.stats['files_scanned']}")
        print(f"Total vulnerabilities: {self.stats['vulnerabilities_found']}")
        print(f"{Fore.RED}  Critical: {self.stats['critical']}{Style.RESET_ALL}")
        print(f"{Fore.RED}  High: {self.stats['high']}{Style.RESET_ALL}")
        print(f"{Fore.YELLOW}  Medium: {self.stats['medium']}{Style.RESET_ALL}")
        print(f"{Fore.GREEN}  Low: {self.stats['low']}{Style.RESET_ALL}")
        print(f"{Style.BRIGHT}{'='*80}{Style.RESET_ALL}\n")

    def export_json(self, vulnerabilities: List[Vulnerability], output_file: str):
        """Export results to JSON"""
        results = {
            'summary': self.stats,
            'vulnerabilities': [
                {
                    'category': v.category,
                    'severity': v.severity,
                    'file_path': v.file_path,
                    'line_number': v.line_number,
                    'code_snippet': v.code_snippet,
                    'description': v.description,
                    'recommendation': v.recommendation
                }
                for v in vulnerabilities
            ]
        }

        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(results, f, indent=2)

        print(f"{Fore.GREEN}Results exported to {output_file}{Style.RESET_ALL}")


def main():
    """Main entry point"""
    parser = argparse.ArgumentParser(
        description='OWASP Top 10 Vulnerability Scanner',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s --file app.py
  %(prog)s --dir /path/to/project
  %(prog)s --dir /path/to/project --output report.json
  %(prog)s --file app.py --severity CRITICAL,HIGH
        """
    )

    parser.add_argument('--file', '-f', help='Scan a single file')
    parser.add_argument('--dir', '-d', help='Scan a directory recursively')
    parser.add_argument('--output', '-o', help='Export results to JSON file')
    parser.add_argument('--severity', '-s', help='Filter by severity (comma-separated: CRITICAL,HIGH,MEDIUM,LOW)')
    parser.add_argument('--extensions', '-e', help='File extensions to scan (comma-separated, e.g., .py,.js)')

    args = parser.parse_args()

    if not args.file and not args.dir:
        parser.print_help()
        sys.exit(1)

    scanner = OWASPScanner()
    vulnerabilities = []

    print(f"{Fore.CYAN}{Style.BRIGHT}")
    print("╔═══════════════════════════════════════════════════════════════╗")
    print("║        OWASP Top 10 Vulnerability Scanner v1.0                ║")
    print("║              Scanning for security issues...                  ║")
    print("╚═══════════════════════════════════════════════════════════════╝")
    print(f"{Style.RESET_ALL}")

    # Scan file or directory
    if args.file:
        if not os.path.exists(args.file):
            print(f"{Fore.RED}Error: File not found: {args.file}{Style.RESET_ALL}")
            sys.exit(1)
        vulnerabilities = scanner.scan_file(args.file)
    elif args.dir:
        if not os.path.exists(args.dir):
            print(f"{Fore.RED}Error: Directory not found: {args.dir}{Style.RESET_ALL}")
            sys.exit(1)

        extensions = None
        if args.extensions:
            extensions = [ext.strip() if ext.startswith('.') else f'.{ext.strip()}'
                         for ext in args.extensions.split(',')]

        vulnerabilities = scanner.scan_directory(args.dir, extensions)

    # Filter by severity if specified
    if args.severity:
        allowed_severities = [s.strip().upper() for s in args.severity.split(',')]
        vulnerabilities = [v for v in vulnerabilities if v.severity in allowed_severities]

    # Update statistics
    scanner.update_stats(vulnerabilities)

    # Print results
    scanner.print_results(vulnerabilities)

    # Export to JSON if requested
    if args.output:
        scanner.export_json(vulnerabilities, args.output)

    # Exit with error code if vulnerabilities found
    sys.exit(1 if vulnerabilities else 0)


if __name__ == '__main__':
    main()
