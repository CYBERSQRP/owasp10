"""Base detector class for OWASP vulnerability detection"""
import ast
import re
from typing import List, Dict, Any
from dataclasses import dataclass


@dataclass
class Vulnerability:
    """Represents a detected vulnerability"""
    category: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    file_path: str
    line_number: int
    code_snippet: str
    description: str
    recommendation: str


class BaseDetector:
    """Base class for all OWASP vulnerability detectors"""

    def __init__(self, category: str, name: str):
        self.category = category
        self.name = name
        self.vulnerabilities: List[Vulnerability] = []

    def analyze_file(self, file_path: str, content: str) -> List[Vulnerability]:
        """Analyze a file for vulnerabilities"""
        self.vulnerabilities = []
        lines = content.split('\n')

        # Perform pattern-based analysis
        self.pattern_analysis(file_path, content, lines)

        # Perform AST-based analysis for Python files
        if file_path.endswith('.py'):
            try:
                tree = ast.parse(content)
                self.ast_analysis(file_path, tree, lines)
            except SyntaxError:
                pass  # Skip files with syntax errors

        return self.vulnerabilities

    def pattern_analysis(self, file_path: str, content: str, lines: List[str]):
        """Pattern-based vulnerability detection (to be overridden)"""
        pass

    def ast_analysis(self, file_path: str, tree: ast.AST, lines: List[str]):
        """AST-based vulnerability detection (to be overridden)"""
        pass

    def add_vulnerability(self, severity: str, file_path: str, line_number: int,
                         code_snippet: str, description: str, recommendation: str):
        """Add a detected vulnerability"""
        vuln = Vulnerability(
            category=self.category,
            severity=severity,
            file_path=file_path,
            line_number=line_number,
            code_snippet=code_snippet.strip(),
            description=description,
            recommendation=recommendation
        )
        self.vulnerabilities.append(vuln)

    def get_line(self, lines: List[str], line_num: int) -> str:
        """Safely get a line from the file"""
        if 0 <= line_num < len(lines):
            return lines[line_num]
        return ""
