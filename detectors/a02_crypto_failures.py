"""A02:2021 - Cryptographic Failures Detector"""
import ast
import re
from .base_detector import BaseDetector


class CryptoFailuresDetector(BaseDetector):
    """Detects cryptographic failures and weak encryption"""

    def __init__(self):
        super().__init__("A02:2021", "Cryptographic Failures")

    def pattern_analysis(self, file_path: str, content: str, lines: list):
        """Detect cryptographic issues"""

        # Weak algorithms
        weak_algos = ['md5', 'sha1', 'des', 'rc4', 'ecb']

        for i, line in enumerate(lines, 1):
            # Pattern 1: Weak hashing algorithms
            for algo in weak_algos:
                if re.search(rf'\b{algo}\b', line, re.IGNORECASE):
                    self.add_vulnerability(
                        severity="HIGH",
                        file_path=file_path,
                        line_number=i,
                        code_snippet=line,
                        description=f"Use of weak cryptographic algorithm: {algo.upper()}",
                        recommendation="Use strong algorithms like SHA-256, SHA-3, or bcrypt for hashing"
                    )

            # Pattern 2: Hardcoded secrets/keys
            if re.search(r'(password|secret|api_key|token|private_key)\s*=\s*["\'][^"\']+["\']', line, re.IGNORECASE):
                # Exclude common false positives
                if not re.search(r'(env\.|getenv|config\.|settings\.)', line):
                    self.add_vulnerability(
                        severity="CRITICAL",
                        file_path=file_path,
                        line_number=i,
                        code_snippet=line,
                        description="Hardcoded secret or credential detected",
                        recommendation="Use environment variables or secure secret management systems"
                    )

            # Pattern 3: Unencrypted data transmission
            if re.search(r'http://(?!localhost|127\.0\.0\.1)', line):
                self.add_vulnerability(
                    severity="MEDIUM",
                    file_path=file_path,
                    line_number=i,
                    code_snippet=line,
                    description="Unencrypted HTTP connection detected",
                    recommendation="Use HTTPS for all external communications"
                )

            # Pattern 4: Missing TLS verification
            if re.search(r'verify\s*=\s*False', line):
                self.add_vulnerability(
                    severity="HIGH",
                    file_path=file_path,
                    line_number=i,
                    code_snippet=line,
                    description="TLS/SSL certificate verification disabled",
                    recommendation="Enable certificate verification to prevent MITM attacks"
                )

            # Pattern 5: Plaintext password storage
            if re.search(r'(password|passwd)\s*=.*\.(text|value|input)', line, re.IGNORECASE):
                if not re.search(r'(hash|encrypt|bcrypt|scrypt)', content[max(0, i-10):i+10]):
                    self.add_vulnerability(
                        severity="CRITICAL",
                        file_path=file_path,
                        line_number=i,
                        code_snippet=line,
                        description="Potential plaintext password storage",
                        recommendation="Always hash passwords using bcrypt, scrypt, or Argon2"
                    )

    def ast_analysis(self, file_path: str, tree: ast.AST, lines: list):
        """AST-based crypto detection"""

        class CryptoVisitor(ast.NodeVisitor):
            def __init__(self, detector, lines):
                self.detector = detector
                self.lines = lines

            def visit_Call(self, node):
                # Check for weak random number generation
                if isinstance(node.func, ast.Attribute):
                    if node.func.attr == 'random' and isinstance(node.func.value, ast.Name):
                        if node.func.value.id == 'random':
                            self.detector.add_vulnerability(
                                severity="MEDIUM",
                                file_path=file_path,
                                line_number=node.lineno,
                                code_snippet=self.detector.get_line(self.lines, node.lineno - 1),
                                description="Use of non-cryptographic random number generator",
                                recommendation="Use secrets module or os.urandom() for cryptographic operations"
                            )

                self.generic_visit(node)

        visitor = CryptoVisitor(self, lines)
        visitor.visit(tree)
