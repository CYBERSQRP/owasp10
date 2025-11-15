"""A08:2021 - Software and Data Integrity Failures Detector"""
import ast
import re
from .base_detector import BaseDetector


class IntegrityFailuresDetector(BaseDetector):
    """Detects software and data integrity failures"""

    def __init__(self):
        super().__init__("A08:2021", "Software and Data Integrity Failures")

    def pattern_analysis(self, file_path: str, content: str, lines: list):
        """Detect integrity failures"""

        for i, line in enumerate(lines, 1):
            # Pattern 1: Insecure deserialization
            if re.search(r'(pickle|shelve|marshal)\.loads?\(', line):
                self.add_vulnerability(
                    severity="CRITICAL",
                    file_path=file_path,
                    line_number=i,
                    code_snippet=line,
                    description="Insecure deserialization can lead to remote code execution",
                    recommendation="Avoid deserializing untrusted data. Use safe formats like JSON"
                )

            # Pattern 2: Unsigned/unverified updates
            if re.search(r'(update|download|install).*\.(exe|sh|py|jar)', line, re.IGNORECASE):
                context_start = max(0, i - 5)
                context_end = min(len(lines), i + 10)
                context = '\n'.join(lines[context_start:context_end])

                if not re.search(r'(signature|verify|checksum|hash|integrity)', context, re.IGNORECASE):
                    self.add_vulnerability(
                        severity="HIGH",
                        file_path=file_path,
                        line_number=i,
                        code_snippet=line,
                        description="Software update without integrity verification",
                        recommendation="Verify digital signatures or checksums before installing updates"
                    )

            # Pattern 3: Missing integrity checks for CDN resources
            if re.search(r'<script.*src=.*(cdn|external)', line, re.IGNORECASE):
                if not re.search(r'integrity=', line):
                    self.add_vulnerability(
                        severity="MEDIUM",
                        file_path=file_path,
                        line_number=i,
                        code_snippet=line,
                        description="External script without Subresource Integrity (SRI)",
                        recommendation="Add integrity attribute to external scripts"
                    )

            # Pattern 4: Auto-update without verification
            if re.search(r'auto[_-]?update.*=.*True', line, re.IGNORECASE):
                context_start = max(0, i - 3)
                context_end = min(len(lines), i + 5)
                context = '\n'.join(lines[context_start:context_end])

                if not re.search(r'(verify|signature|signed)', context, re.IGNORECASE):
                    self.add_vulnerability(
                        severity="HIGH",
                        file_path=file_path,
                        line_number=i,
                        code_snippet=line,
                        description="Auto-update enabled without integrity verification",
                        recommendation="Ensure auto-updates verify signatures and integrity"
                    )

            # Pattern 5: Insecure CI/CD pipeline
            if file_path.endswith(('.yml', '.yaml')) and 'github' in file_path.lower():
                if re.search(r'run:.*\$\{', line):
                    self.add_vulnerability(
                        severity="HIGH",
                        file_path=file_path,
                        line_number=i,
                        code_snippet=line,
                        description="Potential code injection in CI/CD pipeline",
                        recommendation="Avoid using untrusted input in CI/CD commands"
                    )

            # Pattern 6: Missing digital signature verification
            if re.search(r'\.(verify|check).*signature', line, re.IGNORECASE):
                # This is good - we're looking for missing checks
                pass
            elif re.search(r'(download|fetch|get).*\.(pkg|deb|rpm|exe)', line, re.IGNORECASE):
                context_start = max(0, i - 2)
                context_end = min(len(lines), i + 15)
                context = '\n'.join(lines[context_start:context_end])

                if not re.search(r'(signature|gpg|pgp|verify)', context, re.IGNORECASE):
                    self.add_vulnerability(
                        severity="MEDIUM",
                        file_path=file_path,
                        line_number=i,
                        code_snippet=line,
                        description="Package download without signature verification",
                        recommendation="Verify package signatures before installation"
                    )

    def ast_analysis(self, file_path: str, tree: ast.AST, lines: list):
        """AST-based integrity detection"""

        class IntegrityVisitor(ast.NodeVisitor):
            def __init__(self, detector, lines):
                self.detector = detector
                self.lines = lines

            def visit_Call(self, node):
                # Check for __reduce__ or __setstate__ (custom deserialization)
                if isinstance(node.func, ast.Attribute):
                    if node.func.attr in ['__reduce__', '__setstate__', '__reduce_ex__']:
                        self.detector.add_vulnerability(
                            severity="HIGH",
                            file_path=file_path,
                            line_number=node.lineno,
                            code_snippet=self.detector.get_line(self.lines, node.lineno - 1),
                            description="Custom deserialization methods can be exploited",
                            recommendation="Avoid custom deserialization or implement strict validation"
                        )

                self.generic_visit(node)

        visitor = IntegrityVisitor(self, lines)
        visitor.visit(tree)
