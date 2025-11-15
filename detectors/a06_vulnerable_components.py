"""A06:2021 - Vulnerable and Outdated Components Detector"""
import ast
import re
from .base_detector import BaseDetector


class VulnerableComponentsDetector(BaseDetector):
    """Detects vulnerable and outdated components"""

    def __init__(self):
        super().__init__("A06:2021", "Vulnerable and Outdated Components")

        # Known vulnerable patterns (this would ideally use a CVE database)
        self.vulnerable_imports = {
            'pickle': 'Pickle is unsafe for untrusted data - can execute arbitrary code',
            'yaml.load': 'yaml.load() is unsafe - use yaml.safe_load() instead',
            'marshal': 'Marshal is unsafe for untrusted data',
        }

    def pattern_analysis(self, file_path: str, content: str, lines: list):
        """Detect vulnerable component usage"""

        for i, line in enumerate(lines, 1):
            # Pattern 1: Unsafe deserialization
            if re.search(r'pickle\.loads?\(', line):
                self.add_vulnerability(
                    severity="CRITICAL",
                    file_path=file_path,
                    line_number=i,
                    code_snippet=line,
                    description="Use of pickle with untrusted data can lead to remote code execution",
                    recommendation="Avoid pickle for untrusted data. Use JSON or other safe formats"
                )

            if re.search(r'yaml\.load\(', line) and not re.search(r'yaml\.safe_load', line):
                self.add_vulnerability(
                    severity="HIGH",
                    file_path=file_path,
                    line_number=i,
                    code_snippet=line,
                    description="yaml.load() is unsafe and can execute arbitrary code",
                    recommendation="Use yaml.safe_load() instead"
                )

            # Pattern 2: Outdated/deprecated functions
            if re.search(r'(cgi\.parse|md5|sha1)\(', line):
                self.add_vulnerability(
                    severity="MEDIUM",
                    file_path=file_path,
                    line_number=i,
                    code_snippet=line,
                    description="Use of deprecated or weak function",
                    recommendation="Use modern alternatives with better security"
                )

            # Pattern 3: Missing version pinning in requirements
            if file_path.endswith('requirements.txt'):
                if re.search(r'^[a-zA-Z0-9_-]+\s*$', line.strip()) and not line.startswith('#'):
                    self.add_vulnerability(
                        severity="LOW",
                        file_path=file_path,
                        line_number=i,
                        code_snippet=line,
                        description="Dependency without version pinning",
                        recommendation="Pin dependency versions to ensure reproducible builds"
                    )

    def ast_analysis(self, file_path: str, tree: ast.AST, lines: list):
        """AST-based component vulnerability detection"""

        class ComponentVisitor(ast.NodeVisitor):
            def __init__(self, detector, lines):
                self.detector = detector
                self.lines = lines

            def visit_Import(self, node):
                for alias in node.names:
                    if alias.name in self.detector.vulnerable_imports:
                        self.detector.add_vulnerability(
                            severity="HIGH",
                            file_path=file_path,
                            line_number=node.lineno,
                            code_snippet=self.detector.get_line(self.lines, node.lineno - 1),
                            description=f"Import of potentially unsafe module: {alias.name}",
                            recommendation=self.detector.vulnerable_imports[alias.name]
                        )

                self.generic_visit(node)

        visitor = ComponentVisitor(self, lines)
        visitor.visit(tree)
