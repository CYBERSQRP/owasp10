"""A03:2021 - Injection Detector"""
import ast
import re
from .base_detector import BaseDetector


class InjectionDetector(BaseDetector):
    """Detects SQL, NoSQL, OS command, and other injection vulnerabilities"""

    def __init__(self):
        super().__init__("A03:2021", "Injection")

    def pattern_analysis(self, file_path: str, content: str, lines: list):
        """Detect injection vulnerabilities"""

        for i, line in enumerate(lines, 1):
            # Pattern 1: SQL Injection - String formatting in queries
            sql_patterns = [
                r'execute\s*\(["\'].*%s.*["\'].*%',  # Old style formatting
                r'execute\s*\(["\'].*\{.*\}.*["\'].*\.format',  # str.format()
                r'execute\s*\(f["\'].*\{.*\}.*["\']',  # f-strings
                r'(SELECT|INSERT|UPDATE|DELETE).*\+.*',  # String concatenation
            ]

            for pattern in sql_patterns:
                if re.search(pattern, line, re.IGNORECASE):
                    self.add_vulnerability(
                        severity="CRITICAL",
                        file_path=file_path,
                        line_number=i,
                        code_snippet=line,
                        description="Potential SQL injection - dynamic query construction detected",
                        recommendation="Use parameterized queries or ORM methods to prevent SQL injection"
                    )
                    break

            # Pattern 2: OS Command Injection
            if re.search(r'(os\.system|subprocess\.(call|run|Popen))\s*\(.*[\+\%]|f["\']', line):
                if not re.search(r'shell\s*=\s*False', line):
                    self.add_vulnerability(
                        severity="CRITICAL",
                        file_path=file_path,
                        line_number=i,
                        code_snippet=line,
                        description="Potential OS command injection - user input in system command",
                        recommendation="Use subprocess with shell=False and pass arguments as a list"
                    )

            # Pattern 3: NoSQL Injection
            if re.search(r'\.(find|findOne|aggregate)\s*\(\s*\{.*\$where', line):
                self.add_vulnerability(
                    severity="HIGH",
                    file_path=file_path,
                    line_number=i,
                    code_snippet=line,
                    description="Potential NoSQL injection - use of $where operator",
                    recommendation="Avoid $where operator, use query operators instead"
                )

            # Pattern 4: LDAP Injection
            if re.search(r'ldap.*search.*[\+\%\{]', line, re.IGNORECASE):
                self.add_vulnerability(
                    severity="HIGH",
                    file_path=file_path,
                    line_number=i,
                    code_snippet=line,
                    description="Potential LDAP injection",
                    recommendation="Sanitize and validate all user input before using in LDAP queries"
                )

            # Pattern 5: Template Injection
            if re.search(r'render_template_string\s*\(.*[\+\%]', line):
                self.add_vulnerability(
                    severity="HIGH",
                    file_path=file_path,
                    line_number=i,
                    code_snippet=line,
                    description="Potential template injection - user input in template",
                    recommendation="Never pass user input directly to template rendering functions"
                )

            # Pattern 6: XML Injection/XXE
            if re.search(r'(etree\.fromstring|parseString|parse)\s*\(', line):
                context_start = max(0, i - 3)
                context_end = min(len(lines), i + 3)
                context = '\n'.join(lines[context_start:context_end])

                if not re.search(r'(resolve_entities\s*=\s*False|XMLParser.*resolve_entities\s*=\s*False)', context):
                    self.add_vulnerability(
                        severity="HIGH",
                        file_path=file_path,
                        line_number=i,
                        code_snippet=line,
                        description="Potential XXE vulnerability - XML parsing without entity resolution disabled",
                        recommendation="Disable external entity resolution in XML parsers"
                    )

    def ast_analysis(self, file_path: str, tree: ast.AST, lines: list):
        """AST-based injection detection"""

        class InjectionVisitor(ast.NodeVisitor):
            def __init__(self, detector, lines):
                self.detector = detector
                self.lines = lines

            def visit_Call(self, node):
                # Check for eval/exec with user input
                if isinstance(node.func, ast.Name) and node.func.id in ['eval', 'exec', 'compile']:
                    self.detector.add_vulnerability(
                        severity="CRITICAL",
                        file_path=file_path,
                        line_number=node.lineno,
                        code_snippet=self.detector.get_line(self.lines, node.lineno - 1),
                        description=f"Use of dangerous function {node.func.id}() can lead to code injection",
                        recommendation="Avoid eval/exec. Use safe alternatives like ast.literal_eval for data"
                    )

                # Check for shell=True in subprocess
                if isinstance(node.func, ast.Attribute) and node.func.attr in ['call', 'run', 'Popen']:
                    for keyword in node.keywords:
                        if keyword.arg == 'shell' and isinstance(keyword.value, ast.Constant) and keyword.value.value is True:
                            self.detector.add_vulnerability(
                                severity="HIGH",
                                file_path=file_path,
                                line_number=node.lineno,
                                code_snippet=self.detector.get_line(self.lines, node.lineno - 1),
                                description="subprocess with shell=True can lead to command injection",
                                recommendation="Use shell=False and pass command as a list"
                            )

                self.generic_visit(node)

        visitor = InjectionVisitor(self, lines)
        visitor.visit(tree)
