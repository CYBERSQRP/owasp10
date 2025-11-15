"""A04:2021 - Insecure Design Detector"""
import ast
import re
from .base_detector import BaseDetector


class InsecureDesignDetector(BaseDetector):
    """Detects insecure design patterns"""

    def __init__(self):
        super().__init__("A04:2021", "Insecure Design")

    def pattern_analysis(self, file_path: str, content: str, lines: list):
        """Detect insecure design patterns"""

        for i, line in enumerate(lines, 1):
            # Pattern 1: Missing rate limiting
            if re.search(r'@(app\.)?route\s*\(["\'].*login', line, re.IGNORECASE):
                context_start = max(0, i - 5)
                context_end = min(len(lines), i + 20)
                context = '\n'.join(lines[context_start:context_end])

                if not re.search(r'(rate_limit|limiter|throttle)', context, re.IGNORECASE):
                    self.add_vulnerability(
                        severity="MEDIUM",
                        file_path=file_path,
                        line_number=i,
                        code_snippet=line,
                        description="Login endpoint appears to lack rate limiting",
                        recommendation="Implement rate limiting to prevent brute force attacks"
                    )

            # Pattern 2: Insufficient input validation
            if re.search(r'request\.(args|form|json|data)\[', line):
                context_start = max(0, i - 2)
                context_end = min(len(lines), i + 5)
                context = '\n'.join(lines[context_start:context_end])

                if not re.search(r'(validate|check|verify|sanitize|isinstance|len\()', context):
                    self.add_vulnerability(
                        severity="MEDIUM",
                        file_path=file_path,
                        line_number=i,
                        code_snippet=line,
                        description="User input accessed without apparent validation",
                        recommendation="Validate all user input before processing"
                    )

            # Pattern 3: Missing error handling
            if re.search(r'(open\(|requests\.|urllib\.|socket\.)', line):
                context_start = max(0, i - 3)
                context_end = min(len(lines), i + 10)
                context = '\n'.join(lines[context_start:context_end])

                if not re.search(r'(try:|except|with\s)', context):
                    self.add_vulnerability(
                        severity="LOW",
                        file_path=file_path,
                        line_number=i,
                        code_snippet=line,
                        description="Operation without apparent error handling",
                        recommendation="Implement proper error handling to prevent information disclosure"
                    )

            # Pattern 4: Business logic flaws - negative prices/quantities
            if re.search(r'(price|amount|quantity|balance)\s*=\s*request', line, re.IGNORECASE):
                context_start = max(0, i - 2)
                context_end = min(len(lines), i + 5)
                context = '\n'.join(lines[context_start:context_end])

                if not re.search(r'(>= 0|> 0|positive|min=)', context):
                    self.add_vulnerability(
                        severity="HIGH",
                        file_path=file_path,
                        line_number=i,
                        code_snippet=line,
                        description="Business logic vulnerability - no validation for negative values",
                        recommendation="Validate that price/quantity values are positive"
                    )

    def ast_analysis(self, file_path: str, tree: ast.AST, lines: list):
        """AST-based insecure design detection"""

        class DesignVisitor(ast.NodeVisitor):
            def __init__(self, detector, lines):
                self.detector = detector
                self.lines = lines

            def visit_FunctionDef(self, node):
                # Check for missing input validation in functions
                for arg in node.args.args:
                    # Look for functions that accept user-controlled parameters
                    if arg.arg in ['user_id', 'username', 'email', 'password']:
                        # Check if there's any validation in the function
                        has_validation = False
                        for child in ast.walk(node):
                            if isinstance(child, ast.Call):
                                if isinstance(child.func, ast.Name) and 'validat' in child.func.id.lower():
                                    has_validation = True
                                    break

                        if not has_validation and len(node.body) > 3:
                            self.detector.add_vulnerability(
                                severity="MEDIUM",
                                file_path=file_path,
                                line_number=node.lineno,
                                code_snippet=self.detector.get_line(self.lines, node.lineno - 1),
                                description=f"Function '{node.name}' accepts user input but lacks validation",
                                recommendation="Implement input validation for all user-controlled parameters"
                            )
                            break

                self.generic_visit(node)

        visitor = DesignVisitor(self, lines)
        visitor.visit(tree)
