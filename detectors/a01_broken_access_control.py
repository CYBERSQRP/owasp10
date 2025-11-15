"""A01:2021 - Broken Access Control Detector"""
import ast
import re
from .base_detector import BaseDetector


class BrokenAccessControlDetector(BaseDetector):
    """Detects broken access control vulnerabilities"""

    def __init__(self):
        super().__init__("A01:2021", "Broken Access Control")

    def pattern_analysis(self, file_path: str, content: str, lines: list):
        """Detect common access control issues"""

        # Pattern 1: Missing authorization checks
        for i, line in enumerate(lines, 1):
            # Check for direct object reference without auth check
            if re.search(r'(get|delete|update).*\(.*id.*\)', line, re.IGNORECASE):
                # Check if there's no authorization in nearby lines
                context_start = max(0, i - 5)
                context_end = min(len(lines), i + 2)
                context = '\n'.join(lines[context_start:context_end])

                if not re.search(r'(auth|permission|authorize|check_access|is_owner)', context, re.IGNORECASE):
                    self.add_vulnerability(
                        severity="HIGH",
                        file_path=file_path,
                        line_number=i,
                        code_snippet=line,
                        description="Potential missing authorization check before accessing resource",
                        recommendation="Implement proper authorization checks before allowing access to resources"
                    )

            # Pattern 2: Hardcoded role checks
            if re.search(r'(role|user\.type)\s*==\s*["\']admin["\']', line, re.IGNORECASE):
                self.add_vulnerability(
                    severity="MEDIUM",
                    file_path=file_path,
                    line_number=i,
                    code_snippet=line,
                    description="Hardcoded role check may bypass proper access control",
                    recommendation="Use a centralized access control system (RBAC/ABAC)"
                )

            # Pattern 3: Insecure direct object references
            if re.search(r'(file|path|url)\s*=\s*(request\.|params\.|query\.)', line):
                self.add_vulnerability(
                    severity="CRITICAL",
                    file_path=file_path,
                    line_number=i,
                    code_snippet=line,
                    description="Insecure direct object reference - user input directly used for file/path access",
                    recommendation="Validate and sanitize user input, use indirect references (e.g., mapping IDs)"
                )

    def ast_analysis(self, file_path: str, tree: ast.AST, lines: list):
        """AST-based detection for access control issues"""

        class AccessControlVisitor(ast.NodeVisitor):
            def __init__(self, detector, lines):
                self.detector = detector
                self.lines = lines

            def visit_FunctionDef(self, node):
                # Check for API endpoints without authentication decorators
                has_auth_decorator = any(
                    isinstance(dec, ast.Name) and 'auth' in dec.id.lower() or
                    isinstance(dec, ast.Call) and isinstance(dec.func, ast.Name) and 'auth' in dec.func.id.lower()
                    for dec in node.decorator_list
                )

                # Check if function looks like an endpoint
                is_endpoint = any(
                    isinstance(dec, ast.Name) and dec.id in ['route', 'get', 'post', 'put', 'delete'] or
                    isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute) and dec.func.attr in ['route', 'get', 'post', 'put', 'delete']
                    for dec in node.decorator_list
                )

                if is_endpoint and not has_auth_decorator and node.name not in ['login', 'register', 'health', 'index']:
                    self.detector.add_vulnerability(
                        severity="HIGH",
                        file_path=file_path,
                        line_number=node.lineno,
                        code_snippet=self.detector.get_line(self.lines, node.lineno - 1),
                        description=f"Endpoint '{node.name}' appears to lack authentication decorator",
                        recommendation="Add authentication/authorization decorators to protected endpoints"
                    )

                self.generic_visit(node)

        visitor = AccessControlVisitor(self, lines)
        visitor.visit(tree)
