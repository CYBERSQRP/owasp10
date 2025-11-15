"""A09:2021 - Security Logging and Monitoring Failures Detector"""
import ast
import re
from .base_detector import BaseDetector


class LoggingFailuresDetector(BaseDetector):
    """Detects security logging and monitoring failures"""

    def __init__(self):
        super().__init__("A09:2021", "Security Logging and Monitoring Failures")

    def pattern_analysis(self, file_path: str, content: str, lines: list):
        """Detect logging and monitoring failures"""

        for i, line in enumerate(lines, 1):
            # Pattern 1: Missing logging for security events
            security_events = ['login', 'logout', 'delete', 'update', 'create_user', 'change_password', 'access_denied']

            for event in security_events:
                if re.search(rf'def\s+{event}\s*\(', line, re.IGNORECASE):
                    context_start = max(0, i - 1)
                    context_end = min(len(lines), i + 20)
                    context = '\n'.join(lines[context_start:context_end])

                    if not re.search(r'(log\.|logger\.|logging\.)', context, re.IGNORECASE):
                        self.add_vulnerability(
                            severity="MEDIUM",
                            file_path=file_path,
                            line_number=i,
                            code_snippet=line,
                            description=f"Security event '{event}' appears to lack logging",
                            recommendation="Log all security-relevant events for audit trail"
                        )
                    break

            # Pattern 2: Logging sensitive data
            if re.search(r'log.*\.(password|passwd|pwd|secret|token|api_key|credit_card|ssn)', line, re.IGNORECASE):
                self.add_vulnerability(
                    severity="HIGH",
                    file_path=file_path,
                    line_number=i,
                    code_snippet=line,
                    description="Potential logging of sensitive data",
                    recommendation="Never log passwords, tokens, or other sensitive data"
                )

            # Pattern 3: Generic exception handling without logging
            if re.search(r'except\s*(Exception)?:', line):
                context_start = i
                context_end = min(len(lines), i + 5)
                context = '\n'.join(lines[context_start:context_end])

                if re.search(r'pass\s*$', context) or not re.search(r'(log|print|raise)', context):
                    self.add_vulnerability(
                        severity="MEDIUM",
                        file_path=file_path,
                        line_number=i,
                        code_snippet=line,
                        description="Exception caught but not logged",
                        recommendation="Log all exceptions for debugging and security monitoring"
                    )

            # Pattern 4: Missing audit trail for data changes
            if re.search(r'\.(delete|update|modify|remove)\s*\(', line, re.IGNORECASE):
                context_start = max(0, i - 5)
                context_end = min(len(lines), i + 10)
                context = '\n'.join(lines[context_start:context_end])

                if not re.search(r'(audit|log.*change|track)', context, re.IGNORECASE):
                    self.add_vulnerability(
                        severity="LOW",
                        file_path=file_path,
                        line_number=i,
                        code_snippet=line,
                        description="Data modification without audit logging",
                        recommendation="Implement audit logging for all data modifications"
                    )

            # Pattern 5: Insufficient log retention
            if re.search(r'(log|rotate).*days?\s*=\s*[1-6]\D', line, re.IGNORECASE):
                self.add_vulnerability(
                    severity="LOW",
                    file_path=file_path,
                    line_number=i,
                    code_snippet=line,
                    description="Short log retention period",
                    recommendation="Retain security logs for at least 30-90 days"
                )

            # Pattern 6: No monitoring/alerting for failed logins
            if re.search(r'login.*fail|authentication.*fail', line, re.IGNORECASE):
                context_start = max(0, i - 3)
                context_end = min(len(lines), i + 15)
                context = '\n'.join(lines[context_start:context_end])

                if not re.search(r'(alert|notify|monitor|email|sms)', context, re.IGNORECASE):
                    self.add_vulnerability(
                        severity="MEDIUM",
                        file_path=file_path,
                        line_number=i,
                        code_snippet=line,
                        description="Failed login without alerting mechanism",
                        recommendation="Implement alerting for multiple failed login attempts"
                    )

            # Pattern 7: Print statements instead of logging
            if re.search(r'print\s*\(.*error|exception|fail', line, re.IGNORECASE):
                self.add_vulnerability(
                    severity="LOW",
                    file_path=file_path,
                    line_number=i,
                    code_snippet=line,
                    description="Using print() instead of proper logging",
                    recommendation="Use logging module instead of print() for production code"
                )

    def ast_analysis(self, file_path: str, tree: ast.AST, lines: list):
        """AST-based logging detection"""

        class LoggingVisitor(ast.NodeVisitor):
            def __init__(self, detector, lines):
                self.detector = detector
                self.lines = lines

            def visit_ExceptHandler(self, node):
                # Check for empty or pass-only exception handlers
                if len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                    self.detector.add_vulnerability(
                        severity="MEDIUM",
                        file_path=file_path,
                        line_number=node.lineno,
                        code_snippet=self.detector.get_line(self.lines, node.lineno - 1),
                        description="Empty exception handler - errors are silently ignored",
                        recommendation="Log exceptions or handle them appropriately"
                    )

                self.generic_visit(node)

        visitor = LoggingVisitor(self, lines)
        visitor.visit(tree)
