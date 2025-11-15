"""A07:2021 - Identification and Authentication Failures Detector"""
import ast
import re
from .base_detector import BaseDetector


class AuthFailuresDetector(BaseDetector):
    """Detects authentication and identification vulnerabilities"""

    def __init__(self):
        super().__init__("A07:2021", "Identification and Authentication Failures")

    def pattern_analysis(self, file_path: str, content: str, lines: list):
        """Detect authentication failures"""

        for i, line in enumerate(lines, 1):
            # Pattern 1: Weak password validation
            if re.search(r'(password|passwd).*len\(.*\)\s*[<>]=?\s*[1-7]\D', line, re.IGNORECASE):
                self.add_vulnerability(
                    severity="HIGH",
                    file_path=file_path,
                    line_number=i,
                    code_snippet=line,
                    description="Weak password policy - minimum length too short",
                    recommendation="Enforce minimum password length of 8+ characters with complexity requirements"
                )

            # Pattern 2: Missing multi-factor authentication
            if re.search(r'def\s+login\s*\(', line):
                context_start = max(0, i - 1)
                context_end = min(len(lines), i + 30)
                context = '\n'.join(lines[context_start:context_end])

                if not re.search(r'(mfa|2fa|two_factor|otp|totp)', context, re.IGNORECASE):
                    self.add_vulnerability(
                        severity="MEDIUM",
                        file_path=file_path,
                        line_number=i,
                        code_snippet=line,
                        description="Login function appears to lack multi-factor authentication",
                        recommendation="Implement MFA for enhanced security"
                    )

            # Pattern 3: Session fixation vulnerability
            if re.search(r'session\[.*\]\s*=.*user', line, re.IGNORECASE):
                context_start = max(0, i - 5)
                context_end = min(len(lines), i + 2)
                context = '\n'.join(lines[context_start:context_end])

                if not re.search(r'session\.(regenerate|new|clear)', context, re.IGNORECASE):
                    self.add_vulnerability(
                        severity="HIGH",
                        file_path=file_path,
                        line_number=i,
                        code_snippet=line,
                        description="Potential session fixation - session not regenerated after login",
                        recommendation="Regenerate session ID after successful authentication"
                    )

            # Pattern 4: Insecure password reset
            if re.search(r'(reset_token|password_reset).*=.*(user_id|email|username)', line, re.IGNORECASE):
                self.add_vulnerability(
                    severity="CRITICAL",
                    file_path=file_path,
                    line_number=i,
                    code_snippet=line,
                    description="Predictable password reset token",
                    recommendation="Use cryptographically secure random tokens for password reset"
                )

            # Pattern 5: Missing account lockout
            if re.search(r'(failed.*attempt|login.*fail)', line, re.IGNORECASE):
                context_start = max(0, i - 5)
                context_end = min(len(lines), i + 15)
                context = '\n'.join(lines[context_start:context_end])

                if not re.search(r'(lock|disable|block|attempt.*count)', context, re.IGNORECASE):
                    self.add_vulnerability(
                        severity="MEDIUM",
                        file_path=file_path,
                        line_number=i,
                        code_snippet=line,
                        description="No account lockout mechanism detected",
                        recommendation="Implement account lockout after multiple failed login attempts"
                    )

            # Pattern 6: Credentials in URL
            if re.search(r'(url|uri|href).*[:?&](password|pwd|pass|token)=', line, re.IGNORECASE):
                self.add_vulnerability(
                    severity="CRITICAL",
                    file_path=file_path,
                    line_number=i,
                    code_snippet=line,
                    description="Credentials passed in URL parameters",
                    recommendation="Never pass credentials in URLs - use POST body or headers"
                )

            # Pattern 7: Weak session timeout
            if re.search(r'(PERMANENT_SESSION_LIFETIME|SESSION_TIMEOUT|session.*timeout).*=.*\d+', line, re.IGNORECASE):
                timeout_match = re.search(r'=\s*(\d+)', line)
                if timeout_match:
                    timeout_value = int(timeout_match.group(1))
                    # Check if timeout is more than 1 hour (3600 seconds or 60 minutes)
                    if timeout_value > 3600 and 'second' in line.lower() or timeout_value > 60 and 'minute' in line.lower():
                        self.add_vulnerability(
                            severity="MEDIUM",
                            file_path=file_path,
                            line_number=i,
                            code_snippet=line,
                            description="Session timeout too long",
                            recommendation="Set appropriate session timeout (e.g., 30 minutes for sensitive apps)"
                        )

    def ast_analysis(self, file_path: str, tree: ast.AST, lines: list):
        """AST-based authentication detection"""

        class AuthVisitor(ast.NodeVisitor):
            def __init__(self, detector, lines):
                self.detector = detector
                self.lines = lines

            def visit_Compare(self, node):
                # Check for direct password comparison (not hashed)
                if isinstance(node.left, ast.Attribute) and 'password' in str(ast.unparse(node.left)).lower():
                    # Check if comparing with plain text
                    for comparator in node.comparators:
                        if isinstance(comparator, ast.Constant) and isinstance(comparator.value, str):
                            self.detector.add_vulnerability(
                                severity="CRITICAL",
                                file_path=file_path,
                                line_number=node.lineno,
                                code_snippet=self.detector.get_line(self.lines, node.lineno - 1),
                                description="Plain text password comparison detected",
                                recommendation="Always hash and compare password hashes, never plain text"
                            )

                self.generic_visit(node)

        visitor = AuthVisitor(self, lines)
        visitor.visit(tree)
