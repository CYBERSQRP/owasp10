"""A05:2021 - Security Misconfiguration Detector"""
import ast
import re
from .base_detector import BaseDetector


class SecurityMisconfigDetector(BaseDetector):
    """Detects security misconfigurations"""

    def __init__(self):
        super().__init__("A05:2021", "Security Misconfiguration")

    def pattern_analysis(self, file_path: str, content: str, lines: list):
        """Detect security misconfigurations"""

        for i, line in enumerate(lines, 1):
            # Pattern 1: Debug mode enabled
            if re.search(r'(DEBUG|debug)\s*=\s*True', line):
                self.add_vulnerability(
                    severity="HIGH",
                    file_path=file_path,
                    line_number=i,
                    code_snippet=line,
                    description="Debug mode enabled in production",
                    recommendation="Disable debug mode in production environments"
                )

            # Pattern 2: Excessive error details
            if re.search(r'app\.config\[["\']PROPAGATE_EXCEPTIONS["\']\]\s*=\s*True', line):
                self.add_vulnerability(
                    severity="MEDIUM",
                    file_path=file_path,
                    line_number=i,
                    code_snippet=line,
                    description="Exception propagation enabled - may leak sensitive information",
                    recommendation="Disable exception propagation in production"
                )

            # Pattern 3: Insecure CORS configuration
            if re.search(r'(Access-Control-Allow-Origin|CORS).*[\*]', line):
                self.add_vulnerability(
                    severity="MEDIUM",
                    file_path=file_path,
                    line_number=i,
                    code_snippet=line,
                    description="Overly permissive CORS configuration",
                    recommendation="Restrict CORS to specific trusted origins"
                )

            # Pattern 4: Missing security headers
            if re.search(r'@app\.route|def.*\(.*request', line):
                context_start = max(0, i - 2)
                context_end = min(len(lines), i + 30)
                context = '\n'.join(lines[context_start:context_end])

                security_headers = [
                    'X-Frame-Options',
                    'X-Content-Type-Options',
                    'Content-Security-Policy',
                    'Strict-Transport-Security'
                ]

                missing_headers = []
                for header in security_headers:
                    if header not in context:
                        missing_headers.append(header)

                if len(missing_headers) >= 3:
                    self.add_vulnerability(
                        severity="MEDIUM",
                        file_path=file_path,
                        line_number=i,
                        code_snippet=line,
                        description="Missing security headers",
                        recommendation=f"Add security headers: {', '.join(security_headers)}"
                    )

            # Pattern 5: Insecure session configuration
            if re.search(r'SESSION_COOKIE_SECURE\s*=\s*False', line):
                self.add_vulnerability(
                    severity="HIGH",
                    file_path=file_path,
                    line_number=i,
                    code_snippet=line,
                    description="Session cookie not marked as secure",
                    recommendation="Set SESSION_COOKIE_SECURE = True to prevent cookie theft"
                )

            if re.search(r'SESSION_COOKIE_HTTPONLY\s*=\s*False', line):
                self.add_vulnerability(
                    severity="HIGH",
                    file_path=file_path,
                    line_number=i,
                    code_snippet=line,
                    description="Session cookie not marked as HttpOnly",
                    recommendation="Set SESSION_COOKIE_HTTPONLY = True to prevent XSS attacks"
                )

            # Pattern 6: Weak secret key
            if re.search(r'SECRET_KEY\s*=\s*["\'][^"\']{1,15}["\']', line):
                self.add_vulnerability(
                    severity="CRITICAL",
                    file_path=file_path,
                    line_number=i,
                    code_snippet=line,
                    description="Weak or hardcoded secret key",
                    recommendation="Use a strong, randomly generated secret key from environment variables"
                )

            # Pattern 7: Default credentials
            if re.search(r'(username|user|login)\s*=\s*["\']admin["\']', line, re.IGNORECASE):
                if re.search(r'password', '\n'.join(lines[max(0, i-2):min(len(lines), i+2)]), re.IGNORECASE):
                    self.add_vulnerability(
                        severity="CRITICAL",
                        file_path=file_path,
                        line_number=i,
                        code_snippet=line,
                        description="Default credentials detected",
                        recommendation="Remove default credentials and enforce strong password policies"
                    )

    def ast_analysis(self, file_path: str, tree: ast.AST, lines: list):
        """AST-based misconfiguration detection"""
        pass  # Most misconfigurations are better caught by pattern analysis
