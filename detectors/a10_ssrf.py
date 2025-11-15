"""A10:2021 - Server-Side Request Forgery (SSRF) Detector"""
import ast
import re
from .base_detector import BaseDetector


class SSRFDetector(BaseDetector):
    """Detects Server-Side Request Forgery vulnerabilities"""

    def __init__(self):
        super().__init__("A10:2021", "Server-Side Request Forgery (SSRF)")

    def pattern_analysis(self, file_path: str, content: str, lines: list):
        """Detect SSRF vulnerabilities"""

        for i, line in enumerate(lines, 1):
            # Pattern 1: HTTP requests with user input
            http_funcs = ['requests.get', 'requests.post', 'urllib.request', 'httplib', 'http.client', 'fetch']

            for func in http_funcs:
                if re.search(rf'{func}\s*\(', line):
                    # Check if URL comes from user input
                    if re.search(r'(request\.|params\.|args\.|form\.|json\.|input\(|query\.)', line):
                        self.add_vulnerability(
                            severity="CRITICAL",
                            file_path=file_path,
                            line_number=i,
                            code_snippet=line,
                            description="Potential SSRF - HTTP request with user-controlled URL",
                            recommendation="Validate and whitelist allowed domains/IPs before making requests"
                        )
                        break

            # Pattern 2: URL construction from user input
            if re.search(r'(url|uri|endpoint)\s*=.*(\+|f["\']|\%|format).*request\.', line, re.IGNORECASE):
                self.add_vulnerability(
                    severity="CRITICAL",
                    file_path=file_path,
                    line_number=i,
                    code_snippet=line,
                    description="URL constructed from user input - potential SSRF",
                    recommendation="Use a whitelist of allowed URLs/domains"
                )

            # Pattern 3: File fetching with user input
            if re.search(r'(urlopen|urlretrieve|get|fetch)\s*\(.*request\.', line):
                self.add_vulnerability(
                    severity="CRITICAL",
                    file_path=file_path,
                    line_number=i,
                    code_snippet=line,
                    description="File fetching with user-controlled URL",
                    recommendation="Validate URLs against a whitelist before fetching"
                )

            # Pattern 4: Missing URL validation
            if re.search(r'(requests\.|urllib\.|httplib)', line):
                context_start = max(0, i - 5)
                context_end = min(len(lines), i + 2)
                context = '\n'.join(lines[context_start:context_end])

                if re.search(r'request\.', context):
                    if not re.search(r'(whitelist|allowed|validate.*url|parse.*url)', context, re.IGNORECASE):
                        self.add_vulnerability(
                            severity="HIGH",
                            file_path=file_path,
                            line_number=i,
                            code_snippet=line,
                            description="HTTP request without URL validation",
                            recommendation="Implement URL validation and whitelisting"
                        )

            # Pattern 5: Webhook with user input
            if re.search(r'webhook.*=.*request\.', line, re.IGNORECASE):
                self.add_vulnerability(
                    severity="CRITICAL",
                    file_path=file_path,
                    line_number=i,
                    code_snippet=line,
                    description="Webhook URL from user input - SSRF risk",
                    recommendation="Validate webhook URLs against allowed domains"
                )

            # Pattern 6: DNS rebinding vulnerability
            if re.search(r'requests\.get.*timeout\s*=\s*None', line):
                self.add_vulnerability(
                    severity="MEDIUM",
                    file_path=file_path,
                    line_number=i,
                    code_snippet=line,
                    description="No timeout on HTTP request - vulnerable to DNS rebinding",
                    recommendation="Always set appropriate timeouts on HTTP requests"
                )

            # Pattern 7: Accessing internal resources
            if re.search(r'(localhost|127\.0\.0\.1|0\.0\.0\.0|169\.254|10\.|192\.168|172\.(1[6-9]|2[0-9]|3[01])\.)', line):
                if re.search(r'(requests\.|urllib\.|http)', line):
                    self.add_vulnerability(
                        severity="MEDIUM",
                        file_path=file_path,
                        line_number=i,
                        code_snippet=line,
                        description="HTTP request to internal/private IP address",
                        recommendation="Block requests to private IP ranges and localhost"
                    )

    def ast_analysis(self, file_path: str, tree: ast.AST, lines: list):
        """AST-based SSRF detection"""

        class SSRFVisitor(ast.NodeVisitor):
            def __init__(self, detector, lines):
                self.detector = detector
                self.lines = lines

            def visit_Call(self, node):
                # Check for requests.get/post with dynamic URLs
                if isinstance(node.func, ast.Attribute):
                    if node.func.attr in ['get', 'post', 'put', 'delete', 'request', 'urlopen']:
                        # Check if first argument contains user input patterns
                        if node.args:
                            first_arg = node.args[0]
                            # Check for f-strings, concatenation, or format
                            if isinstance(first_arg, ast.JoinedStr):  # f-string
                                self.detector.add_vulnerability(
                                    severity="HIGH",
                                    file_path=file_path,
                                    line_number=node.lineno,
                                    code_snippet=self.detector.get_line(self.lines, node.lineno - 1),
                                    description="HTTP request with dynamic URL - potential SSRF",
                                    recommendation="Validate and whitelist URLs before making requests"
                                )

                self.generic_visit(node)

        visitor = SSRFVisitor(self, lines)
        visitor.visit(tree)
