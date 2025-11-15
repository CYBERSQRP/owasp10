"""OWASP Top 10 Vulnerability Detectors"""
from .base_detector import BaseDetector, Vulnerability
from .a01_broken_access_control import BrokenAccessControlDetector
from .a02_crypto_failures import CryptoFailuresDetector
from .a03_injection import InjectionDetector
from .a04_insecure_design import InsecureDesignDetector
from .a05_security_misconfig import SecurityMisconfigDetector
from .a06_vulnerable_components import VulnerableComponentsDetector
from .a07_auth_failures import AuthFailuresDetector
from .a08_integrity_failures import IntegrityFailuresDetector
from .a09_logging_failures import LoggingFailuresDetector
from .a10_ssrf import SSRFDetector

__all__ = [
    'BaseDetector',
    'Vulnerability',
    'BrokenAccessControlDetector',
    'CryptoFailuresDetector',
    'InjectionDetector',
    'InsecureDesignDetector',
    'SecurityMisconfigDetector',
    'VulnerableComponentsDetector',
    'AuthFailuresDetector',
    'IntegrityFailuresDetector',
    'LoggingFailuresDetector',
    'SSRFDetector',
]
