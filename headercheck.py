#!/usr/bin/env python3
"""
headercheck - HTTP Security Header Analyzer
A pure Python CLI tool for analyzing HTTP security headers.
"""

import sys
import json
import argparse
import urllib.request
import urllib.error
from typing import Dict, List, Tuple, Optional
from dataclasses import dataclass, asdict

VERSION = "1.0.0"

@dataclass
class HeaderCheck:
    """Result of a single header check"""
    name: str
    severity: str  # critical, important, info
    present: bool
    value: Optional[str]
    status: str  # pass, fail, warn, info
    message: str
    recommendation: Optional[str]

class SecurityHeaderAnalyzer:
    """Analyzes HTTP security headers"""
    
    HEADERS = {
        # Critical
        'strict-transport-security': {
            'severity': 'critical',
            'check': 'check_hsts',
            'description': 'Force HTTPS connections'
        },
        'content-security-policy': {
            'severity': 'critical',
            'check': 'check_csp',
            'description': 'XSS protection'
        },
        'x-content-type-options': {
            'severity': 'critical',
            'check': 'check_content_type_options',
            'description': 'Prevent MIME sniffing'
        },
        'x-frame-options': {
            'severity': 'critical',
            'check': 'check_frame_options',
            'description': 'Clickjacking protection'
        },
        # Important
        'referrer-policy': {
            'severity': 'important',
            'check': 'check_referrer_policy',
            'description': 'Control referrer info leakage'
        },
        'permissions-policy': {
            'severity': 'important',
            'check': 'check_permissions_policy',
            'description': 'Control browser feature access'
        },
        'x-xss-protection': {
            'severity': 'important',
            'check': 'check_xss_protection',
            'description': 'Legacy XSS filter'
        },
        'cross-origin-opener-policy': {
            'severity': 'important',
            'check': 'check_coop',
            'description': 'Process isolation'
        },
        'cross-origin-resource-policy': {
            'severity': 'important',
            'check': 'check_corp',
            'description': 'Resource isolation'
        },
        'cross-origin-embedder-policy': {
            'severity': 'important',
            'check': 'check_coep',
            'description': 'Embedding policy'
        },
        # Informational
        'server': {
            'severity': 'info',
            'check': 'check_server',
            'description': 'Server identification'
        },
        'x-powered-by': {
            'severity': 'info',
            'check': 'check_powered_by',
            'description': 'Technology disclosure'
        },
        'cache-control': {
            'severity': 'info',
            'check': 'check_cache_control',
            'description': 'Caching policy'
        },
    }
    
    def __init__(self, timeout: int = 10):
        self.timeout = timeout
    
    def fetch_headers(self, url: str) -> Tuple[Dict[str, str], List[str]]:
        """Fetch HTTP headers from URL"""
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        
        redirect_chain = []
        
        class RedirectHandler(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                redirect_chain.append(f"{code} → {newurl}")
                return urllib.request.HTTPRedirectHandler.redirect_request(
                    self, req, fp, code, msg, headers, newurl
                )
        
        opener = urllib.request.build_opener(RedirectHandler)
        req = urllib.request.Request(url, method='HEAD')
        req.add_header('User-Agent', f'headercheck/{VERSION}')
        
        try:
            with opener.open(req, timeout=self.timeout) as response:
                # Convert headers to lowercase keys
                headers = {k.lower(): v for k, v in response.headers.items()}
                return headers, redirect_chain
        except urllib.error.HTTPError as e:
            # Even on HTTP errors, we can still check headers
            headers = {k.lower(): v for k, v in e.headers.items()}
            return headers, redirect_chain
    
    def check_hsts(self, value: Optional[str]) -> HeaderCheck:
        """Check Strict-Transport-Security header"""
        if not value:
            return HeaderCheck(
                name='Strict-Transport-Security',
                severity='critical',
                present=False,
                value=None,
                status='fail',
                message='MISSING',
                recommendation='Add HSTS header: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload'
            )
        
        issues = []
        if 'max-age' not in value.lower():
            issues.append('missing max-age')
        elif 'max-age=0' in value.lower():
            issues.append('max-age is 0')
        if 'includesubdomains' not in value.lower().replace(' ', ''):
            issues.append('missing includeSubDomains')
        
        if issues:
            return HeaderCheck(
                name='Strict-Transport-Security',
                severity='critical',
                present=True,
                value=value,
                status='warn',
                message=f"Present but weak: {', '.join(issues)}",
                recommendation='Strengthen HSTS: add includeSubDomains and increase max-age'
            )
        
        return HeaderCheck(
            name='Strict-Transport-Security',
            severity='critical',
            present=True,
            value=value,
            status='pass',
            message='Configured correctly',
            recommendation=None
        )
    
    def check_csp(self, value: Optional[str]) -> HeaderCheck:
        """Check Content-Security-Policy header"""
        if not value:
            return HeaderCheck(
                name='Content-Security-Policy',
                severity='critical',
                present=False,
                value=None,
                status='fail',
                message='MISSING',
                recommendation="Add CSP to prevent XSS attacks. Start with: default-src 'self'"
            )
        
        issues = []
        value_lower = value.lower()
        if "'unsafe-inline'" in value_lower:
            issues.append("uses 'unsafe-inline'")
        if "'unsafe-eval'" in value_lower:
            issues.append("uses 'unsafe-eval'")
        
        if issues:
            return HeaderCheck(
                name='Content-Security-Policy',
                severity='critical',
                present=True,
                value=value,
                status='warn',
                message=f"Present but {', '.join(issues)}",
                recommendation="Remove 'unsafe-inline' and 'unsafe-eval' for better security"
            )
        
        return HeaderCheck(
            name='Content-Security-Policy',
            severity='critical',
            present=True,
            value=value,
            status='pass',
            message='Configured',
            recommendation=None
        )
    
    def check_content_type_options(self, value: Optional[str]) -> HeaderCheck:
        """Check X-Content-Type-Options header"""
        if not value:
            return HeaderCheck(
                name='X-Content-Type-Options',
                severity='critical',
                present=False,
                value=None,
                status='fail',
                message='MISSING',
                recommendation='Add X-Content-Type-Options: nosniff'
            )
        
        if value.lower() == 'nosniff':
            return HeaderCheck(
                name='X-Content-Type-Options',
                severity='critical',
                present=True,
                value=value,
                status='pass',
                message='Configured correctly',
                recommendation=None
            )
        
        return HeaderCheck(
            name='X-Content-Type-Options',
            severity='critical',
            present=True,
            value=value,
            status='warn',
            message=f'Unexpected value: {value}',
            recommendation='Set to "nosniff"'
        )
    
    def check_frame_options(self, value: Optional[str]) -> HeaderCheck:
        """Check X-Frame-Options header"""
        if not value:
            return HeaderCheck(
                name='X-Frame-Options',
                severity='critical',
                present=False,
                value=None,
                status='fail',
                message='MISSING',
                recommendation='Add X-Frame-Options: DENY or SAMEORIGIN'
            )
        
        value_upper = value.upper()
        if value_upper in ('DENY', 'SAMEORIGIN'):
            return HeaderCheck(
                name='X-Frame-Options',
                severity='critical',
                present=True,
                value=value,
                status='pass',
                message='Configured correctly',
                recommendation=None
            )
        
        return HeaderCheck(
            name='X-Frame-Options',
            severity='critical',
            present=True,
            value=value,
            status='warn',
            message=f'Unexpected value: {value}',
            recommendation='Set to DENY or SAMEORIGIN'
        )
    
    def check_referrer_policy(self, value: Optional[str]) -> HeaderCheck:
        """Check Referrer-Policy header"""
        if not value:
            return HeaderCheck(
                name='Referrer-Policy',
                severity='important',
                present=False,
                value=None,
                status='warn',
                message='MISSING',
                recommendation='Add Referrer-Policy: strict-origin-when-cross-origin'
            )
        
        return HeaderCheck(
            name='Referrer-Policy',
            severity='important',
            present=True,
            value=value,
            status='pass',
            message='Present',
            recommendation=None
        )
    
    def check_permissions_policy(self, value: Optional[str]) -> HeaderCheck:
        """Check Permissions-Policy header"""
        if not value:
            return HeaderCheck(
                name='Permissions-Policy',
                severity='important',
                present=False,
                value=None,
                status='warn',
                message='MISSING',
                recommendation='Restrict browser features: Permissions-Policy: camera=(), microphone=(), geolocation=()'
            )
        
        return HeaderCheck(
            name='Permissions-Policy',
            severity='important',
            present=True,
            value=value,
            status='pass',
            message='Present',
            recommendation=None
        )
    
    def check_xss_protection(self, value: Optional[str]) -> HeaderCheck:
        """Check X-XSS-Protection header"""
        if not value:
            return HeaderCheck(
                name='X-XSS-Protection',
                severity='important',
                present=False,
                value=None,
                status='warn',
                message='MISSING',
                recommendation='Add X-XSS-Protection: 1; mode=block (legacy browsers)'
            )
        
        return HeaderCheck(
            name='X-XSS-Protection',
            severity='important',
            present=True,
            value=value,
            status='pass',
            message='Present',
            recommendation=None
        )
    
    def check_coop(self, value: Optional[str]) -> HeaderCheck:
        """Check Cross-Origin-Opener-Policy header"""
        if not value:
            return HeaderCheck(
                name='Cross-Origin-Opener-Policy',
                severity='important',
                present=False,
                value=None,
                status='warn',
                message='MISSING',
                recommendation='Add Cross-Origin-Opener-Policy: same-origin'
            )
        
        return HeaderCheck(
            name='Cross-Origin-Opener-Policy',
            severity='important',
            present=True,
            value=value,
            status='pass',
            message='Present',
            recommendation=None
        )
    
    def check_corp(self, value: Optional[str]) -> HeaderCheck:
        """Check Cross-Origin-Resource-Policy header"""
        if not value:
            return HeaderCheck(
                name='Cross-Origin-Resource-Policy',
                severity='important',
                present=False,
                value=None,
                status='warn',
                message='MISSING',
                recommendation='Add Cross-Origin-Resource-Policy: same-origin'
            )
        
        return HeaderCheck(
            name='Cross-Origin-Resource-Policy',
            severity='important',
            present=True,
            value=value,
            status='pass',
            message='Present',
            recommendation=None
        )
    
    def check_coep(self, value: Optional[str]) -> HeaderCheck:
        """Check Cross-Origin-Embedder-Policy header"""
        if not value:
            return HeaderCheck(
                name='Cross-Origin-Embedder-Policy',
                severity='important',
                present=False,
                value=None,
                status='warn',
                message='MISSING',
                recommendation='Add Cross-Origin-Embedder-Policy: require-corp'
            )
        
        return HeaderCheck(
            name='Cross-Origin-Embedder-Policy',
            severity='important',
            present=True,
            value=value,
            status='pass',
            message='Present',
            recommendation=None
        )
    
    def check_server(self, value: Optional[str]) -> HeaderCheck:
        """Check Server header"""
        if not value:
            return HeaderCheck(
                name='Server',
                severity='info',
                present=False,
                value=None,
                status='info',
                message='Not present (good)',
                recommendation=None
            )
        
        # Check if version info is present
        if any(char.isdigit() for char in value):
            return HeaderCheck(
                name='Server',
                severity='info',
                present=True,
                value=value,
                status='info',
                message='Version info disclosed',
                recommendation='Consider removing version info to reduce attack surface'
            )
        
        return HeaderCheck(
            name='Server',
            severity='info',
            present=True,
            value=value,
            status='info',
            message='Present without version',
            recommendation=None
        )
    
    def check_powered_by(self, value: Optional[str]) -> HeaderCheck:
        """Check X-Powered-By header"""
        if not value:
            return HeaderCheck(
                name='X-Powered-By',
                severity='info',
                present=False,
                value=None,
                status='info',
                message='Not present (good)',
                recommendation=None
            )
        
        return HeaderCheck(
            name='X-Powered-By',
            severity='info',
            present=True,
            value=value,
            status='info',
            message='Technology disclosed',
            recommendation='Consider removing this header to reduce info leakage'
        )
    
    def check_cache_control(self, value: Optional[str]) -> HeaderCheck:
        """Check Cache-Control header"""
        if not value:
            return HeaderCheck(
                name='Cache-Control',
                severity='info',
                present=False,
                value=None,
                status='info',
                message='Not set',
                recommendation='Consider setting Cache-Control for sensitive pages: no-store, no-cache'
            )
        
        return HeaderCheck(
            name='Cache-Control',
            severity='info',
            present=True,
            value=value,
            status='info',
            message='Present',
            recommendation=None
        )
    
    def analyze(self, url: str) -> Tuple[List[HeaderCheck], List[str]]:
        """Analyze all security headers for a URL"""
        headers, redirects = self.fetch_headers(url)
        results = []
        
        for header_name, config in self.HEADERS.items():
            check_method = getattr(self, config['check'])
            value = headers.get(header_name)
            result = check_method(value)
            results.append(result)
        
        return results, redirects
    
    def calculate_grade(self, results: List[HeaderCheck]) -> str:
        """Calculate overall security grade"""
        critical_count = sum(1 for r in results if r.severity == 'critical')
        critical_pass = sum(1 for r in results if r.severity == 'critical' and r.status == 'pass')
        critical_fail = sum(1 for r in results if r.severity == 'critical' and r.status == 'fail')
        
        important_count = sum(1 for r in results if r.severity == 'important')
        important_pass = sum(1 for r in results if r.severity == 'important' and r.status == 'pass')
        
        # Grading logic
        if critical_fail == 0:
            if critical_pass == critical_count and important_pass == important_count:
                return 'A+'
            elif critical_pass == critical_count and important_pass >= important_count * 0.7:
                return 'A'
            else:
                return 'B'
        elif critical_fail <= 1:
            return 'C'
        elif critical_fail <= 2:
            return 'D'
        else:
            return 'F'


def format_text_output(url: str, results: List[HeaderCheck], redirects: List[str], grade: str, verbose: bool = False) -> str:
    """Format results as human-readable text"""
    output = []
    output.append(f"headercheck v{VERSION} — HTTP Security Header Analyzer\n")
    
    if redirects:
        output.append("Redirects:")
        for redirect in redirects:
            output.append(f"  {redirect}")
        output.append("")
    
    output.append(f"Target: {url}")
    output.append(f"Grade: {grade}\n")
    
    # Group by status
    status_symbols = {
        'pass': '✅',
        'fail': '❌',
        'warn': '⚠️ ',
        'info': 'ℹ️ '
    }
    
    for result in results:
        symbol = status_symbols.get(result.status, '•')
        if result.present and result.value:
            line = f"{symbol} {result.name}: {result.value}"
        else:
            line = f"{symbol} {result.name}: {result.message}"
        output.append(line)
        
        if result.recommendation and (verbose or result.status in ('fail', 'warn')):
            output.append(f"   → {result.recommendation}")
    
    # Summary
    passed = sum(1 for r in results if r.status == 'pass')
    failed = sum(1 for r in results if r.status == 'fail')
    warned = sum(1 for r in results if r.status == 'warn')
    info = sum(1 for r in results if r.status == 'info')
    
    output.append(f"\nSummary: {passed} passed, {failed} failed, {warned} warnings, {info} info")
    
    return '\n'.join(output)


def format_json_output(url: str, results: List[HeaderCheck], redirects: List[str], grade: str) -> str:
    """Format results as JSON"""
    data = {
        'version': VERSION,
        'url': url,
        'grade': grade,
        'redirects': redirects,
        'checks': [asdict(r) for r in results],
        'summary': {
            'passed': sum(1 for r in results if r.status == 'pass'),
            'failed': sum(1 for r in results if r.status == 'fail'),
            'warnings': sum(1 for r in results if r.status == 'warn'),
            'info': sum(1 for r in results if r.status == 'info')
        }
    }
    return json.dumps(data, indent=2)


def list_headers():
    """List all checked headers"""
    print(f"headercheck v{VERSION} — Checked Security Headers\n")
    
    print("Critical Headers (missing = major security risk):")
    for name, config in SecurityHeaderAnalyzer.HEADERS.items():
        if config['severity'] == 'critical':
            print(f"  • {name}: {config['description']}")
    
    print("\nImportant Headers (recommended):")
    for name, config in SecurityHeaderAnalyzer.HEADERS.items():
        if config['severity'] == 'important':
            print(f"  • {name}: {config['description']}")
    
    print("\nInformational Headers:")
    for name, config in SecurityHeaderAnalyzer.HEADERS.items():
        if config['severity'] == 'info':
            print(f"  • {name}: {config['description']}")


def grade_to_score(grade: str) -> int:
    """Convert letter grade to numeric score for comparison"""
    scores = {'A+': 6, 'A': 5, 'B': 4, 'C': 3, 'D': 2, 'F': 1}
    return scores.get(grade, 0)


def main():
    parser = argparse.ArgumentParser(
        description='Analyze HTTP security headers',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  headercheck https://example.com
  headercheck example.com --verbose
  headercheck example.com --json
  headercheck example.com --check B
  headercheck --list
        """
    )
    
    parser.add_argument('url', nargs='?', help='URL to analyze')
    parser.add_argument('--json', action='store_true', help='Output as JSON')
    parser.add_argument('--verbose', '-v', action='store_true', help='Show detailed recommendations')
    parser.add_argument('--check', nargs='?', const='B', metavar='GRADE',
                       help='CI mode: exit 1 if grade below threshold (default: B)')
    parser.add_argument('--list', action='store_true', help='List all checked headers')
    parser.add_argument('--version', action='version', version=f'headercheck {VERSION}')
    parser.add_argument('--timeout', type=int, default=10, help='Request timeout in seconds (default: 10)')
    
    args = parser.parse_args()
    
    if args.list:
        list_headers()
        return 0
    
    if not args.url:
        parser.print_help()
        return 1
    
    try:
        analyzer = SecurityHeaderAnalyzer(timeout=args.timeout)
        results, redirects = analyzer.analyze(args.url)
        grade = analyzer.calculate_grade(results)
        
        if args.json:
            print(format_json_output(args.url, results, redirects, grade))
        else:
            print(format_text_output(args.url, results, redirects, grade, args.verbose))
        
        # CI mode
        if args.check:
            threshold = args.check.upper()
            if grade_to_score(grade) < grade_to_score(threshold):
                return 1
        
        return 0
    
    except urllib.error.URLError as e:
        print(f"Error fetching {args.url}: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nInterrupted", file=sys.stderr)
        return 130
    except Exception as e:
        print(f"Unexpected error: {e}", file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
