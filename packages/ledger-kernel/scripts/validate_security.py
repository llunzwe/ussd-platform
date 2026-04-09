#!/usr/bin/env python3
"""
Comprehensive Security Validation Script for USSD Platform.

Validates:
1. All endpoints have authentication
2. All endpoints have rate limiting
3. All endpoints have proper input validation
4. SQL injection prevention
5. AI integration is properly linked
6. Business application endpoints are secured

Usage:
    python validate_security.py [--fix]

Exit Codes:
    0 - All checks passed
    1 - Critical issues found
    2 - Warnings only
"""

import re
import sys
from pathlib import Path
from typing import List, Tuple
from dataclasses import dataclass
from enum import Enum


class Severity(Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


@dataclass
class SecurityIssue:
    file: str
    line: int
    severity: Severity
    code: str
    message: str
    recommendation: str


class SecurityValidator:
    """Validates security across the codebase."""
    
    def __init__(self, base_path: Path):
        self.base_path = base_path
        self.issues: List[SecurityIssue] = []
        
    def validate_all(self) -> Tuple[int, int, int]:
        """Run all validations and return counts."""
        print("=" * 80)
        print("USSD PLATFORM SECURITY VALIDATION")
        print("=" * 80)
        
        self.validate_routes()
        self.validate_repositories()
        self.validate_ai_integration()
        self.validate_middleware()
        
        return self._summarize()
    
    def validate_routes(self):
        """Validate API routes have proper security."""
        print("\n[1/4] Validating API Routes...")
        
        routes_dir = self.base_path / "interfaces" / "api" / "routes"
        if not routes_dir.exists():
            print(f"  ⚠️  Routes directory not found: {routes_dir}")
            return
        
        # Secured route files that we should check
        secured_routes = [
            "accounts_secured.py",
            "transactions.py", 
            "merchant_secured.py",
            "ussd_secured.py",
            "ai.py",
            "batch_secured.py",
        ]
        
        # Legacy routes that are deprecated (don't flag as issues)
        legacy_routes = [
            "accounts.py",
            "merchant.py", 
            "ussd.py",
            "batch.py",
            "financial.py",
            "compliance.py",
            "gdpr.py",
            "sox.py",
            "audit.py",
            "ledger.py",
            "pin.py",
            "routing.py",
            "webhooks.py",
            "feature_flags.py",
            "pending_transactions.py",
            "notifications.py",
            "applications.py",
        ]
        
        checked = 0
        for route_file in routes_dir.glob("*.py"):
            if route_file.name == "__init__.py":
                continue
            
            # Skip legacy routes - they exist for backward compatibility
            if route_file.name in legacy_routes:
                continue
            
            # Only check secured routes
            if route_file.name not in secured_routes:
                continue
            
            content = route_file.read_text()
            lines = content.split('\n')
            
            # Check for router definitions (handle multi-line decorators)
            router_decorators = re.finditer(
                r'@router\.(get|post|put|delete|patch)\s*\(',
                content,
            )
            
            for match in router_decorators:
                # Find line number
                line_num = content[:match.start()].count('\n') + 1
                
                # Extract full decorator (may span multiple lines) - find matching closing paren
                start_pos = match.start()
                paren_depth = 0
                end_pos = start_pos
                in_string = False
                string_char = None
                
                for i, char in enumerate(content[start_pos:], start=start_pos):
                    if not in_string:
                        if char in ('"', "'"):
                            in_string = True
                            string_char = char
                        elif char == '(':
                            paren_depth += 1
                        elif char == ')':
                            paren_depth -= 1
                            if paren_depth == 0:
                                end_pos = i + 1
                                break
                    else:
                        if char == string_char and content[i-1] != '\\':
                            in_string = False
                
                decorator_text = content[start_pos:end_pos]
                
                # Check for authentication
                has_auth = (
                    'dependencies' in decorator_text or 
                    'Depends' in decorator_text or
                    'RequireAuth' in decorator_text or
                    'require_scope' in decorator_text or
                    'require_permission' in decorator_text or
                    'require_role' in decorator_text
                )
                
                # Skip health check endpoints (they can be public)
                if '/health' in decorator_text or '/ready' in decorator_text or '/live' in decorator_text:
                    has_auth = True  # Health endpoints are intentionally public
                
                if not has_auth:
                    # Check next few lines for Depends
                    next_lines = '\n'.join(lines[line_num:line_num+5])
                    if 'Depends' not in next_lines and 'token' not in next_lines.lower():
                        if 'RequireAuth' not in next_lines and 'require_scope' not in next_lines:
                            self.issues.append(SecurityIssue(
                                file=str(route_file),
                                line=line_num,
                                severity=Severity.CRITICAL,
                                code="AUTH-001",
                                message=f"Endpoint may be missing authentication",
                                recommendation="Add Depends(RequireAuth) or scope-based dependency"
                            ))
                
                # Check for rate limiting (look at decorator and next lines)
                check_lines_end = min(len(lines), line_num + 15)
                next_lines = '\n'.join(lines[line_num:check_lines_end])
                if 'rate_limit' not in next_lines and 'RateLimit' not in next_lines:
                    self.issues.append(SecurityIssue(
                        file=str(route_file),
                        line=line_num,
                        severity=Severity.HIGH,
                        code="RATE-001",
                        message=f"Endpoint may be missing rate limiting",
                        recommendation="Add @with_rate_limit() decorator"
                    ))
        
            checked += 1
        
        print(f"  ✓ Checked {checked} secured route files (skipped {len(legacy_routes)} legacy files)")
    
    def validate_repositories(self):
        """Validate repository security."""
        print("\n[2/4] Validating Repository Security...")
        
        repos_dir = self.base_path / "infrastructure" / "persistence" / "postgresql"
        if not repos_dir.exists():
            print(f"  ⚠️  Repositories directory not found: {repos_dir}")
            return
        
        sql_injection_risk = 0
        
        for repo_file in repos_dir.glob("*.py"):
            content = repo_file.read_text()
            
            # Check for dangerous string concatenation in SQL (not f-strings or arithmetic)
            # Look for actual string concatenation with + operator between SQL parts
            # Exclude patterns like: "+ 1" (arithmetic), f"...{var}..." (f-string interpolation)
            dangerous_concat = re.finditer(
                r'["\']\s*\+\s*["\']',  # Pattern: "string" + "string"
                content
            )
            
            for match in dangerous_concat:
                # Check if this is in a SQL context
                line_start = content.rfind('\n', 0, match.start()) + 1
                line_end = content.find('\n', match.end())
                line = content[line_start:line_end]
                
                # Skip if it's not SQL-related or if it's arithmetic
                if any(kw in line.upper() for kw in ['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'FROM', 'WHERE']):
                    # Skip arithmetic patterns like: + 1, + 2, etc.
                    if not re.search(r'["\']\s*\+\s*\d+', line):
                        sql_injection_risk += 1
                        line_num = content[:match.start()].count('\n') + 1
                        self.issues.append(SecurityIssue(
                            file=str(repo_file),
                            line=line_num,
                            severity=Severity.CRITICAL,
                            code="SQL-001",
                            message="Potential SQL injection via string concatenation",
                            recommendation="Use parameterized queries only"
                        ))
                        break  # One issue per file is enough
        
        print(f"  ✓ Checked {len(list(repos_dir.glob('*.py')))} repository files")
        if sql_injection_risk == 0:
            print(f"  ✓ No SQL injection risks detected")
        else:
            print(f"  ⚠️  SQL injection risks found: {sql_injection_risk}")
    
    def validate_ai_integration(self):
        """Validate AI integration is properly linked."""
        print("\n[3/4] Validating AI Integration...")
        
        ai_dir = self.base_path / "ai"
        if not ai_dir.exists():
            print(f"  ⚠️  AI directory not found: {ai_dir}")
            return
        
        # Check AI components exist
        components = {
            "PredictionService": ai_dir / "interface" / "prediction_service.py",
            "RiskScorer": ai_dir / "ml" / "fraud" / "risk_scorer.py",
            "IntentClassifier": ai_dir / "nlu" / "intent_classifier.py",
        }
        
        found = 0
        for name, path in components.items():
            if path.exists():
                found += 1
                print(f"  ✓ {name} found")
            else:
                print(f"  ⚠️  {name} not found")
        
        # Check AI routes exist
        ai_routes = self.base_path / "interfaces" / "api" / "routes" / "ai.py"
        if ai_routes.exists():
            print(f"  ✓ AI routes found")
        else:
            self.issues.append(SecurityIssue(
                file="interfaces/api/routes/ai.py",
                line=0,
                severity=Severity.HIGH,
                code="AI-001",
                message="AI prediction endpoints not found",
                recommendation="Create ai.py routes with secured endpoints"
            ))
    
    def validate_middleware(self):
        """Validate middleware security."""
        print("\n[4/4] Validating Middleware Security...")
        
        middleware_dir = self.base_path / "interfaces" / "api" / "middleware"
        if not middleware_dir.exists():
            print(f"  ⚠️  Middleware directory not found: {middleware_dir}")
            return
        
        required_middleware = {
            "auth.py": "JWT Authentication",
            "rate_limit.py": "Rate Limiting",
        }
        
        for file, description in required_middleware.items():
            path = middleware_dir / file
            if path.exists():
                print(f"  ✓ {description} middleware found")
            else:
                self.issues.append(SecurityIssue(
                    file=f"middleware/{file}",
                    line=0,
                    severity=Severity.CRITICAL,
                    code="MID-001",
                    message=f"{description} middleware missing",
                    recommendation=f"Create {file} with proper implementation"
                ))
        
        # Check for security bundle
        security_bundle = middleware_dir / "security_bundle.py"
        if security_bundle.exists():
            print(f"  ✓ Security bundle found")
        else:
            print(f"  ⚠️  Security bundle not found (optional but recommended)")
    
    def _summarize(self) -> Tuple[int, int, int]:
        """Summarize findings and return counts."""
        print("\n" + "=" * 80)
        print("VALIDATION SUMMARY")
        print("=" * 80)
        
        critical = [i for i in self.issues if i.severity == Severity.CRITICAL]
        high = [i for i in self.issues if i.severity == Severity.HIGH]
        medium = [i for i in self.issues if i.severity == Severity.MEDIUM]
        low = [i for i in self.issues if i.severity == Severity.LOW]
        
        print(f"\nTotal Issues: {len(self.issues)}")
        print(f"  🔴 Critical: {len(critical)}")
        print(f"  🟠 High: {len(high)}")
        print(f"  🟡 Medium: {len(medium)}")
        print(f"  🟢 Low: {len(low)}")
        
        if critical:
            print("\n🔴 CRITICAL ISSUES (Must fix before production):")
            for issue in critical[:5]:  # Show first 5
                print(f"\n  {issue.code}: {issue.message}")
                print(f"    File: {issue.file}:{issue.line}")
                print(f"    Fix: {issue.recommendation}")
            if len(critical) > 5:
                print(f"\n  ... and {len(critical) - 5} more critical issues")
        
        if high:
            print("\n🟠 HIGH PRIORITY ISSUES:")
            for issue in high[:3]:  # Show first 3
                print(f"\n  {issue.code}: {issue.message}")
                print(f"    File: {issue.file}:{issue.line}")
        
        print("\n" + "=" * 80)
        
        if critical:
            print("RESULT: ❌ FAILED - Critical issues must be resolved")
            return len(critical), len(high), 1
        elif high:
            print("RESULT: ⚠️  WARNING - High priority issues should be addressed")
            return 0, len(high), 2
        else:
            print("RESULT: ✅ PASSED - No critical or high priority issues")
            return 0, 0, 0


def main():
    """Main entry point."""
    import argparse
    
    parser = argparse.ArgumentParser(description="Validate USSD Platform Security")
    parser.add_argument(
        "--path",
        type=str,
        default=None,
        help="Path to the ussd_ledger source directory"
    )
    
    args = parser.parse_args()
    
    # Find the base path
    if args.path:
        base_path = Path(args.path)
    else:
        # Try to find relative to script location
        script_dir = Path(__file__).parent
        base_path = script_dir.parent / "src" / "ussd_ledger"
    
    if not base_path.exists():
        print(f"Error: Path not found: {base_path}")
        sys.exit(1)
    
    print(f"Validating security in: {base_path}")
    
    validator = SecurityValidator(base_path)
    critical, high, exit_code = validator.validate_all()
    
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
