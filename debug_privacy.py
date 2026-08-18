#!/usr/bin/env python3
"""Debug script to test Privacy Leak Analyzer"""

import sys
import os
sys.path.insert(0, '/Users/apple/mobile-privacy-leak-detector/scanner')

from privacy_leak_analyzer import PrivacyLeakAnalyzer

# Test with the sample Android app
print("=== Testing Android Privacy Leak Analyzer ===")

analyzer = PrivacyLeakAnalyzer()
root_path = '/Users/apple/mobile-privacy-leak-detector/samples/leaky_app'
findings = analyzer.analyze(root_path, "android")

print(f"Found {len(findings)} privacy leak findings")
for f in findings:
    print(f"  ID: {f.id}")
    print(f"  Severity: {f.severity}")
    print(f"  Category: {f.category}")
    print(f"  Title: {f.title}")
    print(f"  File: {f.file_path}:{f.line_number}")
    print(f"  Evidence: {f.evidence[:100]}...")
    print(f"  CVSS Score: {f.cvss_score}")
    print(f"  OWASP MSTG: {f.owasp_mstg}")
    print()

# Generate report
report = analyzer.generate_report()
print("=== Generated Report ===")
print(f"Total findings: {report['summary']['total_findings']}")
print("Severity breakdown:", report['summary']['severity_breakdown'])
print("Category breakdown:", report['summary']['category_breakdown'])

print("\n=== Top Findings ===")
for f in report.get('top_findings', [])[:3]:
    print(f"[{f['severity']}] {f['title']} (CVSS: {f['cvss_score']})")
    print(f"  File: {f['file_path']}:{f['line_number']}")
    print(f"  Evidence: {f['evidence']}")
    print()