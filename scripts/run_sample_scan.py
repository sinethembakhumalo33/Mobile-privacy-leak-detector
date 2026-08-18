#!/usr/bin/env python3
"""
Sample scan script for Mobile App Privacy Leak Detection Tool
"""

import sys
import json
from pathlib import Path

# Add scanner to path
sys.path.append(str(Path(__file__).parent.parent / "scanner"))

from privacy_leak_analyzer import PrivacyLeakAnalyzer

def main():
    print("Mobile App Privacy Leak Detection - Sample Scan")
    print("=" * 50)

    analyzer = PrivacyLeakAnalyzer()

    # Scan Android sample
    print("\n[1] Scanning Android Sample Application")
    android_findings = analyzer.analyze(
        "samples/leaky_app",
        platform="android"
    )

    android_report = analyzer.generate_report()

    print(f"Android findings: {android_report['summary']['total_findings']}")
    print(f"Overall risk: {android_report['summary']['overall_risk_level']}")

    # Save Android report
    with open("reports/android_privacy_scan.json", "w") as f:
        json.dump(android_report, f, indent=2)
    print("Android report saved to: reports/android_privacy_scan.json")

    # Scan iOS sample
    print("\n[2] Scanning iOS Sample Application")
    ios_findings = analyzer.analyze(
        "samples/ios_app",
        platform="ios"
    )

    ios_report = analyzer.generate_report()

    print(f"iOS findings: {ios_report['summary']['total_findings']}")
    print(f"Overall risk: {ios_report['summary']['overall_risk_level']}")

    # Save iOS report
    with open("reports/ios_privacy_scan.json", "w") as f:
        json.dump(ios_report, f, indent=2)
    print("iOS report saved to: reports/ios_ios_scan.json")

    # Combined summary
    print("\n[3] Combined Summary")
    total_findings = (
        android_report['summary']['total_findings'] +
        ios_report['summary']['total_findings']
    )

    print(f"Total findings across platforms: {total_findings}")

    # Overall risk (highest severity)
    android_risk = android_report['summary']['overall_risk_level']
    ios_risk = ios_report['summary']['overall_risk_level']
    risk_levels = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    overall_risk = max(android_risk, ios_risk, key=lambda x: risk_levels.index(x))

    print(f"Overall risk level: {overall_risk}")

    print("\nSample scan completed! Check reports/ directory for detailed results.")

if __name__ == "__main__":
    main()