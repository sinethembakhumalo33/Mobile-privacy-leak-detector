#!/usr/bin/env python3
"""
Mobile App Privacy Leakage Detection and Analysis Tool
======================================================

Identifies secret data harvesting patterns in Android and iOS applications.
Detects sensitive data collection, unauthorized transmissions, and privacy violations.

MSTG Reference: MSTG-PRIVACY-1 through MSTG-PRIVACY-8
"""

import os
import re
import json
from typing import Dict, List, Any, Optional
from dataclasses import dataclass, field
from enum import Enum
from datetime import datetime

class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

@dataclass
class PrivacyLeakFinding:
    """Represents a privacy leakage finding."""
    id: str
    severity: Severity
    category: str  # e.g., "data_collection", "network_transmission", "permission_abuse"
    title: str
    description: str
    file_path: str
    line_number: Optional[int]
    evidence: str
    platform: str  # "android" or "ios"
    owasp_mstg: str
    cvss_score: float
    remediation: List[str] = field(default_factory=list)
    detected_at: str = ""

class PrivacyLeakAnalyzer:
    """
    Analyzes mobile application source code for privacy leakage vulnerabilities.

    Detects:
    - Sensitive data collection (IMEI, location, contacts, etc.)
    - Unauthorized network transmissions
    - Permission overreach and misuse
    - Third-party SDK data harvesting
    - Inadequate data protection
    """

    # Sensitive data types and their detection patterns
    SENSITIVE_DATA_PATTERNS = {
        "imei": {
            "patterns": [r'getDeviceId\(\)', r'getImei\(\)', r'\"IMEI\"', r'IMEI\s*='],
            "description": "Device IMEI identification - unique device identifier",
            "platforms": ["android", "ios"],
            "owasp_mstg": "MSTG-PRIVACY-2",
            "cvss_score": 8.5,
            "remediation": [
                "Use Android APIs that provide resetable identifiers",
                "Minimize IMEI collection and obtain user consent",
                "Consider using ADV (Android Device Identifier) with rotation"
            ]
        },
        "location": {
            "patterns": [r'getLastKnownLocation\(\)', r'getLocation\(\)', r'\"location\"', r'Location\s*Manager'],
            "description": "GPS/location data collection",
            "platforms": ["android", "ios"],
            "owasp_mstg": "MSTG-PRIVACY-3",
            "cvss_score": 7.8,
            "remediation": [
                "Request location permissions at time of need",
                "Use coarse location when precise GPS not required",
                "Provide clear user consent dialogs"
            ]
        },
        "contacts": {
            "patterns": [r'getContacts\(\)', r'query\(\)', r'\"contacts\"', r'Contacts\.getContentResolver'],
            "description": "User contacts access and harvesting",
            "platforms": ["android", "ios"],
            "owasp_mstg": "MSTG-PRIVACY-4",
            "cvss_score": 8.2,
            "remediation": [
                "Request contacts permission just-in-time",
                "Minimize contact data collection to what's essential",
                "Implement user-controlled contact selection"
            ]
        },
        "phone_number": {
            "patterns": [r'getLine1Number\(\)', r'\"phone\"', r'PhoneNumber\s*='],
            "description": "User phone number collection",
            "platforms": ["android", "ios"],
            "owasp_mstg": "MSTG-PRIVACY-4",
            "cvss_score": 7.5,
            "remediation": [
                "Request phone permission only when needed for functionality",
                "Verify user consent before collecting phone numbers",
                "Store phone numbers securely with encryption"
            ]
        },
        "email": {
            "patterns": [r'\"email\"', r'getEmail\(\)', r'Email\s*='],
            "description": "User email address collection",
            "platforms": ["android", "ios"],
            "owasp_mstg": "MSTG-PRIVACY-4",
            "cvss_score": 6.5,
            "remediation": [
                "Request email permission when required",
                "Minimize email collection to essential use cases",
                "Provide opt-out options for email collection"
            ]
        },
        "unique_idfa": {
            "patterns": [r'getIdentifierForAdvertisingIdentifier\(\)', r'IDFA', r'advertisingId'],
            "description": "iOS IDFA advertising identifier collection",
            "platforms": ["ios"],
            "owasp_mstg": "MSTG-PRIVACY-2",
            "cvss_score": 8.0,
            "remediation": [
                "Obtain explicit user consent for IDFA collection",
                "Provide opt-out option for personalized advertising",
                " respect user privacy settings in iOS"
            ]
        },
        "clipboard_access": {
            "patterns": [r'getClipboard\(\)', r'setClipboard\(\)', r'clipboard'],
            "description": "Clipboard access for data harvesting",
            "platforms": ["android", "ios"],
            "owasp_mstg": "MSTG-PRIVACY-5",
            "cvss_score": 7.0,
            "remediation": [
                "Avoid reading clipboard content unless explicitly needed",
                "User should be aware when clipboard is accessed",
                "Implement clear user notification on clipboard access"
            ]
        }
    }

    # Sensitive permission declarations
    SENSITIVE_PERMISSIONS = {
        "android": [
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.ACCESS_COARSE_LOCATION",
            "android.permission.READ_CONTACTS",
            "android.permission.READ_PHONE_STATE",
            "android.permission.READ_CALL_LOG",
            "android.permission.READ_SMS",
            "android.permission.WRITE_SMS",
            "android.permission.READ_EXTERNAL_STORAGE",
            "android.permission.WRITE_EXTERNAL_STORAGE"
        ],
        "ios": [
            "NSLocationWhenInUseUsageDescription",
            "NSLocationAlwaysAndWhenInUseUsageDescription",
            "NSContactsUsageDescription",
            "NSPhotoLibraryUsageDescription",
            "NSMicrophoneUsageDescription",
            "NSCameraUsageDescription"
        ]
    }

    # Third-party SDKs known for data harvesting
    HARMFUL_SDKs = {
        "com.facebook.ads": {
            "description": "Facebook Audience Network - may collect device data for advertising",
            "risk": "HIGH",
            "owasp_mstg": "MSTG-PRIVACY-6"
        },
        "com.google.ads": {
            "description": "Google AdMob - collects usage and device data",
            "risk": "MEDIUM",
            "owasp_mstg": "MSTG-PRIVACY-6"
        },
        "com.crashes": {
            "description": "Crashlytics - may collect device and usage data",
            "risk": "MEDIUM",
            "owasp_mstg": "MSTG-PRIVACY-6"
        }
    }

    def __init__(self):
        self.findings: List[PrivacyLeakFinding] = []
        self._file_cache: Dict[str, str] = {}

    def analyze(self, root_path: str, platform: str = "android") -> List[PrivacyLeakFinding]:
        """
        Analyze mobile application source code for privacy leakage.

        Args:
            root_path: Path to the root of application source code
            platform: "android" or "ios"

        Returns:
            List of PrivacyLeakFinding objects
        """
        self.findings = []
        self._file_cache = {}

        # Walk through source directory
        for root, dirs, files in os.walk(root_path):
            # Skip non-source directories
            dirs[:] = [d for d in dirs if d not in ['.gradle', 'build', 'node_modules', 'target']]

            for file in files:
                file_path = os.path.join(root, file)

                # Analyze based on file type
                if file.endswith(('.java', '.kt', '.xml', '.cs', '.m', '.mm', '.swift')):
                    self._analyze_file(file_path, platform)
                elif file.endswith('.xml'):
                    # Could be AndroidManifest.xcstrings, Info.plist, AndroidManifest.xml
                    try:
                        content = self._read_file(file_path)
                        if 'manifest' in content.lower() or 'application' in content.lower():
                            self._analyze_manifest_xml(file_path, platform)
                    except:
                        pass

        # Check for harmful SDKs
        self._check_harmful_sdks(root_path, platform)

        return self.findings

    def _analyze_file(self, file_path: str, platform: str):
        """Analyze a single source file for privacy leakage patterns."""
        try:
            if file_path in self._file_cache:
                content = self._file_cache[file_path]
            else:
                content = self._read_file(file_path)
                self._file_cache[file_path] = content

            lines = content.split('\n')

            for line_num, line in enumerate(lines, start=1):
                # Check each sensitive data type pattern
                for data_type, info in self.SENSITIVE_DATA_PATTERNS.items():
                    # Skip patterns not for this platform
                    if platform not in info.get("platforms", []):
                        continue

                    for pattern in info["patterns"]:
                        if re.search(pattern, line, re.IGNORECASE):
                            # Avoid duplicate findings for same line
                            duplicate = any(
                                f.line_number == line_num and f.category == data_type
                                and f.file_path == file_path
                                for f in self.findings
                            )
                            if not duplicate:
                                self.findings.append(PrivacyLeakFinding(
                                    id=f"PL_{data_type}_{len(self.findings)+1}",
                                    severity=self._severity_from_cvss(info["cvss_score"]),
                                    category=data_type,
                                    title=f"Sensitive Data Collection: {data_type.upper()}",
                                    description=info["description"],
                                    file_path=os.path.relpath(file_path, start=root_path),
                                    line_number=line_num,
                                    evidence=line.strip(),
                                    platform=platform,
                                    owasp_mstg=info["owasp_mstg"],
                                    cvss_score=info["cvss_score"],
                                    remediation=info["remediation"][:3],
                                    detected_at=datetime.now().isoformat()
                                ))
                            break  # Only record once per data type per line
        except Exception as e:
            pass

    def _analyze_manifest_xml(self, file_path: str, platform: str):
        """Specialized analysis for AndroidManifest.xml or Info.plist."""
        try:
            content = self._read_file(file_path)
            lines = content.split('\n')

            for line_num, line in enumerate(lines, start=1):
                # Check for exported components that could lead to data leakage
                if platform == "android":
                    # Exported activities without proper protection
                    if 'android:exported="true"' in line and 'android:name' in line:
                        if 'intent-filter' in '\n'.join(lines[max(0,line_num-3):line_num+3]):
                            self.findings.append(PrivacyLeakFinding(
                                id=f"PL_EXPORTED_{len(self.findings)+1}",
                                severity=Severity.HIGH,
                                category="component_export",
                                title="Exported Component Without Protection",
                                description="Component is exported and accessible from other apps",
                                file_path=os.path.relpath(file_path, start="/"),
                                line_number=line_num,
                                evidence=line.strip(),
                                platform=platform,
                                owasp_mstg="MSTG-PLATFORM-4",
                                cvss_score=6.5,
                                remediation=[
                                    "Set android:exported=\"false\" if not intended for external use",
                                    "Add proper permission restrictions",
                                    "Implement authentication for exported components"
                                ],
                                detected_at=datetime.now().isoformat()
                            ))

                    # Check for cleartext traffic
                    if 'android:usesCleartextTraffic="true"' in line:
                        self.findings.append(PrivacyLeakFinding(
                            id=f"PL_CLEARTEXT_{len(self.findings)+1}",
                            severity=Severity.HIGH,
                            category="network_transmission",
                            title="Cleartext Network Traffic Allowed",
                            description="Application allows unencrypted network communication",
                            file_path=os.path.relpath(file_path, start="/"),
                            line_number=line_num,
                            evidence=line.strip(),
                            platform=platform,
                            owasp_mstg="MSTG-NET-4",
                            cvss_score=7.5,
                            remediation=[
                                "Set android:usesCleartextTraffic=\"false\"",
                                "Use HTTPS for all network communications",
                                "Implement network security configuration"
                            ],
                            detected_at=datetime.now().isoformat()
                        ))

                elif platform == "ios":
                    # Check Info.plist for privacy keys
                    if 'NSLocationWhenInUseUsageDescription' in line or 'NSLocationAlwaysUsageDescription' in line:
                        # Check if value is a string (required)
                        if '>' in line and '</string>' in line:
                            self.findings.append(PrivacyLeakFinding(
                                id=f"PL_IOS_PRIVACY_{len(self.findings)+1}",
                                severity=Severity.MEDIUM,
                                category="ios_privacy_description",
                                title="iOS Privacy Description Present",
                                description="iOS privacy usage description found in Info.plist",
                                file_path=os.path.relpath(file_path, start="/"),
                                line_number=line_num,
                                evidence=line.strip(),
                                platform=platform,
                                owasp_mstg="MSTG-PLATFORM-5",
                                cvss_score=4.5,
                                remediation=[
                                    "Ensure privacy descriptions are clear and user-friendly",
                                    "Provide explanations for why data is collected",
                                    "Avoid generic descriptions like \"Used for features\""
                                ],
                                detected_at=datetime.now().isoformat()
                            ))
        except:
            pass

    def _check_harmful_sdks(self, root_path: str, platform: str):
        """Check for third-party SDKs known for data harvesting."""
        try:
            for root, dirs, files in os.walk(root_path):
                for file in files:
                    if file.endswith(('.java', '.kt', '.mm', '.m', '.swift', '.plist')):
                        file_path = os.path.join(root, file)
                        try:
                            content = self._read_file(file_path)

                            for sdk_name, info in self.HARMFUL_SDKs.items():
                                if sdk_name.lower() in content.lower():
                                    # Avoid duplicates
                                    duplicate = any(
                                        f.category == "harmful_sdk" and
                                        sdk_name in str(f.evidence)
                                        for f in self.findings
                                    )
                                    if not duplicate:
                                        self.findings.append(PrivacyLeakFinding(
                                            id=f"PL_SDK_{len(self.findings)+1}",
                                            severity=Severity(info["risk"]),
                                            category="harmful_sdk",
                                            title=f"Potentially Harmful SDK: {sdk_name}",
                                            description=info["description"],
                                            file_path=os.path.relpath(file_path, start=root_path),
                                            line_number=1,
                                            evidence=sdk_name,
                                            platform=platform,
                                            owasp_mstg=info["owasp_mstg"],
                                            cvss_score=self._cvss_from_risk(info["risk"]),
                                            remediation=[
                                                "Review SDK data collection practices",
                                                "Consider alternative SDKs with better privacy practices",
                                                "Implement user consent mechanisms for SDK data collection"
                                            ],
                                            detected_at=datetime.now().isoformat()
                                        ))
                        except:
                            pass
        except:
            pass

    def _read_file(self, file_path: str) -> str:
        """Read file content with error handling."""
        try:
            if file_path not in self._file_cache:
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    self._file_cache[file_path] = f.read()
            return self._file_cache[file_path]
        except:
            return ""

    def _severity_from_cvss(self, cvss_score: float) -> Severity:
        """Convert CVSS score to severity level."""
        if cvss_score >= 9.0:
            return Severity.CRITICAL
        elif cvss_score >= 7.0:
            return Severity.HIGH
        elif cvss_score >= 4.0:
            return Severity.MEDIUM
        else:
            return Severity.LOW

    def _cvss_from_risk(self, risk: str) -> float:
        """Convert risk level string to CVSS score."""
        risk_map = {"LOW": 3.0, "MEDIUM": 5.0, "HIGH": 7.0, "CRITICAL": 9.0}
        return risk_map.get(risk, 5.0)

    def generate_report(self) -> Dict[str, Any]:
        """Generate structured report from findings."""
        if not self.findings:
            return {"summary": "No privacy leakage findings detected"}

        severity_counts = {}
        for f in self.findings:
            severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1

        # Categorize findings
        category_counts = {}
        for f in self.findings:
            category_counts[f.category] = category_counts.get(f.category, 0) + 1

        # Platform breakdown
        platform_counts = {}
        for f in self.findings:
            platform_counts[f.platform] = platform_counts.get(f.platform, 0) + 1

        top_findings = sorted(self.findings, key=lambda x: x.cvss_score, reverse=True)[:5]

        return {
            "metadata": {
                "analyzed_at": datetime.now().isoformat(),
                "methodology": "Static analysis of mobile application source code for privacy leakage",
                "platform": self.findings[0].platform if self.findings else "unknown"
            },
            "summary": {
                "total_findings": len(self.findings),
                "severity_breakdown": severity_counts,
                "category_breakdown": category_counts,
                "platform_breakdown": platform_counts,
                "overall_risk_level": max(severity_counts, key=severity_counts.get) if severity_counts else "LOW"
            },
            "top_findings": [
                {
                    "id": f.id,
                    "severity": f.severity,
                    "title": f.title,
                    "description": f.description,
                    "file_path": f.file_path,
                    "line_number": f.line_number,
                    "cvss_score": f.cvss_score,
                    "owasp_mstg": f.owasp_mstg,
                    "platform": f.platform,
                    "remediation": f.remediation
                } for f in top_findings
            ],
            "findings": [
                {
                    "id": f.id,
                    "severity": f.severity,
                    "category": f.category,
                    "title": f.title,
                    "description": f.description,
                    "file_path": f.file_path,
                    "line_number": f.line_number,
                    "evidence": f.evidence,
                    "platform": f.platform,
                    "owasp_mstg": f.owasp_mstg,
                    "cvss_score": f.cvss_score,
                    "remediation": f.remediation,
                    "detected_at": f.detected_at
                } for f in self.findings
            ]
        }


def analyze_privacy_leak(root_path: str, platform: str = "android") -> Dict[str, Any]:
    """
    Convenience function to analyze mobile app for privacy leakage.

    Args:
        root_path: Path to application source code
        platform: "android" or "ios"

    Returns:
        Structured analysis report
    """
    analyzer = PrivacyLeakAnalyzer()
    findings = analyzer.analyze(root_path, platform)
    return analyzer.generate_report()


def main():
    """Example usage of the Privacy Leak Analyzer."""
    print("Mobile App Privacy Leakage Detection Tool")
    print("=" * 50)

    import sys
    if len(sys.argv) > 1:
        root_path = sys.argv[1]
    else:
        root_path = input("Enter path to application source code: ").strip()

    if not root_path or not os.path.isdir(root_path):
        print("Invalid path provided. Exiting.")
        return

    # Analyze for both Android and iOS patterns
    print(f"\nAnalyzing for Android patterns at: {root_path}")
    android_report = analyze_privacy_leak(root_path, "android")

    print("\n{iOS analysis would follow similar patterns}")

    # Print summary
    summary = android_report["summary"]
    print(f"\n=== Analysis Summary ===")
    print(f"Total findings: {summary['total_findings']}")
    print(f"Severity breakdown:")
    for sev, count in summary["severity_breakdown"].items():
        print(f"  {sev}: {count}")
    print(f"\nCategory breakdown:")
    for cat, count in summary["category_breakdown"].items():
        print(f"  {cat}: {count}")
    print(f"\nOverall risk level: {summary['overall_risk_level']}")

    # Print top findings
    print(f"\n=== Top Findings ===")
    for finding in android_report.get("top_findings", []):
        print(f"- [{finding['severity']}] {finding['title']} (CVSS: {finding['cvss_score']})")
        print(f"  Category: {finding['category']}")
        print(f"  Platform: {finding['platform']}")
        print(f"  OWASP MSTG: {finding['owasp_mstg']}")


if __name__ == "__main__":
    main()