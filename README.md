# Mobile App Privacy Leakage Detection Tool

> **Automated Detection of Secret Data Harvesting in Android and iOS Applications**

This tool provides comprehensive static analysis for detecting privacy leakage vulnerabilities in mobile applications. It identifies unauthorized data collection, network exfiltration points, permission misuse, and third-party SDK tracking patterns.

## Overview

### Problem Addressed

Mobile applications routinely collect sensitive personal data without adequate user awareness or consent. Traditional security reviews often miss privacy leakage because they focus on security vulnerabilities rather than data collection practices. This tool bridges that gap by implementing OWASP Mobile Security Testing Guide (MSTG) privacy requirements (MSTG-PRIVACY-1 through MSTG-PRIVACY-8) into an automated scanning framework.

### Solution

The Mobile App Privacy Leakage Detection Tool performs automated analysis of application source code and decompiled assets to:
- Detect collection of sensitive data types (IMEI, location, contacts, etc.)
- Identify unauthorized network transmissions to external servers
- Flag permission overreach and unnecessary data access
- Detect third-party SDKs with known data harvesting practices
- Generate MSTG-compliant findings with risk scoring

---

## Installation

```bash
# Clone the repository
git clone https://github.com/sinethembakhumalo33/mobile-privacy-leak-detector.git
cd mobile-privacy-leak-detector

# Python 3.9+ required (standard library only - no external dependencies)
python --version
```

---

## Usage

### Command Line Interface

```bash
# Analyze Android app source code
python -m scanner.privacy_leak_analyzer /path/to/decompiled/app --platform android

# Analyze iOS app project
python -m scanner.privacy_leak_analyzer /path/to/ios/project --platform ios
```

### Python API

```python
from scanner.privacy_leak_analyzer import PrivacyLeakAnalyzer, analyze_privacy_leak

# Create analyzer instance
analyzer = PrivacyLeakAnalyzer()

# Analyze Android app
findings = analyzer.analyze(root_path="/path/to/decompiled/apk", platform="android")

# Generate report
report = analyzer.generate_report()

# Or use convenience function
report = analyze_privacy_leak("/path/to/android/app", "android")
```

---

## Detection Capabilities

### Sensitive Data Collection

| Data Type | Detection Pattern | CVSS | MSTG |
|-----------|------------------|------|------|
| Device IMEI | `getDeviceId()`, `getImei()` | 8.5 | MSTG-PRIVACY-2 |
| GPS Location | `getLastKnownLocation()`, `LocationManager` | 7.8 | MSTG-PRIVACY-3 |
| User Contacts | `getContentResolver().query()` (Contacts) | 8.2 | MSTG-PRIVACY-4 |
| Phone Number | `getLine1Number()` | 7.5 | MSTG-PRIVACY-4 |
| Email Address | Email field access | 6.5 | MSTG-PRIVACY-4 |
| WiFi MAC | `WifiInfo.getMacAddress()` | 7.5 | MSTG-PRIVACY-2 |
| Clipboard | `getClipboard()`, `setClipboard()` | 7.0 | MSTG-PRIVACY-5 |
| IDFA (iOS) | Advertising Identifier usage | 8.0 | MSTG-PRIVACY-2 |

### Network Transmission

- Cleartext traffic (`http://` URLs)
- Data exfiltration to cloud endpoints
- Third-party API calls with PII

### Permission Overreach

- ACCESS_FINE_LOCATION without essential need
- READ_CONTACTS for non-social apps
- READ_SMS in non-messaging apps
- READ_PHONE_STATE for identification purposes

### Third-Party SDK Detection

- Facebook Audience Network (data harvesting)
- Google AdMob (usage tracking)
- Crashlytics/Crash Reporting SDKs
- Analytics SDKs with device fingerprinting

---

## Output Formats

### JSON Report Structure

```json
{
  "metadata": {
    "analyzed_at": "2026-08-18T10:30:00",
    "methodology": "Static analysis of mobile application source code",
    "platform": "android"
  },
  "summary": {
    "total_findings": 12,
    "severity_breakdown": {
      "CRITICAL": 3,
      "HIGH": 5,
      "MEDIUM": 3,
      "LOW": 1
    },
    "category_breakdown": {
      "imei": 3,
      "location": 2,
      "contacts": 2,
      "harmful_sdk": 3,
      "clipboard_access": 1,
      "phone_number": 1
    },
    "overall_risk_level": "HIGH"
  },
  "top_findings": [
    {
      "id": "PL_imei_1",
      "severity": "CRITICAL",
      "title": "Sensitive Data Collection: IMEI",
      "description": "Device IMEI identification - unique device identifier",
      "file_path": "src/com/example/app/DataCollector.java:15",
      "line_number": 15,
      "cvss_score": 8.5,
      "owasp_mstg": "MSTG-PRIVACY-2",
      "remediation": [
        "Use Android APIs that provide resetable identifiers",
        "Minimize IMEI collection and obtain user consent"
      ]
    }
  ]
}
```

---

## Sample Data

The `/samples` directory contains test applications demonstrating various privacy leakage patterns:

```
samples/
├── leaky_app/
│   ├── AndroidManifest.xml      # Overly permissive manifest
│   └── DataCollector.java       # Code collecting IMEI, location, contacts
└── ios_app/
    └── Info.plist               # Excessive privacy descriptions
```

Run analysis against sample data:

```bash
python -m scanner.privacy_leak_analyzer samples/leaky_app --platform android
```

---

## CI/CD Integration

Add to your GitHub Actions workflow:

```yaml
name: Privacy Leak Scan
on: [push, pull_request]

jobs:
  privacy-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Decompile APK
        run: apktool d app-release.apk -o decompiled

      - name: Run Privacy Leak Scan
        run: |
          python -m scanner.privacy_leak_analyzer decompiled --platform android
          echo "::set-output name=findings::$(python -c "import json; r=json.load(open('reports/privacy_report.json')); print(r['summary']['total_findings'])")"

      - name: Comment on PR (if findings)
        if: steps.pr.outputs.findings > 0
        uses: actions/github-script@v7
        with:
          script: |
            const findings = '${{ steps.pr.outputs.findings }}';
            github.rest.issues.createComment({
              issue_number: context.issue.number,
              owner: context.repo.owner,
              repo: context.repo.repo,
              body: `⚠️ Privacy Leak Analysis: **${findings} findings** detected. Review the security report.`
            })
```

---

## OWASP MSTG Compliance Mapping

| MSTG Requirement | Coverage |
|-----------------|----------|
| MSTG-PRIVACY-1: Secure Defaults | ✅ Default deny, minimal permissions |
| MSTG-PRIVACY-2: Device Identifiers | ✅ IMEI, IDFA detection |
| MSTG-PRIVACY-3: Location Data | ✅ Location manager pattern detection |
| MSTG-PRIVACY-4: User Data Collection | ✅ Contacts, SMS, phone number |
| MSTG-PRIVACY-5: Clipboard Access | ✅ Clipboard operations |
| MSTG-PRIVACY-6: Third-Party SDKs | ✅ Known harmful SDK patterns |
| MSTG-PRIVACY-7: Network Communication | ✅ Cleartext, exfiltration |
| MSTG-PRIVACY-8: User Consent | ⚠️ Requires manual review |

---

## Project Structure

```
mobile-privacy-leak-detector/
├── scanner/
│   └── privacy_leak_analyzer.py  # Core detection engine
├── samples/                       # Test data
│   ├── leaky_app/
│   └── ios_app/
├── tests/                         # Unit tests
├── docs/                          # Technical documentation
├── reports/                       # Output directory
├── README.md
├── requirements.txt
└── .gitignore
```

---

## Requirements

- Python 3.9 or higher
- No external dependencies (uses standard library only)

---

## Disclaimer

This tool is designed for authorized security assessments only. Before scanning any mobile application:

1. You must have explicit written authorization from the application owner
2. Conduct a Data Protection Impact Assessment (DPIA) if applicable
3. Review local laws and regulations regarding security testing
4. Do not use this tool for malicious purposes

---

## Contributing

This is a portfolio showcase project. Contributions welcome for:

- Additional pattern detections
- Platform-specific analyzers (React Native, Flutter, etc.)
- New report formats
- UI dashboard integration

---

## License

Educational and research purposes only. Not intended for production use without proper authorization.

---

## Author

**Security Researcher** | Mobile Security Analyst | Privacy Automation Engineer

---

## Related Projects

- **Penetration Testing Portfolio** - General mobile security testing framework
- **GDPR/CCPA Compliance Scanner** - Data privacy regulation compliance
- **Android Vulnerability Scanner** - Platform-specific vulnerability detection