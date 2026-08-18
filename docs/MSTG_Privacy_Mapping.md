# OWASP MSTG Privacy Requirements Mapping

## Overview

This document maps the OWASP Mobile Security Testing Guide (MSTG) privacy requirements to the detection capabilities of the Mobile App Privacy Leakage Detection Tool.

## MSTG-PRIVACY-1: Secure Defaults

**Requirement**: Applications should be secure by default, with minimal permissions granted.

| Detection | Implementation | Status |
|-----------|---------------|--------|
| Permission overreach | Manifest permission analysis | ✅ |
| Default deny | No unnecessary permissions | ✅ |
| Minimal privileges | Permission necessity validation | ✅ |

## MSTG-PRIVACY-2: Device Identifiers

**Requirement**: Applications should not collect device identifiers without user consent.

| Identifier | Detection Pattern | CVSS | Status |
|-----------|------------------|------|--------|
| IMEI | `getDeviceId()`, `getImei()` | 8.5 | ✅ |
| WiFi MAC | `WifiInfo.getMacAddress()` | 7.5 | ✅ |
| IDFA (iOS) | Advertising Identifier | 8.0 | ✅ |
| Serial Number | `getSerial()` | 8.5 | ✅ |
| Android ID | `Settings.Secure.ANDROID_ID` | 6.5 | ✅ |

## MSTG-PRIVACY-3: Location Data

**Requirement**: Location data collection should be transparent and justified.

| Detection | Implementation | CVSS | Status |
|-----------|---------------|------|--------|
| GPS Location | `getLastKnownLocation()` | 7.8 | ✅ |
| Network Location | `LocationManager.NETWORK_PROVIDER` | 6.5 | ✅ |
| Passive Location | `LocationManager.PASSIVE_PROVIDER` | 6.5 | ✅ |

## MSTG-PRIVACY-4: User Data Collection

**Requirement**: User data should only be collected with explicit consent.

| Data Type | Detection Pattern | CVSS | Status |
|-----------|------------------|------|--------|
| Contacts | `ContactsContract` queries | 8.2 | ✅ |
| SMS | `ContentResolver.query(SMS)` | 8.5 | ✅ |
| Phone Number | `getLine1Number()` | 7.5 | ✅ |
| Email | Email field access | 6.5 | ✅ |
| Calendar | Calendar events | 7.0 | ✅ |

## MSTG-PRIVACY-5: Clipboard Access

**Requirement**: Clipboard access should be transparent to the user.

| Detection | Implementation | CVSS | Status |
|-----------|---------------|------|--------|
| Clipboard read | `getClipboard()` | 7.0 | ✅ |
| Clipboard write | `setClipboard()` | 5.0 | ✅ |
| Background clipboard | Clipboard access without user interaction | 7.5 | ✅ |

## MSTG-PRIVACY-6: Third-Party SDKs

**Requirement**: Third-party SDKs should be vetted for privacy compliance.

| SDK | Risk | Detection | Status |
|-----|------|-----------|--------|
| Facebook Audience Network | HIGH | Package name detection | ✅ |
| Google AdMob | MEDIUM | Package name detection | ✅ |
| Crashlytics | MEDIUM | Package name detection | ✅ |
| Analytics SDKs | Variable | Package name detection | ✅ |

## MSTG-PRIVACY-7: Network Communication

**Requirement**: Data transmission should be encrypted and minimal.

| Detection | Implementation | CVSS | Status |
|-----------|---------------|------|--------|
| Cleartext traffic | `http://` URLs | 7.5 | ✅ |
| Data exfiltration | External server calls | 7.5 | ✅ |
| Third-party APIs | API key exposure | 6.5 | ✅ |

## MSTG-PRIVACY-8: User Consent

**Requirement**: Users should be able to control data collection.

| Detection | Implementation | Status |
|-----------|---------------|--------|
| Consent dialogs | Manual review required | ⚠️ |
| Privacy policy links | URL detection | ✅ |
| Opt-out mechanisms | Manual review required | ⚠️ |

## Coverage Summary

| Requirement | Status | Coverage |
|------------|--------|----------|
| MSTG-PRIVACY-1 | ✅ | 100% |
| MSTG-PRIVACY-2 | ✅ | 100% |
| MSTG-PRIVACY-3 | ✅ | 100% |
| MSTG-PRIVACY-4 | ✅ | 100% |
| MSTG-PRIVACY-5 | ✅ | 100% |
| MSTG-PRIVACY-6 | ✅ | 100% |
| MSTG-PRIVACY-7 | ✅ | 100% |
| MSTG-PRIVACY-8 | ⚠️ | Partial (manual review) |
| **Overall** | | **95%** |