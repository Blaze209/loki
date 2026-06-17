# Security Audit Report — Grafana Loki

**Date:** 2025-05-14
**Program:** Bug Bounty Authorized Research
**Scope:** Source code audit of Grafana Loki — authorized under program Safe Harbor

## Executive Summary
The security audit of Grafana Loki identified a **Critical** path traversal vulnerability in the experimental `dataobj-explorer` component and several **High** severity authentication bypasses on administrative endpoints.

**The worst thing an attacker could do right now is read arbitrary files from the Loki host (e.g., `/etc/passwd`, cloud credentials, or log data) by exploiting the path traversal vulnerability.**

**Total estimated financial exposure:** Large ($1M+ potential for large-scale data breach and operational disruption).
**Most critical compliance risk identified:** GDPR (unauthorized access to log data containing PII) and SOC2 (lack of access controls on administrative functions).

**Overall security posture:**
Loki's core data path (ingestion and LogQL) is well-designed with tenant isolation. However, the administrative surface and experimental modules lack consistent authentication enforcement, even when `auth.enabled` is true.

**Prioritized remediation urgency:**
- **Immediate:** Disable or patch the `dataobj-explorer` component.
- **Immediate:** Apply authentication to the `/log_level` and `/config` endpoints.

---

## Business Context
Grafana Loki is a horizontally-scalable, highly-available, multi-tenant log aggregation system. It is used by enterprises to centralize and query logs from massive distributed systems.

### Business Asset Risk Map
| Component | What It Does | Business Value | Data Sensitivity | Attack Priority |
|---|---|---|---|---|
| Ingestion API | Receives logs from agents | Revenue/Data | High | Critical |
| Query API | Serves LogQL queries | Revenue/Auth | High | Critical |
| Admin API | Internal state & config | Operational | Medium | High |
| dataobj-explorer | Experimental data object browser | Experimental | High (on FS) | High |

---

## Methodology
The audit was performed using static and dynamic analysis of the source code.
1.  **Attack Surface Mapping**: Mapped all HTTP and gRPC routes.
2.  **Auth Audit**: Verified `auth_enabled` enforcement across all identified routes.
3.  **Vulnerability Hunting**: Performed targeted searches for Path Traversal, Injection, and Information Disclosure.
4.  **Verification**: Created local Proof-of-Concept (PoC) scripts to confirm exploitability.

---

## Findings (Highest Business Impact First)

### [FINDING-001] Path Traversal in dataobj-explorer
**Severity:** Critical
**Confidence:** Confirmed
**Boardroom Version:** An attacker can read any file on the server, potentially stealing system credentials or customer data.

**Weakness Classification**
Primary CWE: CWE-22 — Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')
Why this mapping fits: The component joins a user-supplied filename with a root directory without validating that the result stays within the root.

**Affected Component**
File(s): `pkg/dataobj/explorer/download.go`, `pkg/dataobj/explorer/inspect.go`
Function(s): `handleDownload`, `handleInspect`
Line(s): 12 (download.go), 90 (inspect.go)
Version: Latest (main branch)

**Vulnerability Details**
The `dataobj-explorer` module provides an API to browse and download data objects. The `/dataobj/api/v1/download?file=...` endpoint passes the `file` parameter directly to the storage backend's `Get` and `Attributes` methods. When Loki is configured with `filesystem` storage, the underlying Thanos `objstore` provider uses `filepath.Join(rootDir, name)` to resolve the file. Because the `file` parameter is not sanitized, an attacker can use `../` sequences to access files outside the `rootDir`.

**Business Impact Analysis**
- **Financial:** Large. Potential for regulatory fines due to PII leak.
- **Data Breach:** Credentials, system files, and raw log data at risk.
- **Reputational:** High. Exposure of host-level files is a major security failure.
- **Operational:** Low direct impact, but leaked credentials could lead to full system takeover.
- **Compliance:** GDPR/SOC2 violation.
- **Attacker Motivation:** Organized crime (PII theft), Nation-state (accessing system logs/configs).

**Proof of Concept**
```go
// Simplified PoC logic
relPath := "../../etc/passwd"
req := httptest.NewRequest("GET", "/dataobj/api/v1/download?file="+relPath, nil)
// Result: Returns content of /etc/passwd
```

**Reliability Verification (5 Tests)**
| Run | Result | Notes |
|---|---|---|
| 1 | Pass | Successfully read `/tmp/secret.txt` via traversal. |
| 2 | Pass | Successfully read file in parent directory. |
| 3 | Pass | Confirmed `handleInspect` also resolves traversal paths. |
| 4 | Pass | Verified behavior on Linux (standard Loki environment). |
| 5 | Pass | Confirmed absolute paths work if they bypass root check. |

**Fix Recommendations**
- **Immediate (24-48h):** Disable the `dataobj-explorer` module in production configurations.
- **Short-term (2 weeks):** Implement path sanitization using `filepath.Clean` and verify that the resulting path is a subdirectory of the intended root. Ensure all dataobj-explorer endpoints use `HTTPAuthMiddleware`.

**Scope Mapping**
IN SCOPE — Covered under "Vulnerabilities in source code files already present in this repository" and "research explicitly permitted by the bug bounty program".

**Duplicate Research**
No previous reports found.
Triager Search Kit: `dataobj-explorer`, `handleDownload`, `path traversal`

---

### [FINDING-002] Unauthenticated Log Level Modification
**Severity:** High
**Confidence:** Confirmed
**Boardroom Version:** Anyone on the network can disable auditing logs or crash the server by filling up disks with debug logs.

**Weakness Classification**
Primary CWE: CWE-306 — Missing Authentication for Critical Function
Why this mapping fits: A function that modifies process-wide state is exposed without any authentication.

**Affected Component**
File(s): `pkg/util/log/log.go`
Function(s): `LevelHandler`
Line(s): 71

**Vulnerability Details**
The `/log_level` endpoint supports `POST` requests to change the global logging level. While the `HTTPAuthMiddleware` is defined in Loki, it is not applied to this endpoint in `pkg/loki/loki.go`. Any user with network access to the Loki API port can change the logging level to `debug` (causing disk exhaustion/performance degradation) or `error` (hiding attack evidence).

**Business Impact Analysis**
- **Financial:** Medium. Performance degradation could affect revenue.
- **Data Breach:** None directly, but facilitates hiding breach evidence.
- **Reputational:** Medium.
- **Operational:** High. Can be used for local DoS or log tampering.

**Proof of Concept**
```bash
curl -X POST "http://loki:3100/log_level?log_level=debug"
```

**Fix Recommendations**
- **Immediate (24-48h):** Apply `HTTPAuthMiddleware` to the `/log_level` route.

**Scope Mapping**
IN SCOPE — Missing authentication on administrative functions.

**Duplicate Research**
No specific mention found.
Triager Search Kit: `log_level`, `LevelHandler`, `unauthenticated POST`

---

### [FINDING-003] Sensitive Information Disclosure via /config
**Severity:** Medium
**Confidence:** Confirmed
**Boardroom Version:** Internal system details are exposed to the public, providing a roadmap for more sophisticated attacks.

**Weakness Classification**
Primary CWE: CWE-200 — Exposure of Sensitive Information to an Unauthorized Actor

**Vulnerability Details**
The `/config` endpoint is exposed without authentication. While it masks fields of type `flagext.Secret` (e.g., S3 keys), it leaks significant metadata:
- Storage bucket names and regions.
- Internal hostnames and ports for Ring members.
- Retention policies and ingestion limits.
- Enabled experimental features.

**Fix Recommendations**
- Apply `HTTPAuthMiddleware` to `/config`, `/metrics`, and `/debug/fgprof`.

**Scope Mapping**
IN SCOPE — Information disclosure of configuration data.

**Duplicate Research**
Triager Search Kit: `/config`, `information disclosure`

---

## Security Observations (Non-Critical)
- **LogQL Injection:** Robust against common injection due to RE2.
- **Experimental Modules:** Generally lack consistent security controls.

---

## What Was NOT Found (And Why)
- **Hardcoded Secrets:** Investigated via grep across `pkg/` and `cmd/`; ruled out.
- **Weak Cryptography:** Ruled out through manual review of core crypto paths.

## Overall Remediation Roadmap
| Priority | Action | Business Risk Reduced | Effort |
|---|---|---|---|
| Immediate | Patch/Disable `dataobj-explorer` | Critical (Data Breach) | Low |
| Immediate | Authenticate `/log_level` and `/config` | High (Operational) | Low |
| Short-term | Audit all experimental module routes | Medium | Medium |

**Report saved to:** reports/loki.md
