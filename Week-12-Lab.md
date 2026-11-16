# Week 12 Lab - Online Admission System Vulnerability Assessment

**Target:** http://192.168.77.90/
**Scope:** 192.168.77.90 only
**Tools:** Kali, Firefox, Burp Suite Community, sqlmap, gobuster

## Setup

Firefox proxied through Burp (127.0.0.1:8080) so every request could be intercepted, modified and replayed. Burp's HTTP history was used as the evidence log. Two applicant accounts were registered (A and B) so access-control testing only touched my own data.

| Item | Value |
|---|---|
| Applicant A | <!-- id --> |
| Applicant B | <!-- id --> |
| Stack | <!-- headers / cookie --> |

<!-- Screenshot 0: Burp intercepting the target -->

## Application Map

| Endpoint | Method | Access | Purpose | Parameters |
|---|---|---|---|---|
| /index.php | GET/POST | anyone | applicant login | <!-- --> |
| <!-- registration page --> | POST | anyone | applicant registration | <!-- --> |
| /adminlogin.php | POST | anyone | admin login | <!-- --> |
| /documents.php | POST | applicant | document upload | <!-- --> |
| /viewform.php | GET | applicant/admin | view application | <!-- --> |
| /viewdoc.php | GET | applicant/admin | view documents | <!-- --> |
| /admin.php | GET/POST | admin | dashboard | <!-- --> |
| /adminac.php | GET | admin | accept/reject | <!-- --> |
| /studentproof/ | GET | <!-- --> | upload storage | |

<!-- Screenshot 0b: Burp site map -->

## Findings Summary

| # | Finding | Vulnerable input | Payload / action | Effect | OWASP 2021 | CWE |
|---|---|---|---|---|---|---|
| 1 | SQL Injection | adminlogin.php <!-- param -->, viewform.php id | `' OR '1'='1'#`, sqlmap | admin login without password, database dump | A03 | CWE-89 |
| 2 | Unrestricted File Upload / RCE | documents.php <!-- field --> | PHP webshell upload | command execution as <!-- user --> | A04 | CWE-434 |
| 3 | Stored XSS | <!-- page / field --> | `<img src=x onerror=alert(document.domain)>` | JavaScript runs in admin's browser | A03 | CWE-79 |
| 4 | IDOR | viewform.php / viewdoc.php id | changed id to applicant B | read another applicant's data | A01 | CWE-639 |
| 5 | Information Disclosure (backup) | /studentproof/, error messages | unauthenticated browsing | uploaded documents exposed | A05 | CWE-548, CWE-209 |

## Finding 1 - SQL Injection: Admin Authentication Bypass and Database Dump

**Where:** /adminlogin.php <!-- param -->, /viewform.php?id=
**Tools:** Burp Suite, sqlmap
**OWASP:** A03 Injection | **CWE:** CWE-89 | **ATT&CK:** T1190, T1078

### Discovery
<!-- -->

<!-- Screenshot 1a: admin login form / field names -->
<!-- Screenshot 1b: single quote error -->

### Request
```http
<!-- -->
```
<!-- Screenshot 1c: injected request in Burp -->

### Response
```http
<!-- -->
```

### Result
<!-- -->

<!-- Screenshot 1d: admin dashboard -->

### Database Extraction
```bash
<!-- sqlmap commands used -->
```
<!-- Screenshot 1e: sqlmap injection point -->
<!-- Screenshot 1f: sqlmap dump -->

**Other injectable parameters:** <!-- -->

### Root Cause
<!-- -->

### Impact
<!-- -->

### Remediation
Use prepared statements with bound parameters for all queries, hash passwords with password_hash() and check them with password_verify(), return generic error messages, and run the application with a least-privilege database account.

## Finding 2 - Unrestricted File Upload to Remote Code Execution

**Where:** /documents.php <!-- field -->, files stored in /studentproof/
**Tools:** Burp Suite, browser
**OWASP:** A04 Insecure Design | **CWE:** CWE-434 | **ATT&CK:** T1190, T1505.003

### Discovery
<!-- -->

<!-- Screenshot 2a: upload form -->

### Request
```http
<!-- -->
```
<!-- Screenshot 2b: upload request in Burp -->

**Filter observed / bypass:** <!-- -->

### Response
```http
<!-- -->
```
<!-- Screenshot 2c: upload accepted -->

### Result
<!-- -->

<!-- Screenshot 2d: id output -->
<!-- Screenshot 2e: config file contents -->

### Root Cause
<!-- -->

### Impact
<!-- -->

### Remediation
Allow-list file extensions and verify file content server-side, rename uploads with random server-generated names, store uploads outside the web root or disable script execution in the upload directory, and serve files through a script that checks ownership.

## Finding 3 - Stored Cross-Site Scripting

**Where:** <!-- form page / field -->, rendered on <!-- view page -->
**Tools:** Burp Suite, browser
**OWASP:** A03 Injection | **CWE:** CWE-79 | **ATT&CK:** T1059.007, T1539

### Discovery
<!-- -->

<!-- Screenshot 3a: field with test input -->
<!-- Screenshot 3b: unescaped input in page source -->

### Request
```http
<!-- -->
```
<!-- Screenshot 3c: payload in Burp -->

### Response
```http
<!-- -->
```

### Result
<!-- -->

<!-- Screenshot 3d: alert in admin view -->
<!-- Screenshot 3e: document.cookie alert -->

### Root Cause
<!-- -->

### Impact
<!-- -->

### Remediation
Encode all output with htmlspecialchars($value, ENT_QUOTES, 'UTF-8'), set session cookies with HttpOnly, Secure and SameSite, add a Content-Security-Policy header, and validate input against the expected format.

## Finding 4 - IDOR: Accessing Other Applicants' Records

**Where:** /viewform.php?id=, /viewdoc.php?id=
**Tools:** Burp Repeater
**OWASP:** A01 Broken Access Control | **CWE:** CWE-639 | **ATT&CK:** T1190

### Discovery
<!-- -->

<!-- Screenshot 4a: applicant A's record with id visible -->

### Request
```http
<!-- -->
```
<!-- Screenshot 4b: Repeater with id changed -->

### Response
```http
<!-- -->
```

### Result
<!-- -->

<!-- Screenshot 4c: applicant B's record in applicant A's session -->

### Root Cause
<!-- -->

### Impact
<!-- -->

### Remediation
Check ownership on every record lookup using the user ID from the session (for example `WHERE id = ? AND student_id = ?`), and give admin views a separate role-checked path.

## Finding 5 (Backup) - Information Disclosure

**Where:** /studentproof/, error messages, leftover files
**Tools:** browser, gobuster
**OWASP:** A05 Security Misconfiguration | **CWE:** CWE-548, CWE-209, CWE-538 | **ATT&CK:** T1190, T1083

### Discovery
<!-- -->

<!-- Screenshot 5a: /studentproof/ without a session -->
<!-- Screenshot 5b: gobuster output -->

### Result
<!-- -->

<!-- Screenshot 5c: exposed documents -->

### Root Cause
<!-- -->

### Impact
<!-- -->

### Remediation
Disable directory indexing (Options -Indexes), move uploads outside the web root, remove leftover files from the server, and set display_errors = Off.

## Other Checks

| Check | Result |
|---|---|
| Plaintext password storage | <!-- --> |
| CSRF on admin actions | <!-- --> |
| Login rate limiting | <!-- --> |
| Admin pages without authentication | <!-- --> |

## References
- projectworlds Online Admission System (modified for this lab)
- CVE-2025-8471, CVE-2025-8496, CVE-2025-8436, CVE-2025-8338, CVE-2025-8247, CVE-2024-0783
- OWASP Top 10 2021, MITRE CWE, MITRE ATT&CK
