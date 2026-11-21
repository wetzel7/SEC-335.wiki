# Week 12 Lab - Online Admission System Vulnerability Assessment

**Target:** http://192.168.77.90/ (Online Admission System, PHP + MySQL + Apache/2.4.67 Debian)
**Scope:** 192.168.77.90 only
**Tools:** Kali, Firefox, Burp Suite Community, browser dev tools

Black-box assessment of the SEC-335 Online Admission System. Four distinct vulnerability classes were found and exploited end to end: SQL injection, OS command injection, stored cross-site scripting, and broken access control (IDOR). Information disclosure is included as a backup finding.

## Setup

Firefox was proxied through Burp (127.0.0.1:8080) so every request could be intercepted, modified and replayed; Burp's HTTP history served as the evidence log. Two applicant accounts were registered so access-control testing only touched my own data.

| Item | Value |
|---|---|
| Applicant A (me) | CUTM00016 |
| Applicant B (victim) | CUTM00017 |
| Admin access | obtained through Finding 1, no password |
| Web-server user (post-RCE) | www-data |

Registration issues a sequential ID (CUTM00016, then CUTM00017) and displays the generated password on screen. The "captcha" is a number printed on the same page.

## Application Map

| Endpoint | Method | Access | Purpose | Interesting input |
|---|---|---|---|---|
| /index.php | GET/POST | anyone | applicant login | u_id, u_ps |
| /adminlogin.php | POST | anyone | admin login | a_id, a_ps |
| /documents.php | POST | applicant | document upload | fpic, ftndoc, ftcdoc, fdmdoc, fdcdoc, fide, fsig |
| /editform.php | POST | applicant | edit application | all form fields |
| /viewform.php | GET | applicant/admin | view an application | id (= s_id) |
| /viewdoc.php | GET | applicant/admin | view documents | id (= s_id) |
| /admsnreport.php | GET | applicant | own application report | (session) |
| /homepageuser.php | GET | applicant | applicant home / own form | (session) |
| /admin.php | GET/POST | admin | dashboard / applicant list | markof |
| /tools.php | GET | (reachable) | "Connectivity Diagnostics" ping | host |
| /readID.php | POST | admin | applicant search backend | keyword |
| /studentpic/, /studentdoc/, /studentproof/ | GET | anyone | upload storage dirs | directory listing on |

## Findings Summary

| # | Finding | Vulnerable input | Key payload / action | Effect | OWASP 2021 | CWE |
|---|---|---|---|---|---|---|
| 1 | SQL Injection: admin auth bypass | adminlogin.php -> a_id | `' OR '1'='1'#` | admin access, no password | A03 | CWE-89 |
| 2 | OS Command Injection -> RCE | tools.php -> host | `127.0.0.1; id` | command execution as www-data | A03 | CWE-78 |
| 3 | Stored XSS | editform.php field -> viewform.php | `<img src=x onerror=alert(document.domain)>` | JS runs in the admin's browser | A03 | CWE-79 |
| 4 | IDOR | viewform.php -> id | change id to another CUTM id | read any applicant's PII | A01 | CWE-639 |
| 5 | Information Disclosure (backup) | /studentpic/, install-notes.txt, DB creds | browse / read files | exposed files and root/empty DB creds | A05 | CWE-548 / 209 / 538 |

Each finding has a distinct root cause: (1) string-concatenated SQL, (2) unsanitized input passed to a shell, (3) output echoed without HTML encoding, (4) no ownership check on object access. Findings 1 and 4 both touch user-controlled ids, but parameterized queries fix 1 and leave the IDOR fully exploitable, so they are separate flaws.

## Finding 1 - SQL Injection: Admin Authentication Bypass

**Where:** /adminlogin.php (POST, `a_id`) | **OWASP:** A03 Injection | **CWE:** CWE-89 | **ATT&CK:** T1190, T1078

### Discovery
The admin login builds its query by concatenating the posted ID and password directly into the SQL string. Source read from the box confirms it:

```php
$aid  = $_POST['a_id'];
$apwd = $_POST['a_ps'];
$query = mysqli_query($con, "select * from t_admin where ad_id='".$aid."' and ad_pswd='".$apwd."'");
$res   = mysqli_fetch_row($query);
```

Table `t_admin`, columns `ad_id` / `ad_pswd`, with no escaping or parameterization.

1a 

<img width="1127" height="774" alt="image" src="https://github.com/user-attachments/assets/e3ca9130-14fd-46c3-8e85-751981e47011" />

<!-- Screenshot 1b: source showing the concatenated query -->

<img width="1135" height="646" alt="image" src="https://github.com/user-attachments/assets/7e84980b-9abf-4882-b1f8-70e9df7b2400" />

### Request
The admin ID field enforces a letters/numbers-only rule in **client-side JavaScript** only ("User ID / password may contain only letters, numbers and . _ @ -"). Submitting a clean value and editing it in Burp bypasses the check entirely. The forwarded request body:

```
a_id=%27+OR+%271%27%3D%271%27%23&a_ps=x&a_sub=Login
```

which is `a_id = ' OR '1'='1'#`, password `x`.

<!-- Screenshot 1c: Burp request with the injected a_id -->

<img width="671" height="487" alt="image" src="https://github.com/user-attachments/assets/8eabb2d9-472a-4504-9845-1c98135d58ac" />

### Result
The query becomes `select * from t_admin where ad_id='' OR '1'='1'#...`, so the `#` comments out the password check, the WHERE is always true, and the first admin row is returned. The response logs in to `admin.php` as **admin** (Administration Cell): the full applicant list, accept/reject controls, Enter Marks, Enter OMR, Add New Manager.

<!-- Screenshot 1d: admin dashboard after the bypass -->

<img width="893" height="556" alt="image" src="https://github.com/user-attachments/assets/a18e128d-4ab8-435b-b36a-4f5ea9e0b461" />

**Additional instances (same root cause, not separate findings):** `viewform.php?id=` (`s_id='$getid'`), `viewdoc.php?id=`, `readID.php` (`s_id like '".$_POST['keyword']."%'`).

### Root Cause
User input is concatenated straight into the SQL string. `'` closes the ID string early, `OR '1'='1'` makes the condition true for every row, and `#` comments out the password comparison.

### Security Impact
Complete authentication bypass for the most privileged role by anyone on the network, exposing and allowing modification of every application. The pattern repeats across several files, so the whole app is affected.

### Remediation
Use prepared statements with bound parameters for every query; verify passwords with `password_verify()` against a stored hash; show generic login errors; run the DB under a least-privilege account.

## Finding 2 - OS Command Injection -> Remote Code Execution

**Where:** /tools.php (GET, `host`) | **OWASP:** A03 Injection | **CWE:** CWE-78 | **ATT&CK:** T1190, T1059

### Discovery
`tools.php` ("Connectivity Diagnostics") pings a host supplied in the `host` parameter. The value is passed into a shell command unsanitized, so a `;` chains a second command.

Baseline: `host=127.0.0.1` returns normal ping output.

<!-- Screenshot 2a: tools.php baseline ping of 127.0.0.1 -->

<img width="841" height="520" alt="image" src="https://github.com/user-attachments/assets/e1db2d69-a78c-463b-af23-115be44d7067" />


### Request
```
GET /tools.php?host=127.0.0.1;+id
```

### Result
The response shows the ping statistics followed by the injected command's output:

```
uid=33(www-data) gid=33(www-data) groups=33(www-data)
```

Arbitrary commands run as `www-data`. This was used to map the web root and read the database config `dbcontroller.php`, which revealed the MySQL credentials:

```
$host = "localhost"; $user = "root"; $password = ""; $database = "oas";
```

MySQL root with an empty password, so the RCE also grants full database access (`mysql -u root oas`).

<!-- Screenshot 2b: 127.0.0.1; id returning www-data -->

<img width="811" height="568" alt="image" src="https://github.com/user-attachments/assets/a159149f-8b65-41e7-8f22-e0d318ebb700" />

<!-- Screenshot 2c: reading dbcontroller.php (root / empty password / oas) -->

<img width="682" height="588" alt="image" src="https://github.com/user-attachments/assets/ba0ebe27-8154-4c5c-a71f-43348f455b84" />

### Root Cause
The `host` value is concatenated into a shell command (e.g. `shell_exec("ping -c 2 ".$host)`) with no validation or escaping, so shell metacharacters like `;` run attacker commands.

### Security Impact
Remote code execution as the web-server user: read, modify or delete application files, read the DB credentials and connect directly, and use the host as a foothold to pivot. The page is reachable without admin rights.

### Remediation
Do not pass user input to a shell. Validate `host` against a strict IP/hostname pattern, use `escapeshellarg()`, and prefer a native library or a fixed-argument `exec` form over string concatenation.

## Finding 3 - Stored Cross-Site Scripting

**Where:** admission form free-text field (via editform.php) rendered on viewform.php / homepageuser.php | **OWASP:** A03 Injection | **CWE:** CWE-79 | **ATT&CK:** T1059.007, T1539

### Discovery
The admission-form fields are stored in the database and echoed back into later pages with no HTML encoding. A free-text field (Father's Name) was edited to carry an HTML payload.

<!-- Screenshot 3a: payload entered in the form field -->

<img width="446" height="151" alt="image" src="https://github.com/user-attachments/assets/43a63461-c410-4187-aabd-0bbcfd7c9249" />


### Request
A quote-free payload was used so it survives the SQL INSERT:

```
<img src=x onerror=alert(document.domain)>
```

### Result
When the record is rendered, the browser runs the script. `alert(document.domain)` fired showing `192.168.77.90` on both `homepageuser.php` (the applicant's own view) and `viewform.php?id=CUTM00016`. Because `viewform.php` is the page the **admin** uses to review applications, the script executes in the administrator's browser session.

<!-- Screenshot 3b: alert firing on homepageuser.php -->

<img width="874" height="484" alt="image" src="https://github.com/user-attachments/assets/98d49d3f-dd89-4063-a34c-115c9c25251a" />

<!-- Screenshot 3c: alert firing on viewform.php -->

<img width="898" height="397" alt="image" src="https://github.com/user-attachments/assets/2c765941-d6e1-4f14-b6f5-80f492dedbee" />

### Root Cause
The stored field is echoed into the page (e.g. `echo $row['father_name'];`) without `htmlspecialchars()`, so injected markup is parsed as HTML.

### Security Impact
The payload is stored once and fires for everyone who views the record, including the reviewing administrator, with no link to click. Script running as the admin can read the session and act on applications. (The session cookie can be tested for the HttpOnly flag with `<script>alert(document.cookie)</script>`.)

### Remediation
Encode on output everywhere with `htmlspecialchars($value, ENT_QUOTES, 'UTF-8')`; set session cookies HttpOnly, Secure and SameSite; add a Content-Security-Policy; validate input to the expected format.

## Finding 4 - IDOR: Viewing Other Applicants' Records

**Where:** /viewform.php (GET, `id`) | **OWASP:** A01 Broken Access Control | **CWE:** CWE-639 | **ATT&CK:** T1190

### Discovery
`viewform.php` selects the record named by the `id` parameter (used as `s_id`) and never checks it belongs to the logged-in applicant:

```php
$getid = $_GET["id"];
$result = mysqli_query($con, "SELECT * FROM t_user WHERE s_id='$getid'");
```

The `id` is the `CUTM000NN` student ID, which is sequential and therefore predictable.

<!-- Screenshot 4a: own record, viewform.php?id=CUTM00016 -->

<img width="894" height="482" alt="image" src="https://github.com/user-attachments/assets/adb14c8e-40d9-48a7-bce9-a8a74617cde0" />

### Request
```
GET /viewform.php?id=CUTM00015
Cookie: PHPSESSID=<applicant A's session>
```

### Result
While logged in as applicant A (CUTM00016), requesting `id=CUTM00015` returned **Karan Singh's** full application: name, ID, phone, father's and mother's names/occupations/mobiles, parents' income (585000), sex. This is a student I never registered. Any `CUTM000NN` value exposes that applicant's record.

<!-- Screenshot 4b: another applicant's record in A's session -->

<img width="835" height="513" alt="image" src="https://github.com/user-attachments/assets/3b173721-0acc-4165-816a-4499c3ce0b02" />


### Root Cause
The page trusts the `id` from the URL and never verifies ownership against the session. The session proves who you are, but the page never asks whether you are allowed to see this record.

### Security Impact
Any registered applicant can enumerate every other applicant's PII by counting through sequential IDs, a mass data breach with no special tools. (If the page also renders with no session, add CWE-862 Missing Authorization.)

### Remediation
Authorize every object access on the server, scoping the query to the session owner (`WHERE s_id = ? AND owner = ?`), with a separate role-checked path for admins.

## Finding 5 (Backup) - Information Disclosure

**Where:** /studentpic/, /studentdoc/, /studentproof/, /install-notes.txt, dbcontroller.php | **OWASP:** A05 Security Misconfiguration | **CWE:** CWE-548, CWE-209, CWE-538

The three upload directories have Apache directory listing enabled and expose other users' files (photos, assignments, documents) to anyone with no login. `/install-notes.txt` and `/robots.txt` are reachable. The database connects as MySQL **root with an empty password** (from `dbcontroller.php`), and the server banner leaks `Apache/2.4.67 (Debian)`.

<!-- Screenshot 5a: Index of /studentproof (or /studentpic) with no login -->

<img width="1091" height="599" alt="image" src="https://github.com/user-attachments/assets/5291cad0-dfe2-46b0-ace8-89c65a2d9c38" />

### Root Cause / Remediation
Directory indexing is enabled (`Options Indexes`), uploads sit in the web root, and development leftovers remain. Disable indexing (`Options -Indexes`), move uploads out of the web root, delete leftover files, set a non-root least-privilege DB account with a strong password, and turn off verbose errors (`display_errors = Off`).

## Other Checks

| Check | Result |
|---|---|
| Weak DB credentials | root / empty password (confirmed via RCE) |
| Client-side-only input validation | adminlogin.php charset rule enforced in JS only; bypassed in Burp |
| Broken authentication | index.php accepts any password for a valid applicant ID (noted during recon; not re-tested on this instance) |
| Sequential/predictable IDs | CUTM000NN increments by one, enabling enumeration |

## References
- projectworlds Online Admission System (PHP/MySQL), modified by the instructor for this lab
- OWASP Top 10 2021 - A01, A03, A05
- CWE-78, CWE-79, CWE-89, CWE-209, CWE-521, CWE-548, CWE-639
- MITRE ATT&CK - T1190, T1078, T1059, T1059.007, T1539
