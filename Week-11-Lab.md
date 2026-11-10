# SEC-335 Week 11 Lab: eLECTRA Web Application Exploitation

**Target:** eLECTRA online electricity billing portal: `http://192.168.77.80/` (isolated classroom LAN, in scope **only**)
**Attacker box:** Kali Linux, Firefox and Burp Suite Community
**Starter account:** `m.holloway@electra.lab` (customer)

## Task Overview

| Task | Exercise | Status | Graded |
|---|---|---|---|
| 1 | Lab Access & Burp Setup | ✅ Done | Prerequisite |
| 2 | Map the Application | ⏳ In progress | Prerequisite |
| 3 | Recon: Information Disclosure | ⬜ | Elective |
| 4 | Reflected XSS | ⬜ | Elective |
| 5 | SQLi Authentication Bypass | ⬜ | **Required** |
| 8 | Verbose SQLi Extraction | ⬜ | Elective |
| 10 | sqlmap Automation | ⬜ | **Required** |
| 13 | Upload Filter Bypass | ⬜ | **Required** |

---

## Task 1: Lab Access & Burp Suite Setup

**Goal:** Send all browser traffic through Burp so requests can be intercepted, tampered with, and replayed.

**Steps**
1. Launched Burp Suite with a Temporary project and Burp defaults.
2. Used Burp's built-in Chromium browser, which goes through the Burp listener at `127.0.0.1:8080` automatically.
3. With **Proxy → Intercept is on**, loaded `http://192.168.77.80/` and the request froze in Burp.
4. Sent the request to **Repeater** and replayed it to get a `200 OK` response.

**Evidence**

📸 _Drop `T01-01-burp-intercept.png` here_: Burp intercepting `GET /` to the lab host

📸 _Drop `T01-02-repeater-roundtrip.png` here_: Repeater round-trip returning `HTTP/1.1 200 OK`

**Observations from the first response**
- `Server: Apache/2.4.67 (Debian)`: the server version is exposed in a response header.
- `Set-Cookie: electra_session=...; path=/`: no `HttpOnly`, `Secure`, or `SameSite` flags are set on the session cookie.

**What this enables:** Every request now goes through a proxy I control. Anything the browser enforces (field types, file Content-Type) can be rewritten before the server sees it.

---

## Task 2: Map the Application

_Pending_

---

## Task 3: Recon: Information Disclosure

_Pending_

---

## Task 4: Reflected XSS on the Statement Lookup

_Pending_

---

## Task 5: SQL Injection Authentication Bypass (Required)

_Pending_

---

## Task 8: Verbose SQL Injection: Manual Extraction

_Pending_

---

## Task 10: sqlmap Automation (Required)

_Pending_

---

## Task 13: Upload Filter Bypass (Required)

_Pending_

---

## Remediation Summary

_Completed at the end of the lab._