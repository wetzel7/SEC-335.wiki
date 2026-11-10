# SEC-335 Week 11 Lab: eLECTRA Web Application Exploitation

**Target:** eLECTRA online electricity billing portal: `http://192.168.77.80/` (isolated classroom LAN, in scope **only**)
**Attacker box:** Kali Linux, Burp Suite Community and its built-in browser
**Starter account:** `m.holloway@electra.lab` (customer)

## Task Overview

| Task | Exercise | Status | Graded |
|---|---|---|---|
| 1 | Lab Access & Burp Setup | ✅ Done | Prerequisite |
| 2 | Map the Application | ✅ Done | Prerequisite |
| 3 | Recon: Information Disclosure | ⏳ In progress | Elective |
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

**Goal:** Before testing anything, list every page, parameter, form, cookie, and role boundary.

**Steps**
1. Clicked through every anonymous page (Bill Lookup, Quick Check, Login, Register, Staff) and submitted the lookup forms with `4100237811`.
2. Logged in as the starter customer and clicked through My Dashboard, My Account, and Upload Documents.
3. Inspected the My Account form in dev tools.
4. Reviewed Burp's **Target → Site map** to get the full list of requests.

**Endpoint map**

| Endpoint | Method | Who | Where in the UI | Interesting input |
|---|---|---|---|---|
| `/lookup` | GET | anyone | Bill Lookup | `connection` |
| `/quick/check` | GET | anyone | Quick Check | `connection` |
| `/login`, `/register` | POST | anyone | Login / Register | `email`, `password`, `name`, `_token` |
| `/admin/login` | POST | anyone | Staff (top right) | `email`, `password` |
| `/home`, `/home/pay` | GET | customer | My Dashboard | none |
| `/home/profile`, `/home/profile/update` | GET | customer | My Account | `id` (hidden), `name`, `email`, `address`, `password` |
| `/home/upload`, `/home/upload/avatar` | POST | customer | Upload Documents | file uploads |
| `/home/pdf` | POST | customer | My Dashboard | `month`, `year` |
| `/uploads/` | GET | **anyone** | (not linked) | directory listing ("Index of /uploads") |
| `/logout` | POST | customer | user menu | `_token` |
| `/admin/*` staff pages | — | staff | _added after Task 5 staff bypass_ | — |

**Role matrix**
- **Anonymous:** Bill Lookup, Quick Check, Login, Register, Staff login
- **Customer:** everything above, plus My Dashboard, My Account, Upload Documents
- **Staff:** Admin Dashboard, Customers, Diagnostics (added after Task 5)

**Evidence**

📸 _Drop `T02-01-burp-site-map.png` here_: Burp site map of `192.168.77.80` with the full request list

📸 _Drop `T02-01b-burp-site-map-continued.png` here_: the rest of the site map tree (`/quick/check`, `/register`, `/uploads`)

📸 _Drop `T02-02-hidden-id-field.png` here_: My Account form with the hidden field `name="id" value="1"`

📸 _Drop `T02-03-hidden-id-highlighted.png` here_: the same form with the field highlighted in dev tools

**Information leaks found**
1. **Session cookie has no protection flags.** `electra_session` is set without `HttpOnly`, `Secure`, or `SameSite`. JavaScript can read it, so any XSS can steal the session.
2. **Server version is exposed.** The `Server: Apache/2.4.67 (Debian)` header tells an attacker the exact web server and OS.
3. **The client chooses which record to update.** My Account sends the user record number as a hidden `id` field (`1` for this account), and the update request is a GET. This is a likely IDOR and CSRF target.
4. **Uploads are listed publicly.** `/uploads/` returns an Apache "Index of /uploads" page without a login.
5. **Account changes need no confirmation.** The page says changes apply "immediately — no confirmation step required", with no current-password check.

**What this reveals to an attacker:** Several pages take a `connection` parameter and are good injection candidates. Account and upload features are reachable as a customer. Because the session cookie has no `HttpOnly` flag, any XSS leads straight to account takeover.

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