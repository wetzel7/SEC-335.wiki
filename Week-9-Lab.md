# Living Off the Land on Linux - Host Enumeration


## Overview and Lab Setup

**Objective:** Use native Linux binaries (Living Off the Land) to enumerate a host, redirect each command's output to its own file in `/tmp/enumeration/`, document and interpret every command from an attacker's perspective, script the workflow, and compress the results.

**Environment**

| Item | Value |
|------|-------|
| Host | container VM `192.168.3.205` |
| Distribution / version | DISTRO (output of `cat /etc/os-release`) |
| Standard (non-root) user | `USERNAME` |
| Sudo user | `SUDO_USERNAME` |
| Output directory | `/tmp/enumeration/` |
| Compression tools used | tar / gzip / zip / 7z (list the ones you used) |
| GitHub repo path for outputs | LINK-TO-GITHUB-FOLDER |

**Setup commands**

```bash
mkdir -p /tmp/enumeration
which tar gzip zip 7z
```

![setup - tools verified and output directory created](IMAGE-LINK)

**Prerequisites completed** *(brief notes)*
- [ ] Read the `man` pages for the compression tool(s) I used: TOOL(S)
- [ ] Verified the tool is installed (installed with `COMMAND` if it was missing)
- [ ] Read how to decompress the format(s) I created: `COMMAND`

**Naming scheme:** `NN_description.txt` (two-digit command number, short snake_case description). Every command writes to exactly one file.

**Elevation / substitutions policy:** Each command was run first as the standard user. Commands that needed `sudo` and any substituted tools are recorded in the table below and again in each command's entry.

---

## Task 1 - Enumeration

### Command Summary Table

*Fill in one row per command. Mark elevation and any substituted tool. Link each file to its GitHub location.*

| # | Description | Command (short) | Output File | Needed sudo? | Substituted tool / notes | MITRE ATT&CK |
|---|-------------|-----------------|-------------|--------------|--------------------------|--------------|
| 1 | Current user, groups, and privileges | `CMD` | [01_user_groups_privs.txt](LINK) | No | - | T____ |
| 2 | Running processes | `CMD` | [02_processes.txt](LINK) | No | - | T____ |
| 3 | Open network sockets and connections | `CMD` | [03_sockets.txt](LINK) | No | - | T____ |
| 4 | Running services | `CMD` | [04_services.txt](LINK) | No | - | T____ |
| 5 | All local user accounts | `CMD` | [05_users.txt](LINK) | No | - | T____ |
| 6 | All local groups | `CMD` | [06_groups.txt](LINK) | No | - | T____ |
| 7 | Users in the sudo (administrators) group | `CMD` | [07_sudo_group.txt](LINK) | No | - | T____ |
| 8 | Network configuration (IP, gateway, DNS) | `CMD` | [08_network_config.txt](LINK) | No | - | T____ |
| 9 | Firewall policies | `CMD` | [09_firewall.txt](LINK) | No | - | T____ |
| 10 | ARP table | `CMD` | [10_arp.txt](LINK) | No | - | T____ |
| 11 | SMB sessions | `CMD` | [11_smb_sessions.txt](LINK) | No | - | T____ |
| 12 | System information | `CMD` | [12_system_info.txt](LINK) | No | - | T____ |
| 13 | Sudo privileges for the current account, including NOPASSWD entries | `CMD` | [13_sudo_privs.txt](LINK) | No | - | T____ |
| 14 | Logged-in users, active sessions, and login history | `CMD` | [14_logins.txt](LINK) | No | - | T____ |
| 15 | Shell command history left behind by local users | `CMD` | [15_shell_history.txt](LINK) | No | - | T____ |
| 16 | Environment variables of the current shell and running processes | `CMD` | [16_environment.txt](LINK) | No | - | T____ |
| 17 | SUID and SGID binaries on the filesystem | `CMD` | [17_suid_sgid.txt](LINK) | No | - | T____ |
| 18 | File capabilities assigned to installed binaries | `CMD` | [18_capabilities.txt](LINK) | No | - | T____ |
| 19 | Scheduled tasks: cron jobs and systemd timers | `CMD` | [19_scheduled_tasks.txt](LINK) | No | - | T____ |
| 20 | Installed security tools and EDR agents, and whether they are running | `CMD` | [20_security_tools.txt](LINK) | No | - | T____ |
| 21 | Installed software package inventory | `CMD` | [21_packages.txt](LINK) | No | - | T____ |
| 22 | Kernel version and build information | `CMD` | [22_kernel.txt](LINK) | No | - | T____ |
| 23 | Mounted filesystems and free disk space | `CMD` | [23_mounts_disk.txt](LINK) | No | - | T____ |
| 24 | SSH keys, authorized_keys files, and SSH client/server configuration | `CMD` | [24_ssh.txt](LINK) | No | - | T____ |
| 25 | Password hash store - permissions and readability | `CMD` | [25_shadow_perms.txt](LINK) | No | - | T____ |
| 26 | Authentication events and failed login attempts in system logs | `CMD` | [26_auth_logs.txt](LINK) | No | - | T____ |
| 27 | Running containers and container runtime socket permissions | `CMD` | [27_containers.txt](LINK) | No | - | T____ |
| 28 | SELinux or AppArmor status | `CMD` | [28_mac_status.txt](LINK) | No | - | T____ |
| 29 | Exported NFS / network file shares | `CMD` | [29_nfs_exports.txt](LINK) | No | - | T____ |
| 30 | Hostname, FQDN, and configured domain membership | `CMD` | [30_hostname_domain.txt](LINK) | No | - | T____ |
| 31 | World-writable files and directories in system locations | `CMD` | [31_world_writable.txt](LINK) | No | - | T____ |
| 32 | Files opened by running processes, including deleted-but-still-open files | `CMD` | [32_open_files.txt](LINK) | No | - | T____ |

> **Reminder:** If a command is not installed, install it or document the alternative here (e.g., `netstat` -> `ss`, `ifconfig` -> `ip a`).

---

### Baseline Commands (1-12)

### 1. Current user, groups, and privileges

**Output file:** [`01_user_groups_privs.txt`](LINK-TO-GITHUB-FILE) | **Elevation:** sudo required? ☐ No ☐ Yes (explain: ___)

**Command:**

```bash
COMMAND_HERE > /tmp/enumeration/01_user_groups_privs.txt 2>&1
```

![1 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T____ (Technique Name), T____.___ (Sub-technique Name)

---

### 2. Running processes

**Output file:** [`02_processes.txt`](LINK-TO-GITHUB-FILE) | **Elevation:** sudo required? ☐ No ☐ Yes (explain: ___)

**Command:**

```bash
COMMAND_HERE > /tmp/enumeration/02_processes.txt 2>&1
```

![2 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T____ (Technique Name), T____.___ (Sub-technique Name)

---

### 3. Open network sockets and connections

**Output file:** [`03_sockets.txt`](LINK-TO-GITHUB-FILE) | **Elevation:** sudo required? ☐ No ☐ Yes (explain: ___)

**Command:**

```bash
COMMAND_HERE > /tmp/enumeration/03_sockets.txt 2>&1
```

![3 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T____ (Technique Name), T____.___ (Sub-technique Name)

---

### 4. Running services

**Output file:** [`04_services.txt`](LINK-TO-GITHUB-FILE) | **Elevation:** sudo required? ☐ No ☐ Yes (explain: ___)

**Command:**

```bash
COMMAND_HERE > /tmp/enumeration/04_services.txt 2>&1
```

![4 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T____ (Technique Name), T____.___ (Sub-technique Name)

---

### 5. All local user accounts

**Output file:** [`05_users.txt`](LINK-TO-GITHUB-FILE) | **Elevation:** sudo required? ☐ No ☐ Yes (explain: ___)

**Command:**

```bash
COMMAND_HERE > /tmp/enumeration/05_users.txt 2>&1
```

![5 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T____ (Technique Name), T____.___ (Sub-technique Name)

---

### 6. All local groups

**Output file:** [`06_groups.txt`](LINK-TO-GITHUB-FILE) | **Elevation:** sudo required? ☐ No ☐ Yes (explain: ___)

**Command:**

```bash
COMMAND_HERE > /tmp/enumeration/06_groups.txt 2>&1
```

![6 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T____ (Technique Name), T____.___ (Sub-technique Name)

---

### 7. Users in the sudo (administrators) group

**Output file:** [`07_sudo_group.txt`](LINK-TO-GITHUB-FILE) | **Elevation:** sudo required? ☐ No ☐ Yes (explain: ___)

**Command:**

```bash
COMMAND_HERE > /tmp/enumeration/07_sudo_group.txt 2>&1
```

![7 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T____ (Technique Name), T____.___ (Sub-technique Name)

---

### 8. Network configuration (IP, gateway, DNS)

**Output file:** [`08_network_config.txt`](LINK-TO-GITHUB-FILE) | **Elevation:** sudo required? ☐ No ☐ Yes (explain: ___)

**Command:**

```bash
COMMAND_HERE > /tmp/enumeration/08_network_config.txt 2>&1
```

![8 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T____ (Technique Name), T____.___ (Sub-technique Name)

---

### 9. Firewall policies

**Output file:** [`09_firewall.txt`](LINK-TO-GITHUB-FILE) | **Elevation:** sudo required? ☐ No ☐ Yes (explain: ___)

**Command:**

```bash
COMMAND_HERE > /tmp/enumeration/09_firewall.txt 2>&1
```

![9 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T____ (Technique Name), T____.___ (Sub-technique Name)

---

### 10. ARP table

**Output file:** [`10_arp.txt`](LINK-TO-GITHUB-FILE) | **Elevation:** sudo required? ☐ No ☐ Yes (explain: ___)

**Command:**

```bash
COMMAND_HERE > /tmp/enumeration/10_arp.txt 2>&1
```

![10 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T____ (Technique Name), T____.___ (Sub-technique Name)

---

### 11. SMB sessions

**Output file:** [`11_smb_sessions.txt`](LINK-TO-GITHUB-FILE) | **Elevation:** sudo required? ☐ No ☐ Yes (explain: ___)

**Command:**

```bash
COMMAND_HERE > /tmp/enumeration/11_smb_sessions.txt 2>&1
```

![11 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T____ (Technique Name), T____.___ (Sub-technique Name)

---

### 12. System information

**Output file:** [`12_system_info.txt`](LINK-TO-GITHUB-FILE) | **Elevation:** sudo required? ☐ No ☐ Yes (explain: ___)

**Command:**

```bash
COMMAND_HERE > /tmp/enumeration/12_system_info.txt 2>&1
```

![12 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T____ (Technique Name), T____.___ (Sub-technique Name)

---


### Threat Actor Tradecraft Commands (13-32)

*These are the commands you had to research. Note where you found each one (man page, GTFOBins, MITRE, etc.) in the Sources section.*

### 13. Sudo privileges for the current account, including NOPASSWD entries

**Output file:** [`13_sudo_privs.txt`](LINK-TO-GITHUB-FILE) | **Elevation:** sudo required? ☐ No ☐ Yes (explain: ___)

**Command:**

```bash
COMMAND_HERE > /tmp/enumeration/13_sudo_privs.txt 2>&1
```

![13 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T____ (Technique Name), T____.___ (Sub-technique Name)

---

### 14. Logged-in users, active sessions, and login history

**Output file:** [`14_logins.txt`](LINK-TO-GITHUB-FILE) | **Elevation:** sudo required? ☐ No ☐ Yes (explain: ___)

**Command:**

```bash
COMMAND_HERE > /tmp/enumeration/14_logins.txt 2>&1
```

![14 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T____ (Technique Name), T____.___ (Sub-technique Name)

---

### 15. Shell command history left behind by local users

**Output file:** [`15_shell_history.txt`](LINK-TO-GITHUB-FILE) | **Elevation:** sudo required? ☐ No ☐ Yes (explain: ___)

**Command:**

```bash
COMMAND_HERE > /tmp/enumeration/15_shell_history.txt 2>&1
```

![15 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T____ (Technique Name), T____.___ (Sub-technique Name)

---

### 16. Environment variables of the current shell and running processes

**Output file:** [`16_environment.txt`](LINK-TO-GITHUB-FILE) | **Elevation:** sudo required? ☐ No ☐ Yes (explain: ___)

**Command:**

```bash
COMMAND_HERE > /tmp/enumeration/16_environment.txt 2>&1
```

![16 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T____ (Technique Name), T____.___ (Sub-technique Name)

---

### 17. SUID and SGID binaries on the filesystem

**Output file:** [`17_suid_sgid.txt`](LINK-TO-GITHUB-FILE) | **Elevation:** sudo required? ☐ No ☐ Yes (explain: ___)

**Command:**

```bash
COMMAND_HERE > /tmp/enumeration/17_suid_sgid.txt 2>&1
```

![17 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T____ (Technique Name), T____.___ (Sub-technique Name)

---

### 18. File capabilities assigned to installed binaries

**Output file:** [`18_capabilities.txt`](LINK-TO-GITHUB-FILE) | **Elevation:** sudo required? ☐ No ☐ Yes (explain: ___)

**Command:**

```bash
COMMAND_HERE > /tmp/enumeration/18_capabilities.txt 2>&1
```

![18 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T____ (Technique Name), T____.___ (Sub-technique Name)

---

### 19. Scheduled tasks: cron jobs and systemd timers

**Output file:** [`19_scheduled_tasks.txt`](LINK-TO-GITHUB-FILE) | **Elevation:** sudo required? ☐ No ☐ Yes (explain: ___)

**Command:**

```bash
COMMAND_HERE > /tmp/enumeration/19_scheduled_tasks.txt 2>&1
```

![19 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T____ (Technique Name), T____.___ (Sub-technique Name)

---

### 20. Installed security tools and EDR agents, and whether they are running

**Output file:** [`20_security_tools.txt`](LINK-TO-GITHUB-FILE) | **Elevation:** sudo required? ☐ No ☐ Yes (explain: ___)

**Command:**

```bash
COMMAND_HERE > /tmp/enumeration/20_security_tools.txt 2>&1
```

![20 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T____ (Technique Name), T____.___ (Sub-technique Name)

---

### 21. Installed software package inventory

**Output file:** [`21_packages.txt`](LINK-TO-GITHUB-FILE) | **Elevation:** sudo required? ☐ No ☐ Yes (explain: ___)

**Command:**

```bash
COMMAND_HERE > /tmp/enumeration/21_packages.txt 2>&1
```

![21 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T____ (Technique Name), T____.___ (Sub-technique Name)

---

### 22. Kernel version and build information

**Output file:** [`22_kernel.txt`](LINK-TO-GITHUB-FILE) | **Elevation:** sudo required? ☐ No ☐ Yes (explain: ___)

**Command:**

```bash
COMMAND_HERE > /tmp/enumeration/22_kernel.txt 2>&1
```

![22 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T____ (Technique Name), T____.___ (Sub-technique Name)

---

### 23. Mounted filesystems and free disk space

**Output file:** [`23_mounts_disk.txt`](LINK-TO-GITHUB-FILE) | **Elevation:** sudo required? ☐ No ☐ Yes (explain: ___)

**Command:**

```bash
COMMAND_HERE > /tmp/enumeration/23_mounts_disk.txt 2>&1
```

![23 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T____ (Technique Name), T____.___ (Sub-technique Name)

---

### 24. SSH keys, authorized_keys files, and SSH client/server configuration

**Output file:** [`24_ssh.txt`](LINK-TO-GITHUB-FILE) | **Elevation:** sudo required? ☐ No ☐ Yes (explain: ___)

**Command:**

```bash
COMMAND_HERE > /tmp/enumeration/24_ssh.txt 2>&1
```

![24 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T____ (Technique Name), T____.___ (Sub-technique Name)

---

### 25. Password hash store - permissions and readability

**Output file:** [`25_shadow_perms.txt`](LINK-TO-GITHUB-FILE) | **Elevation:** sudo required? ☐ No ☐ Yes (explain: ___)

**Command:**

```bash
COMMAND_HERE > /tmp/enumeration/25_shadow_perms.txt 2>&1
```

![25 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T____ (Technique Name), T____.___ (Sub-technique Name)

---

### 26. Authentication events and failed login attempts in system logs

**Output file:** [`26_auth_logs.txt`](LINK-TO-GITHUB-FILE) | **Elevation:** sudo required? ☐ No ☐ Yes (explain: ___)

**Command:**

```bash
COMMAND_HERE > /tmp/enumeration/26_auth_logs.txt 2>&1
```

![26 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T____ (Technique Name), T____.___ (Sub-technique Name)

---

### 27. Running containers and container runtime socket permissions

**Output file:** [`27_containers.txt`](LINK-TO-GITHUB-FILE) | **Elevation:** sudo required? ☐ No ☐ Yes (explain: ___)

**Command:**

```bash
COMMAND_HERE > /tmp/enumeration/27_containers.txt 2>&1
```

![27 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T____ (Technique Name), T____.___ (Sub-technique Name)

---

### 28. SELinux or AppArmor status

**Output file:** [`28_mac_status.txt`](LINK-TO-GITHUB-FILE) | **Elevation:** sudo required? ☐ No ☐ Yes (explain: ___)

**Command:**

```bash
COMMAND_HERE > /tmp/enumeration/28_mac_status.txt 2>&1
```

![28 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T____ (Technique Name), T____.___ (Sub-technique Name)

---

### 29. Exported NFS / network file shares

**Output file:** [`29_nfs_exports.txt`](LINK-TO-GITHUB-FILE) | **Elevation:** sudo required? ☐ No ☐ Yes (explain: ___)

**Command:**

```bash
COMMAND_HERE > /tmp/enumeration/29_nfs_exports.txt 2>&1
```

![29 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T____ (Technique Name), T____.___ (Sub-technique Name)

---

### 30. Hostname, FQDN, and configured domain membership

**Output file:** [`30_hostname_domain.txt`](LINK-TO-GITHUB-FILE) | **Elevation:** sudo required? ☐ No ☐ Yes (explain: ___)

**Command:**

```bash
COMMAND_HERE > /tmp/enumeration/30_hostname_domain.txt 2>&1
```

![30 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T____ (Technique Name), T____.___ (Sub-technique Name)

---

### 31. World-writable files and directories in system locations

**Output file:** [`31_world_writable.txt`](LINK-TO-GITHUB-FILE) | **Elevation:** sudo required? ☐ No ☐ Yes (explain: ___)

**Command:**

```bash
COMMAND_HERE > /tmp/enumeration/31_world_writable.txt 2>&1
```

![31 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T____ (Technique Name), T____.___ (Sub-technique Name)

---

### 32. Files opened by running processes, including deleted-but-still-open files

**Output file:** [`32_open_files.txt`](LINK-TO-GITHUB-FILE) | **Elevation:** sudo required? ☐ No ☐ Yes (explain: ___)

**Command:**

```bash
COMMAND_HERE > /tmp/enumeration/32_open_files.txt 2>&1
```

![32 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T____ (Technique Name), T____.___ (Sub-technique Name)

---


## Additional Research - 5 LOLBin Commands

*Pick 5 native Linux enumeration commands that are NOT among your 32 above. Each entry needs the full command with flags, what it gathers, and why an attacker wants it.*

| # | Command (with flags) | Information gathered | Why an attacker wants it | MITRE ATT&CK |
|---|----------------------|----------------------|--------------------------|--------------|
| A1 | `COMMAND -flags` | SUMMARY | SUMMARY | T____ |
| A2 | `COMMAND -flags` | SUMMARY | SUMMARY | T____ |
| A3 | `COMMAND -flags` | SUMMARY | SUMMARY | T____ |
| A4 | `COMMAND -flags` | SUMMARY | SUMMARY | T____ |
| A5 | `COMMAND -flags` | SUMMARY | SUMMARY | T____ |

### A1. `COMMAND`

**Command and flags:**

```bash
COMMAND -flag1 -flag2
```

| Flag | Meaning |
|------|---------|
| `-flag1` | WHAT IT DOES |
| `-flag2` | WHAT IT DOES |

**What information it gathers:** Describe the data the command returns (fields, files, system areas it reads).

**Why an attacker wants it:** Explain how this data supports escalation, lateral movement, credential theft, persistence, or defense evasion. Be concrete.

**Reference:** [GTFOBins / man page / MITRE](LINK) | **MITRE ATT&CK:** T____

![A1 - screenshot](IMAGE-LINK)

---

### A2. `COMMAND`

**Command and flags:**

```bash
COMMAND -flag1 -flag2
```

| Flag | Meaning |
|------|---------|
| `-flag1` | WHAT IT DOES |
| `-flag2` | WHAT IT DOES |

**What information it gathers:** Describe the data the command returns (fields, files, system areas it reads).

**Why an attacker wants it:** Explain how this data supports escalation, lateral movement, credential theft, persistence, or defense evasion. Be concrete.

**Reference:** [GTFOBins / man page / MITRE](LINK) | **MITRE ATT&CK:** T____

![A2 - screenshot](IMAGE-LINK)

---

### A3. `COMMAND`

**Command and flags:**

```bash
COMMAND -flag1 -flag2
```

| Flag | Meaning |
|------|---------|
| `-flag1` | WHAT IT DOES |
| `-flag2` | WHAT IT DOES |

**What information it gathers:** Describe the data the command returns (fields, files, system areas it reads).

**Why an attacker wants it:** Explain how this data supports escalation, lateral movement, credential theft, persistence, or defense evasion. Be concrete.

**Reference:** [GTFOBins / man page / MITRE](LINK) | **MITRE ATT&CK:** T____

![A3 - screenshot](IMAGE-LINK)

---

### A4. `COMMAND`

**Command and flags:**

```bash
COMMAND -flag1 -flag2
```

| Flag | Meaning |
|------|---------|
| `-flag1` | WHAT IT DOES |
| `-flag2` | WHAT IT DOES |

**What information it gathers:** Describe the data the command returns (fields, files, system areas it reads).

**Why an attacker wants it:** Explain how this data supports escalation, lateral movement, credential theft, persistence, or defense evasion. Be concrete.

**Reference:** [GTFOBins / man page / MITRE](LINK) | **MITRE ATT&CK:** T____

![A4 - screenshot](IMAGE-LINK)

---

### A5. `COMMAND`

**Command and flags:**

```bash
COMMAND -flag1 -flag2
```

| Flag | Meaning |
|------|---------|
| `-flag1` | WHAT IT DOES |
| `-flag2` | WHAT IT DOES |

**What information it gathers:** Describe the data the command returns (fields, files, system areas it reads).

**Why an attacker wants it:** Explain how this data supports escalation, lateral movement, credential theft, persistence, or defense evasion. Be concrete.

**Reference:** [GTFOBins / man page / MITRE](LINK) | **MITRE ATT&CK:** T____

![A5 - screenshot](IMAGE-LINK)

---


## Enumeration Script

**Script file:** [`enumerate.sh`](LINK-TO-GITHUB-FILE)

*A single runnable bash script with all 32 commands, each redirecting to its own file in `/tmp/enumeration/`. It must run end to end with no manual steps and regenerate every submitted output file.*

```bash
#!/bin/bash
# SEC-335 Week 9 - Linux Host Enumeration
# Author: YOUR NAME   Date: YYYY-MM-DD
# Usage: ./enumerate.sh   (run as standard user; sudo -n commands note failure instead of hanging)

OUT=/tmp/enumeration
mkdir -p "$OUT"

# 1. Current user, groups, and privileges
COMMAND_HERE > "$OUT/01_user_groups_privs.txt" 2>&1

# 2. Running processes
COMMAND_HERE > "$OUT/02_processes.txt" 2>&1

# 3. Open network sockets and connections
COMMAND_HERE > "$OUT/03_sockets.txt" 2>&1

# 4. Running services
COMMAND_HERE > "$OUT/04_services.txt" 2>&1

# 5. All local user accounts
COMMAND_HERE > "$OUT/05_users.txt" 2>&1

# 6. All local groups
COMMAND_HERE > "$OUT/06_groups.txt" 2>&1

# 7. Users in the sudo (administrators) group
COMMAND_HERE > "$OUT/07_sudo_group.txt" 2>&1

# 8. Network configuration (IP, gateway, DNS)
COMMAND_HERE > "$OUT/08_network_config.txt" 2>&1

# 9. Firewall policies
COMMAND_HERE > "$OUT/09_firewall.txt" 2>&1

# 10. ARP table
COMMAND_HERE > "$OUT/10_arp.txt" 2>&1

# 11. SMB sessions
COMMAND_HERE > "$OUT/11_smb_sessions.txt" 2>&1

# 12. System information
COMMAND_HERE > "$OUT/12_system_info.txt" 2>&1

# 13. Sudo privileges for the current account, including NOPASSWD entries
COMMAND_HERE > "$OUT/13_sudo_privs.txt" 2>&1

# 14. Logged-in users, active sessions, and login history
COMMAND_HERE > "$OUT/14_logins.txt" 2>&1

# 15. Shell command history left behind by local users
COMMAND_HERE > "$OUT/15_shell_history.txt" 2>&1

# 16. Environment variables of the current shell and running processes
COMMAND_HERE > "$OUT/16_environment.txt" 2>&1

# 17. SUID and SGID binaries on the filesystem
COMMAND_HERE > "$OUT/17_suid_sgid.txt" 2>&1

# 18. File capabilities assigned to installed binaries
COMMAND_HERE > "$OUT/18_capabilities.txt" 2>&1

# 19. Scheduled tasks: cron jobs and systemd timers
COMMAND_HERE > "$OUT/19_scheduled_tasks.txt" 2>&1

# 20. Installed security tools and EDR agents, and whether they are running
COMMAND_HERE > "$OUT/20_security_tools.txt" 2>&1

# 21. Installed software package inventory
COMMAND_HERE > "$OUT/21_packages.txt" 2>&1

# 22. Kernel version and build information
COMMAND_HERE > "$OUT/22_kernel.txt" 2>&1

# 23. Mounted filesystems and free disk space
COMMAND_HERE > "$OUT/23_mounts_disk.txt" 2>&1

# 24. SSH keys, authorized_keys files, and SSH client/server configuration
COMMAND_HERE > "$OUT/24_ssh.txt" 2>&1

# 25. Password hash store - permissions and readability
COMMAND_HERE > "$OUT/25_shadow_perms.txt" 2>&1

# 26. Authentication events and failed login attempts in system logs
COMMAND_HERE > "$OUT/26_auth_logs.txt" 2>&1

# 27. Running containers and container runtime socket permissions
COMMAND_HERE > "$OUT/27_containers.txt" 2>&1

# 28. SELinux or AppArmor status
COMMAND_HERE > "$OUT/28_mac_status.txt" 2>&1

# 29. Exported NFS / network file shares
COMMAND_HERE > "$OUT/29_nfs_exports.txt" 2>&1

# 30. Hostname, FQDN, and configured domain membership
COMMAND_HERE > "$OUT/30_hostname_domain.txt" 2>&1

# 31. World-writable files and directories in system locations
COMMAND_HERE > "$OUT/31_world_writable.txt" 2>&1

# 32. Files opened by running processes, including deleted-but-still-open files
COMMAND_HERE > "$OUT/32_open_files.txt" 2>&1

echo "Enumeration complete: $(ls -1 $OUT | wc -l) files in $OUT"
```

**Run and verify**

```bash
chmod +x enumerate.sh
rm -f /tmp/enumeration/*.txt     # prove the script regenerates everything
./enumerate.sh
ls -1 /tmp/enumeration | wc -l   # expect 32
find /tmp/enumeration -type f -empty   # expect no output (no empty files)
```

![script run - 32 files regenerated, none empty](IMAGE-LINK)

---

## Compression

*Compress all output files into one archive using the tool(s) from the Lab Environment Setup. Show a screenshot of each tool creating its archive, and verify it extracts.*

### Archive with TOOL

```bash
# Example patterns - replace with the tool(s) you used:
# tar -czvf enumeration.tar.gz -C /tmp enumeration
# zip -r enumeration.zip /tmp/enumeration
# 7z a enumeration.7z /tmp/enumeration
COMPRESSION_COMMAND
```

![compression tool creating the archive](IMAGE-LINK)

### Verify the archive

```bash
ls -lh enumeration.*
LIST_COMMAND
mkdir /tmp/extract_test && EXTRACT_COMMAND
diff -r /tmp/enumeration /tmp/extract_test/enumeration && echo "archive verified"
```

![archive listing and successful extraction](IMAGE-LINK)

*(Repeat this subsection for each additional compression tool you used.)*

**Archive link:** [enumeration.EXT](LINK-TO-GITHUB-FILE)

---

## Tech Journal Submission Checklist

- [ ] **(1)** Output files for all 32 enumeration commands (non-empty, consistent naming), linked via GitHub: LINK
- [ ] **(2)** 5 additional LOLBin commands with documentation (command + flags, info gathered, why an attacker wants it)
- [ ] **(3)** Screenshots showing each compression tool creating its archive
- [ ] **(4)** Script containing each of the 32 commands redirecting output to a file: LINK
- [ ] Every command documented with: exact command, my own screenshot, attacker-focused paragraph citing fields from my output, MITRE ATT&CK ID
- [ ] Commands that required `sudo` and any substituted tools are noted

---

## Questions / Reflection

*Delete this section if no questions were assigned; otherwise answer in a paragraph each.*

**1. Why do attackers prefer Living Off the Land binaries over uploading custom enumeration tools?**

ANSWER

**2. Which three commands gave the most valuable information for privilege escalation on your host, and why?**

ANSWER

**3. Which commands required `sudo`, and what does that tell you about what a low-privileged attacker can and cannot see?**

ANSWER

**4. What could a defender log or alert on (auditd, process creation events, bash history) to detect this enumeration?**

ANSWER

---

## Sources

- MITRE ATT&CK - [T1033](https://attack.mitre.org/techniques/T1033/), [T1082](https://attack.mitre.org/techniques/T1082/), [T1087](https://attack.mitre.org/techniques/T1087/), [T1049](https://attack.mitre.org/techniques/T1049/), [T1016](https://attack.mitre.org/techniques/T1016/), [T1059.004](https://attack.mitre.org/techniques/T1059/004/)
- GTFOBins - https://gtfobins.org/
- Man pages consulted: LIST
- Other references: LIST
