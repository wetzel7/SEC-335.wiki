# Living Off the Land on Linux - Host Enumeration


## Overview and Lab Setup

**Objective:** Use native Linux binaries (Living Off the Land) to enumerate a host, redirect each command's output to its own file in `/tmp/enumeration/`, document and interpret every command from an attacker's perspective, script the workflow, and compress the results.

**Environment**

| Item | Value |
|------|-------|
| Host | `ws-21`, an LXC container reached at `192.168.3.205` (SSH port 10021); internal IP `192.168.200.31` |
| Distribution / version | Ubuntu 22.04.5 LTS (Jammy), kernel `7.0.0-30-generic` |
| Standard (non-root) user | `bthomas` (uid 1004) |
| Sudo user | `tcarpenter` (member of `sudo`) |
| Output directory | `/tmp/enumeration/` |
| Compression tools used | `tar` with gzip (`zip` and `7z` not installed) |
| GitHub repo path for outputs | LINK-TO-GITHUB-FOLDER |

**Setup commands**

```bash
mkdir -p /tmp/enumeration
which tar gzip zip 7z
```

<!-- drag screenshot_01_setup.png (main folder) here -->
![setup - tools verified and output directory created](IMAGE-LINK)

`which` found `/usr/bin/tar` and `/usr/bin/gzip`; `zip` and `7z` are not installed, so this lab uses `tar` + gzip, which the lab setup allows.

**Prerequisites completed** *(brief notes)*
- [x] Read the `man` pages for the compression tools I used: `tar`, `gzip`
- [x] Verified the tools are installed with `which tar gzip zip 7z` (tar and gzip present; nothing needed installing)
- [x] Read how to decompress the format I created: `tar -xzvf enumeration.tar.gz`

**Naming scheme:** `NN_description.txt` (two-digit command number, short snake_case description). Every command writes to exactly one file.

**Elevation / substitutions policy:** Each command was run first as the standard user. Commands that needed `sudo` and any substituted tools are recorded in the table below and again in each command's entry.

---

## Task 1 - Enumeration

### Command Summary Table

| # | Description | Command (short) | Output File | Needed sudo? | Substituted tool / notes | MITRE ATT&CK |
|---|-------------|-----------------|-------------|--------------|--------------------------|--------------|
| 1 | Current user, groups, and privileges | `whoami; id; groups` | 01_user_groups_privs.txt | No | - | T1033, T1087.001 |
| 2 | Running processes | `ps aux` | 02_processes.txt | No | - | T1057 |
| 3 | Open network sockets and connections | `ss -tulpn` | 03_sockets.txt | No | - | T1049 |
| 4 | Running services | `systemctl list-units` | 04_services.txt | No | - | T1007 |
| 5 | All local user accounts | `cat /etc/passwd` | 05_users.txt | No | - | T1087.001 |
| 6 | All local groups | `cat /etc/group` | 06_groups.txt | No | - | T1069.001 |
| 7 | Users in the sudo (administrators) group | `getent group sudo` | 07_sudo_group.txt | No | - | T1069.001 |
| 8 | Network configuration (IP, gateway, DNS) | `ip a; ip route; cat resolv.conf` | 08_network_config.txt | No | - | T1016 |
| 9 | Firewall policies | `sudo iptables -L -n -v` | 09_firewall.txt | Yes | needs root; run as the sudo user | T1016 |
| 10 | ARP table | `ip neigh` | 10_arp.txt | No | - | T1016 |
| 11 | SMB sessions | `smbstatus (substitute: ss \| grep :445)` | 11_smb_sessions.txt | No | smbstatus not installed; substitute ss on port 445 | T1049 |
| 12 | System information | `uname -a; os-release; hostnamectl` | 12_system_info.txt | No | - | T1082 |
| 13 | Sudo privileges for the current account, including NOPASSWD entries | `sudo -l` | 13_sudo_privs.txt | Yes | prompts for own password | T1033, T1548.003 |
| 14 | Logged-in users, active sessions, and login history | `who -a; w; last -a; lastlog` | 14_logins.txt | No | - | T1033 |
| 15 | Shell command history left behind by local users | `ls hist files; cat .bash_history` | 15_shell_history.txt | No | - | T1552.003 |
| 16 | Environment variables of the current shell and running processes | `env; /proc/*/environ` | 16_environment.txt | No | - | T1082, T1552.001 |
| 17 | SUID and SGID binaries on the filesystem | `find / -perm -4000/-2000` | 17_suid_sgid.txt | No | errors discarded (2>/dev/null) | T1548.001 |
| 18 | File capabilities assigned to installed binaries | `getcap -r /` | 18_capabilities.txt | No | errors discarded (2>/dev/null) | T1548 |
| 19 | Scheduled tasks: cron jobs and systemd timers | `crontab -l; /etc/cron*; list-timers` | 19_scheduled_tasks.txt | No | - | T1053.003, T1053.006 |
| 20 | Installed security tools and EDR agents, and whether they are running | `ps \| grep (security tools); status auditd` | 20_security_tools.txt | No | - | T1518.001 |
| 21 | Installed software package inventory | `dpkg -l` | 21_packages.txt | No | - | T1518 |
| 22 | Kernel version and build information | `uname -r; /proc/version` | 22_kernel.txt | No | - | T1082 |
| 23 | Mounted filesystems and free disk space | `df -h; mount; findmnt` | 23_mounts_disk.txt | No | - | T1082 |
| 24 | SSH keys, authorized_keys files, and SSH client/server configuration | `~/.ssh; sshd_config; ssh_config` | 24_ssh.txt | No | - | T1552.004, T1021.004 |
| 25 | Password hash store - permissions and readability | `ls -l /etc/shadow; test -r` | 25_shadow_perms.txt | No | - | T1003.008 |
| 26 | Authentication events and failed login attempts in system logs | `sudo grep auth.log; sudo lastb` | 26_auth_logs.txt | Yes | needs root; run as the sudo user | T1654 |
| 27 | Running containers and container runtime socket permissions | `docker/podman ps -a; docker.sock` | 27_containers.txt | No | docker/podman not installed | T1613 |
| 28 | SELinux or AppArmor status | `getenforce; sestatus; aa-status` | 28_mac_status.txt | Yes | SELinux not installed; AppArmor checked; aa-status run as sudo user | T1518.001 |
| 29 | Exported NFS / network file shares | `/etc/exports; showmount -e` | 29_nfs_exports.txt | No | showmount not installed; no /etc/exports | T1135 |
| 30 | Hostname, FQDN, and configured domain membership | `hostname; hostname -f; dnsdomainname; resolv.conf` | 30_hostname_domain.txt | No | realm not installed | T1082 |
| 31 | World-writable files and directories in system locations | `find -perm -0002` | 31_world_writable.txt | No | errors discarded (2>/dev/null) | T1083 |
| 32 | Files opened by running processes, including deleted-but-still-open files | `sudo lsof -nP +L1; lsof -nP; /proc fd` | 32_open_files.txt | Yes | needs root; run as the sudo user | T1057, T1083 |

> **Reminder:** If a command is not installed, install it or document the alternative here (e.g., `netstat` -> `ss`, `ifconfig` -> `ip a`).

---

### Baseline Commands (1-12)

> **Note on screenshots:** Each command's output was redirected to a file by `enumerate.sh` (as the assignment requires), so the screenshots below show those output files opened in Notepad rather than the live terminal. The tab title in each screenshot shows the output file name, matching the files in `/tmp/enumeration/` and the submitted archive.


### 1. Current user, groups, and privileges

**Output file:** `01_user_groups_privs.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
{ whoami; id; groups; } > /tmp/enumeration/01_user_groups_privs.txt 2>&1
```

<!-- drag screenshots\screenshot_01_user_groups_privs.png here -->
![1 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T1033 (System Owner/User Discovery), T1087.001 (Account Discovery: Local Account)

---

### 2. Running processes

**Output file:** `02_processes.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
ps aux > /tmp/enumeration/02_processes.txt 2>&1
```

<!-- drag screenshots\screenshot_02_processes.png here -->
![2 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T1057 (Process Discovery)

---

### 3. Open network sockets and connections

**Output file:** `03_sockets.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
ss -tulpn > /tmp/enumeration/03_sockets.txt 2>&1
```

<!-- drag screenshots\screenshot_03_sockets.png here -->
![3 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T1049 (System Network Connections Discovery)

---

### 4. Running services

**Output file:** `04_services.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
systemctl list-units --type=service --state=running > /tmp/enumeration/04_services.txt 2>&1
```

<!-- drag screenshots\screenshot_04_services.png here -->
![4 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T1007 (System Service Discovery)

---

### 5. All local user accounts

**Output file:** `05_users.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
cat /etc/passwd > /tmp/enumeration/05_users.txt 2>&1
```

<!-- drag screenshots\screenshot_05_users.png here -->
![5 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T1087.001 (Account Discovery: Local Account)

---

### 6. All local groups

**Output file:** `06_groups.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
cat /etc/group > /tmp/enumeration/06_groups.txt 2>&1
```

<!-- drag screenshots\screenshot_06_groups.png here -->
![6 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T1069.001 (Permission Groups Discovery: Local Groups)

---

### 7. Users in the sudo (administrators) group

**Output file:** `07_sudo_group.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
getent group sudo > /tmp/enumeration/07_sudo_group.txt 2>&1
```

<!-- drag screenshots\screenshot_07_sudo_group.png here -->
![7 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T1069.001 (Permission Groups Discovery: Local Groups)

---

### 8. Network configuration (IP, gateway, DNS)

**Output file:** `08_network_config.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
{ ip a; ip route; cat /etc/resolv.conf; } > /tmp/enumeration/08_network_config.txt 2>&1
```

<!-- drag screenshots\screenshot_08_network_config.png here -->
![8 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T1016 (System Network Configuration Discovery)

---

### 9. Firewall policies

**Output file:** `09_firewall.txt` | **Elevation:** sudo required? ☐ No ☑ Yes (needs root; run as the sudo user)

**Command:**

```bash
sudo iptables -L -n -v > /tmp/enumeration/09_firewall.txt 2>&1
```

<!-- drag screenshots\screenshot_09_firewall.png here -->
![9 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T1016 (System Network Configuration Discovery)

---

### 10. ARP table

**Output file:** `10_arp.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
ip neigh > /tmp/enumeration/10_arp.txt 2>&1
```

<!-- drag screenshots\screenshot_10_arp.png here -->
![10 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T1016 (System Network Configuration Discovery)

---

### 11. SMB sessions

**Output file:** `11_smb_sessions.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
{
  if command -v smbstatus >/dev/null 2>&1; then smbstatus; else
    echo "smbstatus not installed - substitute: ss on port 445"
    ss -tn | grep ':445' || echo "no connections on port 445"
  fi
} > /tmp/enumeration/11_smb_sessions.txt 2>&1
```

<!-- drag screenshots\screenshot_11_smb_sessions.png here -->
![11 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T1049 (System Network Connections Discovery)

---

### 12. System information

**Output file:** `12_system_info.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
{ uname -a; cat /etc/os-release; hostnamectl; } > /tmp/enumeration/12_system_info.txt 2>&1
```

<!-- drag screenshots\screenshot_12_system_info.png here -->
![12 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T1082 (System Information Discovery)

---


### Threat Actor Tradecraft Commands (13-32)

Commands 13-32 were researched using man pages, GTFOBins, and MITRE ATT&CK (see Sources).

### 13. Sudo privileges for the current account, including NOPASSWD entries

**Output file:** `13_sudo_privs.txt` | **Elevation:** sudo required? ☐ No ☑ Yes (prompts for the user's own password; rule listing needs sudo)

**Command:**

```bash
sudo -l > /tmp/enumeration/13_sudo_privs.txt 2>&1
```

<!-- drag screenshots\screenshot_13_sudo_privs.png here -->
![13 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T1033 (System Owner/User Discovery), T1548.003 (Abuse Elevation Control Mechanism: Sudo and Sudo Caching)

---

### 14. Logged-in users, active sessions, and login history

**Output file:** `14_logins.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
{ who -a; w; last -a; lastlog; } > /tmp/enumeration/14_logins.txt 2>&1
```

<!-- drag screenshots\screenshot_14_logins.png here -->
![14 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T1033 (System Owner/User Discovery)

---

### 15. Shell command history left behind by local users

**Output file:** `15_shell_history.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
{
  ls -la ~ /home/*/ 2>&1 | grep -i hist
  echo "HISTFILE=$HISTFILE"
  cat /home/*/.bash_history ~/.bash_history 2>&1
  echo "(end of history search)"
} > /tmp/enumeration/15_shell_history.txt 2>&1
```

<!-- drag screenshots\screenshot_15_shell_history.png here -->
![15 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T1552.003 (Unsecured Credentials: Bash History)

---

### 16. Environment variables of the current shell and running processes

**Output file:** `16_environment.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
{ env; for p in /proc/[0-9]*/environ; do tr '\0' '\n' < "$p"; done; } > /tmp/enumeration/16_environment.txt 2>&1
```

<!-- drag screenshots\screenshot_16_environment.png here -->
![16 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T1082 (System Information Discovery), T1552.001 (Unsecured Credentials: Credentials In Files)

---

### 17. SUID and SGID binaries on the filesystem

**Output file:** `17_suid_sgid.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
find / -xdev \( -perm -4000 -o -perm -2000 \) -type f > /tmp/enumeration/17_suid_sgid.txt 2>/dev/null
```

<!-- drag screenshots\screenshot_17_suid_sgid.png here -->
![17 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T1548.001 (Abuse Elevation Control Mechanism: Setuid and Setgid)

---

### 18. File capabilities assigned to installed binaries

**Output file:** `18_capabilities.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
getcap -r / > /tmp/enumeration/18_capabilities.txt 2>/dev/null
```

<!-- drag screenshots\screenshot_18_capabilities.png here -->
![18 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T1548 (Abuse Elevation Control Mechanism)

---

### 19. Scheduled tasks: cron jobs and systemd timers

**Output file:** `19_scheduled_tasks.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
{ crontab -l; cat /etc/crontab; ls -la /etc/cron*; systemctl list-timers --all; } > /tmp/enumeration/19_scheduled_tasks.txt 2>&1
```

<!-- drag screenshots\screenshot_19_scheduled_tasks.png here -->
![19 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T1053.003 (Scheduled Task/Job: Cron), T1053.006 (Scheduled Task/Job: Systemd Timers)

---

### 20. Installed security tools and EDR agents, and whether they are running

**Output file:** `20_security_tools.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
{
  ps aux | grep -iE 'falcon|osquery|auditd|wazuh|clam|ossec|fail2ban|aide' | grep -v grep || echo "no security tool processes found"
  systemctl status auditd
} > /tmp/enumeration/20_security_tools.txt 2>&1
```

<!-- drag screenshots\screenshot_20_security_tools.png here -->
![20 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T1518.001 (Software Discovery: Security Software Discovery)

---

### 21. Installed software package inventory

**Output file:** `21_packages.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
dpkg -l > /tmp/enumeration/21_packages.txt 2>&1
```

<!-- drag screenshots\screenshot_21_packages.png here -->
![21 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T1518 (Software Discovery)

---

### 22. Kernel version and build information

**Output file:** `22_kernel.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
{ uname -r; cat /proc/version; } > /tmp/enumeration/22_kernel.txt 2>&1
```

<!-- drag screenshots\screenshot_22_kernel.png here -->
![22 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T1082 (System Information Discovery)

---

### 23. Mounted filesystems and free disk space

**Output file:** `23_mounts_disk.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
{ df -h; mount; findmnt; } > /tmp/enumeration/23_mounts_disk.txt 2>&1
```

<!-- drag screenshots\screenshot_23_mounts_disk.png here -->
![23 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T1082 (System Information Discovery)

---

### 24. SSH keys, authorized_keys files, and SSH client/server configuration

**Output file:** `24_ssh.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
{ ls -la ~/.ssh; cat ~/.ssh/authorized_keys; cat /etc/ssh/sshd_config /etc/ssh/ssh_config; } > /tmp/enumeration/24_ssh.txt 2>&1
```

<!-- drag screenshots\screenshot_24_ssh.png here -->
![24 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T1552.004 (Unsecured Credentials: Private Keys), T1021.004 (Remote Services: SSH)

---

### 25. Password hash store - permissions and readability

**Output file:** `25_shadow_perms.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
{ ls -l /etc/shadow; test -r /etc/shadow && echo readable || echo not readable; } > /tmp/enumeration/25_shadow_perms.txt 2>&1
```

<!-- drag screenshots\screenshot_25_shadow_perms.png here -->
![25 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T1003.008 (OS Credential Dumping: /etc/passwd and /etc/shadow)

---

### 26. Authentication events and failed login attempts in system logs

**Output file:** `26_auth_logs.txt` | **Elevation:** sudo required? ☐ No ☑ Yes (auth.log and lastb are root-only)

**Command:**

```bash
{ sudo grep -iE 'failed|invalid user|authentication failure' /var/log/auth.log; sudo lastb; } > /tmp/enumeration/26_auth_logs.txt 2>&1
```

<!-- drag screenshots\screenshot_26_auth_logs.png here -->
![26 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T1654 (Log Enumeration)

---

### 27. Running containers and container runtime socket permissions

**Output file:** `27_containers.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
{
  if command -v docker >/dev/null 2>&1; then docker ps -a; else echo "docker not installed"; fi
  if command -v podman >/dev/null 2>&1; then podman ps -a; else echo "podman not installed"; fi
  ls -l /var/run/docker.sock 2>&1
} > /tmp/enumeration/27_containers.txt 2>&1
```

<!-- drag screenshots\screenshot_27_containers.png here -->
![27 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T1613 (Container and Resource Discovery)

---

### 28. SELinux or AppArmor status

**Output file:** `28_mac_status.txt` | **Elevation:** sudo required? ☐ No ☑ Yes (aa-status needs root)

**Command:**

```bash
{
  if command -v getenforce >/dev/null 2>&1; then getenforce; else echo "SELinux (getenforce) not installed"; fi
  if command -v sestatus >/dev/null 2>&1; then sestatus; else echo "sestatus not installed"; fi
  echo "AppArmor enabled flag: $(cat /sys/module/apparmor/parameters/enabled 2>&1)"
  sudo aa-status
} > /tmp/enumeration/28_mac_status.txt 2>&1
```

<!-- drag screenshots\screenshot_28_mac_status.png here -->
![28 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T1518.001 (Software Discovery: Security Software Discovery)

---

### 29. Exported NFS / network file shares

**Output file:** `29_nfs_exports.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
{
  cat /etc/exports 2>&1
  if command -v showmount >/dev/null 2>&1; then showmount -e localhost; else echo "showmount not installed"; fi
} > /tmp/enumeration/29_nfs_exports.txt 2>&1
```

<!-- drag screenshots\screenshot_29_nfs_exports.png here -->
![29 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T1135 (Network Share Discovery)

---

### 30. Hostname, FQDN, and configured domain membership

**Output file:** `30_hostname_domain.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
{
  hostname; hostname -f; dnsdomainname
  grep -E '^(search|domain)' /etc/resolv.conf
  if command -v realm >/dev/null 2>&1; then realm list; else echo "realm not installed (host not domain-joined via realmd/sssd)"; fi
} > /tmp/enumeration/30_hostname_domain.txt 2>&1
```

<!-- drag screenshots\screenshot_30_hostname_domain.png here -->
![30 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T1082 (System Information Discovery)

---

### 31. World-writable files and directories in system locations

**Output file:** `31_world_writable.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
find /etc /usr /bin /sbin /opt /var -xdev -perm -0002 \( -type f -o -type d \) > /tmp/enumeration/31_world_writable.txt 2>/dev/null
```

<!-- drag screenshots\screenshot_31_world_writable.png here -->
![31 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T1083 (File and Directory Discovery)

---

### 32. Files opened by running processes, including deleted-but-still-open files

**Output file:** `32_open_files.txt` | **Elevation:** sudo required? ☐ No ☑ Yes (needs root; run as the sudo user)

**Command:**

```bash
{
  sudo lsof -nP +L1
  sudo lsof -nP
  echo "--- deleted-but-open files visible to this user via /proc ---"
  ls -l /proc/[0-9]*/fd 2>/dev/null | grep deleted
} > /tmp/enumeration/32_open_files.txt 2>&1
```

<!-- drag screenshots\screenshot_32_open_files.png here -->
![32 - screenshot](IMAGE-LINK)

**What the output reveals to an attacker:**

Write one paragraph interpreting *your actual output*. Name specific fields/values from your screenshot (usernames, UIDs, GIDs, group names, IPs, interface names, listening ports, file paths, service names, etc.), then say what the attacker does with each (escalate, move laterally, steal credentials, persist, evade defenses).

**MITRE ATT&CK:** T1057 (Process Discovery), T1083 (File and Directory Discovery)

---


## Additional Research - 5 LOLBin Commands

Five additional native Linux commands (not among the 32 above) that an attacker can use for host enumeration without dropping any tools on disk.

| # | Command (with flags) | Information gathered | Why an attacker wants it | MITRE ATT&CK |
|---|----------------------|----------------------|--------------------------|--------------|
| A1 | `lsmod` | Loaded kernel modules, their size, and what depends on them | Pick kernel exploits that match loaded drivers; spot security or rootkit-detection modules | T1082 |
| A2 | `cat /etc/hosts` | Static hostname-to-IP mappings | Find internal servers and their roles for lateral movement without scanning | T1018 |
| A3 | `systemd-detect-virt` | Whether the host is a VM, a container, or bare metal | Detect sandboxes; decide whether container-escape techniques apply | T1497.001 |
| A4 | `find / -name 'id_rsa*' -o -name '*.pem' 2>/dev/null` | Readable SSH private keys and PEM keys/certificates | Steal keys for passwordless access to other hosts and services | T1552.004 |
| A5 | `grep -rIl 'password' /etc 2>/dev/null` | Config files under /etc that mention a password | Jump straight to files likely holding reusable credentials | T1552.001 |

### A1. `lsmod`

**Command and flags:**

```bash
lsmod
```

| Flag | Meaning |
|------|---------|
| (none) | Reads `/proc/modules` and prints each loaded module with its size and the modules that use it |

**What information it gathers:** The list of kernel modules currently loaded: module name, memory size, use count, and dependent modules. This reveals which drivers and kernel features are active (filesystems, networking such as `wireguard` or `tun`, virtualization, security modules).

**Why an attacker wants it:** Many Linux privilege-escalation exploits target a specific kernel subsystem or driver, so knowing what is loaded (together with the kernel version from #22) narrows down which exploits can work. It also shows whether security or monitoring modules are present, and whether the attacker could load their own module (a classic rootkit persistence technique). Unusual modules can also reveal the host's role, such as VPN or storage nodes.

**Reference:** [man 8 lsmod](https://man7.org/linux/man-pages/man8/lsmod.8.html) | **MITRE ATT&CK:** T1082 (System Information Discovery)

![A1 - lsmod output](IMAGE-LINK)

---

### A2. `cat /etc/hosts`

**Command and flags:**

```bash
cat /etc/hosts
```

| Flag | Meaning |
|------|---------|
| (none) | Prints the static name-resolution file, which is checked before DNS |

**What information it gathers:** Hard-coded IP-to-hostname mappings. Administrators often add internal database, backup, monitoring, or management servers here so the host can reach them even without DNS.

**Why an attacker wants it:** It is a free, silent map of the systems this host talks to, often with descriptive names that reveal each server's role. The attacker gets lateral-movement targets without running a network scan, which would be noisy and likely to trigger IDS alerts. An attacker with root can also edit the file to redirect a hostname to a machine they control.

**Reference:** [man 5 hosts](https://man7.org/linux/man-pages/man5/hosts.5.html) | **MITRE ATT&CK:** T1018 (Remote System Discovery)

![A2 - /etc/hosts output](IMAGE-LINK)

---

### A3. `systemd-detect-virt`

**Command and flags:**

```bash
systemd-detect-virt
```

| Flag | Meaning |
|------|---------|
| (none) | Prints the detected virtualization technology (e.g. `kvm`, `vmware`, `lxc`, `docker`) or `none` for bare metal |

**What information it gathers:** Whether the shell is running inside a virtual machine, a container, or directly on hardware, and which technology is in use.

**Why an attacker wants it:** Malware checks for virtualization to avoid analysis sandboxes and only run on "real" targets. For a hands-on attacker, learning they are inside a container (for example LXC, which #12 reports for this host) means the real prize may be the container host, so they would look for container-escape paths such as exposed runtime sockets, privileged mounts, or kernel bugs.

**Reference:** [man 1 systemd-detect-virt](https://man7.org/linux/man-pages/man1/systemd-detect-virt.1.html) | **MITRE ATT&CK:** T1497.001 (Virtualization/Sandbox Evasion: System Checks)

![A3 - systemd-detect-virt output](IMAGE-LINK)

---

### A4. `find / -name 'id_rsa*' -o -name '*.pem' 2>/dev/null`

**Command and flags:**

```bash
find / -name 'id_rsa*' -o -name '*.pem' 2>/dev/null
```

| Flag | Meaning |
|------|---------|
| `/` | Start searching at the filesystem root |
| `-name 'id_rsa*'` | Match default RSA SSH key names (private key and `.pub`) |
| `-o` | Logical OR, so either name pattern matches |
| `-name '*.pem'` | Match PEM files (TLS keys/certificates, cloud keys) |
| `2>/dev/null` | Discard "Permission denied" errors so only results show |

**What information it gathers:** The paths of every SSH key and PEM file the current user can see, including keys left in other users' home directories, backup folders, or application directories.

**Why an attacker wants it:** A readable private key often allows passwordless SSH to other machines as the key's owner, giving lateral movement and persistence without cracking any password. PEM keys can let the attacker impersonate a web service or decrypt traffic. Finding keys is often faster and quieter than any exploit.

**Reference:** [man 1 find](https://man7.org/linux/man-pages/man1/find.1.html) | **MITRE ATT&CK:** T1552.004 (Unsecured Credentials: Private Keys)

![A4 - key search output](IMAGE-LINK)

---

### A5. `grep -rIl 'password' /etc 2>/dev/null`

**Command and flags:**

```bash
grep -rIl 'password' /etc 2>/dev/null
```

| Flag | Meaning |
|------|---------|
| `-r` | Search recursively through every file under `/etc` |
| `-I` | Skip binary files |
| `-l` | Print only the names of matching files, not the matching lines |
| `2>/dev/null` | Hide errors for files the user cannot read |

**What information it gathers:** A list of readable configuration files in `/etc` that contain the word "password", such as application, database, mail, or service configs.

**Why an attacker wants it:** Admins often hard-code credentials in config files, and passwords are frequently reused across services and accounts. This narrows thousands of files to a short list worth reading, which can lead to database access, another user's login, or root if a password is reused.

**Reference:** [man 1 grep](https://man7.org/linux/man-pages/man1/grep.1.html) | **MITRE ATT&CK:** T1552.001 (Unsecured Credentials: Credentials In Files)

![A5 - password search output](IMAGE-LINK)

---

## Enumeration Script

**Script file:** [`enumerate.sh`](LINK-TO-GITHUB-FILE)

*A single runnable bash script with all 32 commands, each redirecting to its own file in `/tmp/enumeration/`. It must run end to end with no manual steps and regenerate every submitted output file.*

```bash
#!/bin/bash
# SEC-335 Week 9 - Linux Host Enumeration
# Author: YOUR NAME   Date: YYYY-MM-DD
#
# Usage:
#   ./enumerate.sh              run all 32 commands as the standard lab user
#   ./enumerate.sh --sudo-only  run only the 4 commands that need root (#9, 26, 28, 32);
#                               run this as the SUDO user so those files get real output
# Output: one file per command in /tmp/enumeration/ (override with OUT=/path ./enumerate.sh)

OUT="${OUT:-/tmp/enumeration}"
mkdir -p "$OUT"

# Which items to run: all, or only the root-required ones
ONLY=""
[ "$1" = "--sudo-only" ] && ONLY="9 26 28 32"
want() { [ -z "$ONLY" ] || [[ " $ONLY " == *" $1 "* ]]; }
have() { command -v "$1" >/dev/null 2>&1; }

# 1. Current user, groups, and privileges
want 1 && { whoami; id; groups; } > "$OUT/01_user_groups_privs.txt" 2>&1

# 2. Running processes
want 2 && ps aux > "$OUT/02_processes.txt" 2>&1

# 3. Open network sockets and connections
want 3 && ss -tulpn > "$OUT/03_sockets.txt" 2>&1

# 4. Running services
want 4 && systemctl list-units --type=service --state=running > "$OUT/04_services.txt" 2>&1

# 5. All local user accounts
want 5 && cat /etc/passwd > "$OUT/05_users.txt" 2>&1

# 6. All local groups
want 6 && cat /etc/group > "$OUT/06_groups.txt" 2>&1

# 7. Users in the sudo (administrators) group
want 7 && getent group sudo > "$OUT/07_sudo_group.txt" 2>&1

# 8. Network configuration (IP, gateway, DNS)
want 8 && { ip a; ip route; cat /etc/resolv.conf; } > "$OUT/08_network_config.txt" 2>&1

# 9. Firewall policies
want 9 && sudo iptables -L -n -v > "$OUT/09_firewall.txt" 2>&1

# 10. ARP table
want 10 && ip neigh > "$OUT/10_arp.txt" 2>&1

# 11. SMB sessions
want 11 && {
  if have smbstatus; then smbstatus; else
    echo "smbstatus not installed - substitute: ss on port 445"
    ss -tn | grep ':445' || echo "no connections on port 445"
  fi
} > "$OUT/11_smb_sessions.txt" 2>&1

# 12. System information
want 12 && { uname -a; cat /etc/os-release; hostnamectl; } > "$OUT/12_system_info.txt" 2>&1

# 13. Sudo privileges for the current account, including NOPASSWD entries
want 13 && sudo -l > "$OUT/13_sudo_privs.txt" 2>&1

# 14. Logged-in users, active sessions, and login history
want 14 && { who -a; w; last -a; lastlog; } > "$OUT/14_logins.txt" 2>&1

# 15. Shell command history left behind by local users
want 15 && {
  ls -la ~ /home/*/ 2>&1 | grep -i hist
  echo "HISTFILE=$HISTFILE"
  cat /home/*/.bash_history ~/.bash_history 2>&1
  echo "(end of history search)"
} > "$OUT/15_shell_history.txt" 2>&1

# 16. Environment variables of the current shell and running processes
want 16 && { env; for p in /proc/[0-9]*/environ; do tr '\0' '\n' < "$p"; done; } > "$OUT/16_environment.txt" 2>&1

# 17. SUID and SGID binaries on the filesystem
want 17 && find / -xdev \( -perm -4000 -o -perm -2000 \) -type f > "$OUT/17_suid_sgid.txt" 2>/dev/null

# 18. File capabilities assigned to installed binaries
want 18 && getcap -r / > "$OUT/18_capabilities.txt" 2>/dev/null

# 19. Scheduled tasks: cron jobs and systemd timers
want 19 && { crontab -l; cat /etc/crontab; ls -la /etc/cron*; systemctl list-timers --all; } > "$OUT/19_scheduled_tasks.txt" 2>&1

# 20. Installed security tools and EDR agents, and whether they are running
want 20 && {
  ps aux | grep -iE 'falcon|osquery|auditd|wazuh|clam|ossec|fail2ban|aide' | grep -v grep || echo "no security tool processes found"
  systemctl status auditd
} > "$OUT/20_security_tools.txt" 2>&1

# 21. Installed software package inventory
want 21 && dpkg -l > "$OUT/21_packages.txt" 2>&1

# 22. Kernel version and build information
want 22 && { uname -r; cat /proc/version; } > "$OUT/22_kernel.txt" 2>&1

# 23. Mounted filesystems and free disk space
want 23 && { df -h; mount; findmnt; } > "$OUT/23_mounts_disk.txt" 2>&1

# 24. SSH keys, authorized_keys files, and SSH client/server configuration
want 24 && { ls -la ~/.ssh; cat ~/.ssh/authorized_keys; cat /etc/ssh/sshd_config /etc/ssh/ssh_config; } > "$OUT/24_ssh.txt" 2>&1

# 25. Password hash store - permissions and readability
want 25 && { ls -l /etc/shadow; test -r /etc/shadow && echo readable || echo not readable; } > "$OUT/25_shadow_perms.txt" 2>&1

# 26. Authentication events and failed login attempts in system logs
want 26 && { sudo grep -iE 'failed|invalid user|authentication failure' /var/log/auth.log; sudo lastb; } > "$OUT/26_auth_logs.txt" 2>&1

# 27. Running containers and container runtime socket permissions
want 27 && {
  if have docker; then docker ps -a; else echo "docker not installed"; fi
  if have podman; then podman ps -a; else echo "podman not installed"; fi
  ls -l /var/run/docker.sock 2>&1
} > "$OUT/27_containers.txt" 2>&1

# 28. SELinux or AppArmor status
want 28 && {
  if have getenforce; then getenforce; else echo "SELinux (getenforce) not installed"; fi
  if have sestatus; then sestatus; else echo "sestatus not installed"; fi
  echo "AppArmor enabled flag: $(cat /sys/module/apparmor/parameters/enabled 2>&1)"
  sudo aa-status
} > "$OUT/28_mac_status.txt" 2>&1

# 29. Exported NFS / network file shares
want 29 && {
  cat /etc/exports 2>&1
  if have showmount; then showmount -e localhost; else echo "showmount not installed"; fi
} > "$OUT/29_nfs_exports.txt" 2>&1

# 30. Hostname, FQDN, and configured domain membership
want 30 && {
  hostname; hostname -f; dnsdomainname
  grep -E '^(search|domain)' /etc/resolv.conf
  if have realm; then realm list; else echo "realm not installed (host not domain-joined via realmd/sssd)"; fi
} > "$OUT/30_hostname_domain.txt" 2>&1

# 31. World-writable files and directories in system locations
want 31 && find /etc /usr /bin /sbin /opt /var -xdev -perm -0002 \( -type f -o -type d \) > "$OUT/31_world_writable.txt" 2>/dev/null

# 32. Files opened by running processes, including deleted-but-still-open files
want 32 && {
  sudo lsof -nP +L1
  sudo lsof -nP
  echo "--- deleted-but-open files visible to this user via /proc ---"
  ls -l /proc/[0-9]*/fd 2>/dev/null | grep deleted
} > "$OUT/32_open_files.txt" 2>&1

echo "Done: $(ls -1 "$OUT"/*.txt | wc -l) output files in $OUT"
find "$OUT" -name '*.txt' -empty -print | sed 's/^/EMPTY FILE: /'
```

**Run and verify**

```bash
chmod +x enumerate.sh
./enumerate.sh                  # as the standard user: runs all 32 and overwrites the old files
./enumerate.sh --sudo-only      # as the sudo user: redoes #9, 26, 28, 32 with root output
ls -1 /tmp/enumeration | wc -l   # expect 32
find /tmp/enumeration -type f -empty   # expect no output (no empty files)
```

![script run - 32 files regenerated, none empty](IMAGE-LINK)

---

## Compression

**Tool used:** `tar` with gzip compression (`-z`). The setup check (`which tar gzip zip 7z`) showed only `tar` and `gzip` installed on ws-21, and the lab setup allows either tool, so all 32 output files were packed into one `.tar.gz` archive.

### Create the archive

```bash
rm -rf /tmp/submit
mkdir -p /tmp/submit && cp /tmp/enumeration/*.txt /tmp/submit/    # only the 32 output files, not the script
tar -czvf enumeration.tar.gz -C /tmp submit
mv ~/enumeration.tar.gz /tmp/enumeration.tar.gz
```

| Flag | Meaning |
|------|---------|
| `-c` | Create a new archive |
| `-z` | Compress the archive with gzip |
| `-v` | Verbose: list each file as it is added |
| `-f enumeration.tar.gz` | Name of the archive file to write |
| `-C /tmp submit` | Change to `/tmp` first, then add the `submit` folder (keeps paths short inside the archive) |

<!-- drag screenshot_compression_1_create.png here -->
![tar creating enumeration.tar.gz](IMAGE-LINK)

The verbose output lists each output file being added to `submit/` in the archive.

### Verify the archive

```bash
ls -lh /tmp/enumeration.tar.gz
tar -tzf /tmp/enumeration.tar.gz | wc -l
mkdir -p /tmp/extract_test && tar -xzf /tmp/enumeration.tar.gz -C /tmp/extract_test
diff -r /tmp/submit /tmp/extract_test/submit && echo "archive verified"
```

<!-- drag screenshot_compression_2_verify.png here -->
![archive listing, extraction, and diff check](IMAGE-LINK)

The archive is 65K. `tar -tzf` lists 33 entries (the `submit/` folder plus the 32 output files). It extracts cleanly, and `diff -r` finds no differences from the originals, which confirms the archive is complete and valid.

To extract: `tar -xzvf enumeration.tar.gz`

**Archive link:** [enumeration.tar.gz](LINK-TO-GITHUB-FILE)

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
- Man pages consulted: id, ps, ss, systemctl, getent, ip, iptables, hostnamectl, sudo, who, w, last, lastlog, find, getcap, crontab, dpkg, uname, df, mount, findmnt, sshd_config, lsof, aa-status, tar, gzip, lsmod, hosts, systemd-detect-virt, grep
- Other references: LIST
