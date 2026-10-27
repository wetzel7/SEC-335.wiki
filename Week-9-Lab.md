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

<img width="415" height="107" alt="image" src="https://github.com/user-attachments/assets/a940d35b-1dae-418c-a127-d2935e63b954" />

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

<img width="560" height="150" alt="image" src="https://github.com/user-attachments/assets/f608915a-f75b-4f19-8af6-bffc65de8fe6" />

**What the output reveals to an attacker:**

The output shows I am `bthomas` with `uid=1004` and `gid=1004`, and my only supplementary group is `lab` (GID `1011`). I am not in `sudo`, `adm`, `lxd`, or `docker`, so there is no one-step path to root from group membership alone, and the UID is not `0`. The custom `lab` group stands out: an attacker would next look for files and directories owned by or writable by `lab` (for example under `/opt/lab`), because a non-default group is often how admins grant extra access that can be abused.

**MITRE ATT&CK:** T1033 (System Owner/User Discovery), T1087.001 (Account Discovery: Local Account)

---

### 2. Running processes

**Output file:** `02_processes.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
ps aux > /tmp/enumeration/02_processes.txt 2>&1
```

<img width="1322" height="665" alt="image" src="https://github.com/user-attachments/assets/3928ffcb-a5d4-4a52-8d82-7f5b674a2a60" />

**What the output reveals to an attacker:**

The process list shows what the host is for and who runs it. `root` runs `/lib/systemd/systemd` as PID `1`, `apache2` (PID `231052` as root, workers as `www-data`), `sshd`, `cron`, and `rsyslogd`, while the `postgres` user runs a PostgreSQL 14 cluster using `/etc/postgresql/14/main/postgresql.conf`. The most valuable line is PID `258266`: `/opt/easytier/easytier-core -i 192.168.77.50 --network-name ws-21 --network-secret [redacted] -p tcp://108.x.x.156:20210`, running as root. The VPN's shared secret is passed on the command line, so any user can read it with `ps` and join the overlay network to reach other hosts. My own `bash /tmp/enumeration/enumerate.sh` and `ps aux` also appear, showing defenders could spot this activity the same way.

**MITRE ATT&CK:** T1057 (Process Discovery)

---

### 3. Open network sockets and connections

**Output file:** `03_sockets.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
ss -tulpn > /tmp/enumeration/03_sockets.txt 2>&1
```

<!-- drag screenshots\screenshot_03_sockets.png here -->
<img width="560" height="363" alt="image" src="https://github.com/user-attachments/assets/8f5ba1c7-d44d-4532-8a76-eff04c43f4e3" />

**What the output reveals to an attacker:**

`ss -tulpn` shows the host's listening attack surface. SSH listens on `0.0.0.0:22` and `[::]:22`, a web server on `*:443`, and an unknown service on `0.0.0.0:15888` that is worth fingerprinting. PostgreSQL listens only on `127.0.0.1:5432`, so it is hidden from the network but reachable now that I have a shell, which makes it a local pivot or credential target. Ports `11010`–`11013` (TCP and UDP) match the EasyTier VPN seen in #2, and `192.168.200.31%eth0:68` shows the host gets its address by DHCP. The Process column is empty because I ran this without root, so I cannot see which PID owns each port.

**MITRE ATT&CK:** T1049 (System Network Connections Discovery)

---

### 4. Running services

**Output file:** `04_services.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
systemctl list-units --type=service --state=running > /tmp/enumeration/04_services.txt 2>&1
```

<!-- drag screenshots\screenshot_04_services.png here -->
<img width="642" height="430" alt="image" src="https://github.com/user-attachments/assets/beb1458e-4f0b-41b0-bc21-dfbb6f300def" />

**What the output reveals to an attacker:**

Twenty services are running, including `apache2.service`, `postgresql@14-main.service`, `ssh.service`, `cron.service`, `rsyslog.service`, `snapd.service`, and `easytier.service`, whose description reads `EasyTier Client (ws-21 -> bigserver)`. That tells an attacker this workstation is tunneled to a host named `bigserver`, a likely next target. Apache plus PostgreSQL means a web application with a database, where config files often hold database credentials. Just as important is what is missing: there is no auditd, EDR, or other security agent among the running units, so there is little host-based monitoring to evade.

**MITRE ATT&CK:** T1007 (System Service Discovery)

---

### 5. All local user accounts

**Output file:** `05_users.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
cat /etc/passwd > /tmp/enumeration/05_users.txt 2>&1
```

<!-- drag screenshots\screenshot_05_users.png here -->
<img width="569" height="678" alt="image" src="https://github.com/user-attachments/assets/306846ef-3d22-4132-919d-7560c5314a3b" />

**What the output reveals to an attacker:**

`/etc/passwd` lists every account. `root` (UID `0`) has `/bin/bash`, and eleven human accounts with UIDs `1000`–`1010` (`ubuntu`, `tcarpenter`, `rnovelli`, `nkatz`, `bthomas`, `llyons`, `bcarver`, `zschultz`, `pgreen`, `ldekula`, `ggeorge`) all have home directories and `/bin/bash` login shells. This gives an attacker a ready-made username list for password spraying over SSH. The `postgres` service account (UID `112`) also has a `/bin/bash` shell, which is unusual and makes it a useful account if its password or the database is compromised. The `x` in the password field confirms the hashes live in `/etc/shadow` (see #25).

**MITRE ATT&CK:** T1087.001 (Account Discovery: Local Account)

---

### 6. All local groups

**Output file:** `06_groups.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
cat /etc/group > /tmp/enumeration/06_groups.txt 2>&1
```

<!-- drag screenshots\screenshot_06_groups.png here -->
<img width="560" height="762" alt="image" src="https://github.com/user-attachments/assets/9032c23d-657f-4455-9688-fa0e01ede3b7" />

**What the output reveals to an attacker:**

`/etc/group` shows which accounts hold privilege. `sudo:x:27:ubuntu,tcarpenter,rnovelli,nkatz` identifies the four administrators, and `adm:x:4:syslog,ubuntu` means `ubuntu` can also read system logs. `lxd:x:119:ubuntu` is significant because membership in `lxd` is commonly abused to start a privileged container and gain root. `shadow:x:42:` has no members, so no regular user can read password hashes. My account's custom group, `lab:x:1011:bthomas`, contains only me, which suggests the lab permissions under `/opt/lab` were made for this account.

**MITRE ATT&CK:** T1069.001 (Permission Groups Discovery: Local Groups)

---

### 7. Users in the sudo (administrators) group

**Output file:** `07_sudo_group.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
getent group sudo > /tmp/enumeration/07_sudo_group.txt 2>&1
```

<!-- drag screenshots\screenshot_07_sudo_group.png here -->
<img width="560" height="150" alt="image" src="https://github.com/user-attachments/assets/9c1d489d-2b12-47bf-b2d1-db36eda57402" />

**What the output reveals to an attacker:**

`getent group sudo` returns `sudo:x:27:ubuntu,tcarpenter,rnovelli,nkatz`. These four accounts can run commands as root, so they are the high-value targets: compromising any one of their passwords (for example through spraying, reuse, or a key left on disk) gives full control of the host. My account, `bthomas`, is not in the list, which confirms I need another escalation path, such as the restricted sudo rule found in #13.

**MITRE ATT&CK:** T1069.001 (Permission Groups Discovery: Local Groups)

---

### 8. Network configuration (IP, gateway, DNS)

**Output file:** `08_network_config.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
{ ip a; ip route; cat /etc/resolv.conf; } > /tmp/enumeration/08_network_config.txt 2>&1
```

<!-- drag screenshots\screenshot_08_network_config.png here -->
<img width="672" height="690" alt="image" src="https://github.com/user-attachments/assets/2028ae9c-9c5f-4374-89bd-1bb02a3978cf" />

**What the output reveals to an attacker:**

The host has two networks. `eth0@if308` has `192.168.200.31/24` from DHCP with the default route `via 192.168.200.1`, and its MAC `00:16:3e:42:e3:fc` uses the `00:16:3e` prefix typical of LXD containers. A second interface, `tun0`, holds `192.168.77.50/24` with a `192.168.77.0/24` route, which is the EasyTier overlay from #2 and #4. For an attacker, this host is a pivot point between the lab LAN and the VPN network. DNS goes through the local stub `nameserver 127.0.0.53` with `search lxd`, which again points to an LXD environment.

**MITRE ATT&CK:** T1016 (System Network Configuration Discovery)

---

### 9. Firewall policies

**Output file:** `09_firewall.txt` | **Elevation:** sudo required? ☐ No ☑ Yes (needs root; run as the sudo user)

**Command:**

```bash
sudo iptables -L -n -v > /tmp/enumeration/09_firewall.txt 2>&1
```

<!-- drag screenshots\screenshot_09_firewall.png here -->
<img width="684" height="201" alt="image" src="https://github.com/user-attachments/assets/a2e68664-d4fc-408b-9dde-5f7083e5e77a" />

**What the output reveals to an attacker:**

This required root, so I ran it as the sudo user `tcarpenter`. The `INPUT` and `OUTPUT` chains have `policy ACCEPT` with no rules, so the host does not filter any inbound or outbound traffic, and every listening port in #3 is reachable from the network. The only rule is in `FORWARD`: `DROP all -- wg0 * 0.0.0.0/0 0.0.0.0/0 /* sec335-wg-ctl */` with `0` packets, which blocks forwarding from a `wg0` interface that does not currently exist. An attacker learns there is no host firewall to bypass and outbound connections (for C2 or exfiltration) will not be blocked here.

**MITRE ATT&CK:** T1016 (System Network Configuration Discovery)

---

### 10. ARP table

**Output file:** `10_arp.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
ip neigh > /tmp/enumeration/10_arp.txt 2>&1
```

<!-- drag screenshots\screenshot_10_arp.png here -->
<img width="560" height="150" alt="image" src="https://github.com/user-attachments/assets/15fd3a0d-8f9d-4b0f-8484-ad650cf1825d" />

**What the output reveals to an attacker:**

The ARP table has a single entry: `192.168.200.1 dev eth0 lladdr 00:16:3e:8f:12:05 REACHABLE`. This is the default gateway from #8, and its `00:16:3e` MAC suggests it is the LXD host bridge rather than physical hardware. Only one neighbour means this host has not recently talked to other machines on the `192.168.200.0/24` subnet, so an attacker would need to scan or check the overlay network (#8) to find more targets.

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
<img width="560" height="150" alt="image" src="https://github.com/user-attachments/assets/125b0f02-e920-4c69-b00c-486b020d192d" />

**What the output reveals to an attacker:**

`smbstatus` is not installed, so I substituted `ss -tn | grep ':445'`, which returned `no connections on port 445`. Together with #3, which shows nothing listening on 445, this confirms the host runs no Samba/SMB service and has no SMB sessions. An attacker would cross SMB off as both a credential-theft source and a lateral-movement path for this host and focus on SSH, HTTPS, and the VPN instead.

**MITRE ATT&CK:** T1049 (System Network Connections Discovery)

---

### 12. System information

**Output file:** `12_system_info.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
{ uname -a; cat /etc/os-release; hostnamectl; } > /tmp/enumeration/12_system_info.txt 2>&1
```

<!-- drag screenshots\screenshot_12_system_info.png here -->
<img width="751" height="376" alt="image" src="https://github.com/user-attachments/assets/005e80a8-95b6-40d1-b0ad-fda092f5ce18" />

**What the output reveals to an attacker:**

`uname -a` and `hostnamectl` show hostname `ws-21`, `Ubuntu 22.04.5 LTS (Jammy Jellyfish)`, kernel `7.0.0-30-generic`, architecture `x86-64`, and, importantly, `Chassis: container` and `Virtualization: lxc`. Knowing the exact OS and kernel lets an attacker match public privilege-escalation exploits. Knowing it is an LXC container means the kernel is shared with the physical host, so a kernel exploit could become a container escape, and the real high-value target is the host underneath.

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
<img width="592" height="173" alt="image" src="https://github.com/user-attachments/assets/a7daa362-029e-4dd4-b2df-b23cd15d043d" />

**What the output reveals to an attacker:**

`sudo -l` shows `(ALL) NOPASSWD: /usr/bin/find /opt/lab/tools/*`. I can run `find` as root without a password, and the trailing wildcard lets me add arbitrary extra arguments. `find` is listed on GTFOBins because its `-exec` option runs any command, so this rule is effectively passwordless root. The Defaults (`env_reset`, `secure_path`, `use_pty`) limit environment tricks but do not stop `-exec`. This is the most direct privilege-escalation path found on the host.

**MITRE ATT&CK:** T1033 (System Owner/User Discovery), T1548.003 (Abuse Elevation Control Mechanism: Sudo and Sudo Caching)

---

### 14. Logged-in users, active sessions, and login history

**Output file:** `14_logins.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
{ who -a; w; last -a; lastlog; } > /tmp/enumeration/14_logins.txt 2>&1
```

<!-- drag screenshots\screenshot_14_logins.png here -->
<img width="560" height="762" alt="image" src="https://github.com/user-attachments/assets/4fabbd8e-4570-4a2f-8f05-02fb1b692c29" />

**What the output reveals to an attacker:**

`who -a`, `w`, `last`, and `lastlog` show the system booted `2026-10-04 21:56` and has been up 21 days. The only interactive user is me, `bthomas`, on `pts/1` from `184.x.x.135`, with an earlier session from `17:43` to `18:24`. `lastlog` shows every other account, including `root` and the sudo users, as `**Never logged in**`. An attacker learns that admins rarely log in interactively, so activity is unlikely to be noticed live, and that this account is the only one with a login trail to clean up.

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
<img width="611" height="569" alt="image" src="https://github.com/user-attachments/assets/2e233e6d-6e9a-41f9-bf5b-6de7cf93dace" />

**What the output reveals to an attacker:**

The search found one history file, `-rw------- bthomas bthomas 386 Oct 26 18:24 .bash_history`, and no history readable from other users' home directories. My own history shows `whoami`, `ip addr`, `mkdir -p /tmp/enumeration`, `vim /tmp/enumeration/enumerate.sh`, `tar -czvf enumeration.tar.gz`, and `scp` commands, which reveals my tools, file paths, and the archive I created. For an attacker this cuts both ways: other users' histories can leak passwords and hostnames, while their own history is evidence for defenders, which is why attackers often run `unset HISTFILE`. `HISTFILE=` is empty here only because the script runs non-interactively.

**MITRE ATT&CK:** T1552.003 (Unsecured Credentials: Bash History)

---

### 16. Environment variables of the current shell and running processes

**Output file:** `16_environment.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
{ env; for p in /proc/[0-9]*/environ; do tr '\0' '\n' < "$p"; done; } > /tmp/enumeration/16_environment.txt 2>&1
```

<!-- drag screenshots\screenshot_16_environment.png here -->
<img width="1453" height="762" alt="image" src="https://github.com/user-attachments/assets/bb47f746-8530-4833-b2e7-2d789dfce871" />

**What the output reveals to an attacker:**

My environment shows `USER=bthomas`, `HOME=/home/bthomas`, `SHELL=/bin/bash`, and `SSH_CONNECTION=184.x.x.135 33060 192.168.200.31 22`, which reveals both my source IP and the host's SSH address. The key finding is `PATH=/opt/lab/bin:/usr/local/sbin:...`: `/opt/lab/bin` comes first and is world-writable (#31), so anyone can drop a fake `ls`, `tar`, or `find` there and have it run instead of the real program by any user or script that inherits this PATH. Reading other processes' `/proc/*/environ` failed with `Permission denied`, so no other users' secrets were exposed, and my own variables held no credentials.

**MITRE ATT&CK:** T1082 (System Information Discovery), T1552.001 (Unsecured Credentials: Credentials In Files)

---

### 17. SUID and SGID binaries on the filesystem

**Output file:** `17_suid_sgid.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
find / -xdev \( -perm -4000 -o -perm -2000 \) -type f > /tmp/enumeration/17_suid_sgid.txt 2>/dev/null
```

<!-- drag screenshots\screenshot_17_suid_sgid.png here -->
<img width="560" height="378" alt="image" src="https://github.com/user-attachments/assets/fdd46dbd-151a-41b3-a75d-c620e3ea61cf" />

**What the output reveals to an attacker:**

Most results are standard SUID/SGID binaries such as `/usr/bin/sudo`, `/usr/bin/su`, `/usr/bin/passwd`, `/usr/bin/pkexec`, `/usr/bin/mount`, and `/usr/lib/openssh/ssh-keysign`; an attacker would check their versions for known exploits (for example `pkexec`). The one that does not belong is `/opt/lab/bin/python3`. A Python interpreter with the SUID bit is a well-known GTFOBins escalation because it can call `os.setuid(0)` and spawn a root shell. This search matches SUID or SGID, so the next step is `ls -l /opt/lab/bin/python3` to confirm which bit is set and the owner.

**MITRE ATT&CK:** T1548.001 (Abuse Elevation Control Mechanism: Setuid and Setgid)

---

### 18. File capabilities assigned to installed binaries

**Output file:** `18_capabilities.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
getcap -r / > /tmp/enumeration/18_capabilities.txt 2>/dev/null
```

<!-- drag screenshots\screenshot_18_capabilities.png here -->
<img width="1164" height="173" alt="image" src="https://github.com/user-attachments/assets/f01efcfc-4fb3-41b1-ae95-7a5ceea20de5" />

**What the output reveals to an attacker:**

`getcap` found seven binaries with file capabilities. `/usr/bin/ping` and `/usr/bin/mtr-packet` have `cap_net_raw=ep` and `gst-ptp-helper` has `cap_net_bind_service,cap_net_admin=ep`, all normal for those tools. `snap-confine` (three copies) has powerful capabilities such as `cap_sys_admin` and `cap_setuid`, but only in the permitted set (`=p`), which is expected for snapd. No interpreter or general-purpose tool has `cap_setuid` or `cap_dac_override`, so capabilities do not offer an easy escalation here, and the attacker would focus on the SUID `python3` (#17) and sudo rule (#13) instead.

**MITRE ATT&CK:** T1548 (Abuse Elevation Control Mechanism)

---

### 19. Scheduled tasks: cron jobs and systemd timers

**Output file:** `19_scheduled_tasks.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
{ crontab -l; cat /etc/crontab; ls -la /etc/cron*; systemctl list-timers --all; } > /tmp/enumeration/19_scheduled_tasks.txt 2>&1
```

<!-- drag screenshots\screenshot_19_scheduled_tasks.png here -->
<img width="641" height="760" alt="image" src="https://github.com/user-attachments/assets/5189d681-e47e-4d94-a29b-c0eadba8c542" />

**What the output reveals to an attacker:**

I have no personal crontab (`no crontab for bthomas`), and `/etc/crontab` only runs the standard `cron.hourly/daily/weekly/monthly` jobs. The interesting entries are three custom root-owned files in `/etc/cron.d`: `lab-agent`, `lab-backup`, and `lab-rotate`, all created `Oct 5 12:04`. Their names match the world-writable scripts `/opt/lab/bin/backup.sh` and `/opt/lab/scripts/rotate.sh` in #31. If these cron jobs run those scripts as root, any user can edit them and get root code execution the next time they run. The 15 systemd timers (`logrotate.timer`, `apt-daily.timer`, `phpsessionclean.timer`, etc.) are standard.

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
<img width="560" height="150" alt="image" src="https://github.com/user-attachments/assets/9049fec0-053d-4b2f-82e8-bba4890afe57" />

**What the output reveals to an attacker:**

The process search returned `no security tool processes found` for CrowdStrike Falcon, osquery, auditd, Wazuh, ClamAV, OSSEC, fail2ban, and AIDE, and `Unit auditd.service could not be found`. The host has no EDR, no file-integrity monitoring, no kernel audit logging, and no fail2ban to block SSH brute forcing. The only logging is `rsyslog` (#4), so an attacker can enumerate, escalate, and persist with little chance of detection, and only needs to worry about entries in `/var/log/auth.log` (#26).

**MITRE ATT&CK:** T1518.001 (Software Discovery: Security Software Discovery)

---

### 21. Installed software package inventory

**Output file:** `21_packages.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
dpkg -l > /tmp/enumeration/21_packages.txt 2>&1
```

<!-- drag screenshots\screenshot_21_packages.png here -->
<img width="1163" height="762" alt="image" src="https://github.com/user-attachments/assets/5aea4b00-c13f-4553-9d59-7f05dbccda2f" />

**What the output reveals to an attacker:**

`dpkg -l` lists `639` installed packages. Versions an attacker would check against known CVEs include `apache2 2.4.52-1ubuntu4.25`, `php8.1 8.1.2-1ubuntu2.28` (with `php8.1-pgsql` and `php8.1-mysql`), `postgresql-14 14.24`, `openssh-server 8.9p1-3ubuntu0.18`, `sudo 1.9.9-1ubuntu2.7`, and `pkexec 0.105-33ubuntu0.2`. Just as useful are the built-in tools for living off the land: `netcat-openbsd`, `curl`, `wget`, `git`, `python3`, `perl`, and `tcpdump`, which together allow file transfer, reverse shells, exfiltration, and traffic sniffing without uploading anything.

**MITRE ATT&CK:** T1518 (Software Discovery)

---

### 22. Kernel version and build information

**Output file:** `22_kernel.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
{ uname -r; cat /proc/version; } > /tmp/enumeration/22_kernel.txt 2>&1
```

<!-- drag screenshots\screenshot_22_kernel.png here -->
<img width="1303" height="150" alt="image" src="https://github.com/user-attachments/assets/3d08dd6c-1d9a-4d0e-9580-70fc4aa685d5" />

**What the output reveals to an attacker:**

The kernel is `7.0.0-30-generic`, `#30-Ubuntu SMP PREEMPT_DYNAMIC Fri Jul 31 18:22:54 UTC 2026`, built with `gcc 15.2.0`. This is much newer than the stock Ubuntu 22.04 kernel, which fits an LXC container (#12) using the physical host's kernel. The exact version and build date let an attacker check which kernel privilege-escalation CVEs are patched. Because the kernel is shared with the host, a working kernel exploit would also break out of the container.

**MITRE ATT&CK:** T1082 (System Information Discovery)

---

### 23. Mounted filesystems and free disk space

**Output file:** `23_mounts_disk.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
{ df -h; mount; findmnt; } > /tmp/enumeration/23_mounts_disk.txt 2>&1
```

<!-- drag screenshots\screenshot_23_mounts_disk.png here -->
<img width="847" height="762" alt="image" src="https://github.com/user-attachments/assets/4b8ddcb6-27fe-4945-8ede-2ffdbfbe3395" />
**What the output reveals to an attacker:**

`df -h` shows root (`/`) is `/dev/mapper/ubuntu--vg-ubuntu--lv`, `467G` with `233G` used (`53%`), plus snap squashfs mounts that are `100%` full by design. `mount` shows `/` is `ext4 (rw,relatime,idmapped)`, along with `lxcfs` mounts over `/proc/cpuinfo` and `/proc/meminfo` and a `/dev/.lxd-mounts` tmpfs. The `idmapped` root and lxcfs confirm an unprivileged LXD container, which makes escape harder because container root maps to an unprivileged host UID. The large LVM volume and `31G` `/dev/shm` also indicate the size of the underlying host, and there is plenty of space to stage data for exfiltration.

**MITRE ATT&CK:** T1082 (System Information Discovery)

---

### 24. SSH keys, authorized_keys files, and SSH client/server configuration

**Output file:** `24_ssh.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
{ ls -la ~/.ssh; cat ~/.ssh/authorized_keys; cat /etc/ssh/sshd_config /etc/ssh/ssh_config; } > /tmp/enumeration/24_ssh.txt 2>&1
```

<!-- drag screenshots\screenshot_24_ssh.png here -->
<img width="672" height="762" alt="image" src="https://github.com/user-attachments/assets/b4ac2332-eafa-40ec-be4b-a291bdbf1be7" />

**What the output reveals to an attacker:**

My account has no SSH keys (`ls: cannot access '/home/bthomas/.ssh'`), so there are no keys to steal, but an attacker could create `~/.ssh/authorized_keys` to keep access. `sshd_config` is mostly defaults: `#Port 22`, `#PermitRootLogin prohibit-password` (no root password logins), `KbdInteractiveAuthentication no`, `UsePAM yes`, `X11Forwarding yes`, and `Include /etc/ssh/sshd_config.d/*.conf`. `PasswordAuthentication` is not set here, and the `Failed password for bthomas` entry in #26 proves password logins are accepted, so the usernames from #5 can be sprayed over SSH. `HashKnownHosts yes` in `ssh_config` means saved host names are hashed, making it harder to see where users connect.

**MITRE ATT&CK:** T1552.004 (Unsecured Credentials: Private Keys), T1021.004 (Remote Services: SSH)

---

### 25. Password hash store - permissions and readability

**Output file:** `25_shadow_perms.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
{ ls -l /etc/shadow; test -r /etc/shadow && echo readable || echo not readable; } > /tmp/enumeration/25_shadow_perms.txt 2>&1
```

<!-- drag screenshots\screenshot_25_shadow_perms.png here -->
<img width="560" height="150" alt="image" src="https://github.com/user-attachments/assets/d5206f18-0a23-4465-a714-9c7f0a2b4e1a" />

**What the output reveals to an attacker:**

`ls -l` shows `-rw-r----- 1 root shadow 1958 Oct 5 10:45 /etc/shadow` and the test returned `not readable`. Only root and the `shadow` group can read the hashes, and #6 shows `shadow` has no members, so I cannot dump or crack passwords from this account. The permissions are correct. The `Oct 5 10:45` timestamp shows when the lab passwords were last changed. After escalating with #13 or #17, this file would be the attacker's first target for offline cracking.

**MITRE ATT&CK:** T1003.008 (OS Credential Dumping: /etc/passwd and /etc/shadow)

---

### 26. Authentication events and failed login attempts in system logs

**Output file:** `26_auth_logs.txt` | **Elevation:** sudo required? ☐ No ☑ Yes (auth.log and lastb are root-only)

**Command:**

```bash
{ sudo grep -iE 'failed|invalid user|authentication failure' /var/log/auth.log; sudo lastb; } > /tmp/enumeration/26_auth_logs.txt 2>&1
```

<!-- drag screenshots\screenshot_26_auth_logs.png here -->
<img width="1200" height="187" alt="image" src="https://github.com/user-attachments/assets/baa1af2a-243c-4f51-bbc2-91f3c6452448" />

**What the output reveals to an attacker:**

This needed root, so I ran it as `tcarpenter`. `auth.log` recorded `pam_unix(sshd:auth): authentication failure ... rhost=184.x.x.135 user=bthomas` and `Failed password for bthomas ... port 46458 ssh2` at `17:43`, which proves SSH password authentication is enabled. It also logged my enumeration: `sudo: bthomas : command not allowed ; ... COMMAND=/usr/bin/grep ... /var/log/auth.log` at `17:55:53` and `18:47:38`, and `tcarpenter` running the same `grep` at `18:48:34` from `PWD=/home/bthomas`. `lastb` shows one bad login (`ssh:notty`). An attacker learns the logs capture denied sudo attempts and user switches, so they would need root to clean `auth.log` and `btmp`.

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
<img width="560" height="150" alt="image" src="https://github.com/user-attachments/assets/3b6073b1-553b-4d7f-8e60-de2dab6cf7a7" />

**What the output reveals to an attacker:**

`docker` and `podman` are `not installed` and `/var/run/docker.sock` does not exist, so the common container-runtime escalations (docker group membership or a writable socket) do not apply. The host is itself an LXC/LXD container (#12, #23), so instead an attacker would look at the `lxd` group, which contains `ubuntu` (#6): compromising that account could allow launching a privileged container to gain root.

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
<img width="560" height="762" alt="image" src="https://github.com/user-attachments/assets/07008a58-705c-4c12-8324-d2f487c3f393" />

**What the output reveals to an attacker:**

This required root for `aa-status`, so I ran it as `tcarpenter`. SELinux is `not installed`, while AppArmor is enabled (`AppArmor enabled flag: Y`) with `38 profiles` loaded, all in enforce mode (e.g., `/usr/bin/man`, `tcpdump`, `/{,usr/}sbin/dhclient`, `snap.lxd.*`). However, `0 processes have profiles defined`, meaning none of the running services (`apache2`, `postgres`, `sshd`, `easytier-core`) is confined. If an attacker compromises any of them, AppArmor will not restrict what that process can read or execute.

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
<img width="560" height="150" alt="image" src="https://github.com/user-attachments/assets/e9b233e6-e1fd-4b27-bc47-f669b4f21485" />

**What the output reveals to an attacker:**

`cat` returned `/etc/exports: No such file or directory` and `showmount` is `not installed`, so this host exports no NFS shares. There is no misconfigured share such as `no_root_squash` to exploit and no shared storage to pivot through, so an attacker would move on to the more promising paths in #13, #17, and #19.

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
<img width="560" height="150" alt="image" src="https://github.com/user-attachments/assets/7a6485d1-42b3-4bcc-a338-bb4626b38c02" />

**What the output reveals to an attacker:**

`hostname` and `hostname -f` both return `ws-21`, `dnsdomainname` returns nothing, and `/etc/resolv.conf` has only `search lxd`. `realm` is `not installed`, so the host is not joined to an Active Directory or Kerberos domain. There are no domain credentials or Kerberos tickets to harvest; lateral movement would rely on local accounts and SSH. The `ws-21` name suggests a numbered set of lab workstations (`ws-01`, `ws-02`, …) that likely share the same setup and weaknesses.

**MITRE ATT&CK:** T1082 (System Information Discovery)

---

### 31. World-writable files and directories in system locations

**Output file:** `31_world_writable.txt` | **Elevation:** sudo required? ☑ No ☐ Yes (explain: ___)

**Command:**

```bash
find /etc /usr /bin /sbin /opt /var -xdev -perm -0002 \( -type f -o -type d \) > /tmp/enumeration/31_world_writable.txt 2>/dev/null
```

<!-- drag screenshots\screenshot_31_world_writable.png here -->
<img width="560" height="173" alt="image" src="https://github.com/user-attachments/assets/1d74e092-1df0-47ff-9db2-add81cee2e42" />

**What the output reveals to an attacker:**

Seven system locations are world-writable. `/var/tmp`, `/var/crash`, and `/var/lib/php/sessions` are expected. The dangerous ones are `/etc/update-motd.d`, whose scripts Ubuntu runs as root at every SSH login (dropping a script there means root code execution on the next login), `/opt/lab/bin`, which is first in `PATH` (#16) and holds SUID `python3` (#17), and the scripts `/opt/lab/bin/backup.sh` and `/opt/lab/scripts/rotate.sh`, which match the `lab-backup` and `lab-rotate` cron jobs (#19). Any of these gives a low-privileged user a likely path to root.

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
<img width="951" height="762" alt="image" src="https://github.com/user-attachments/assets/5d4a003e-c661-467e-b4fc-c45405d93831" />

**What the output reveals to an attacker:**

This needed root, so I ran it as `tcarpenter`. `lsof -nP +L1` shows binaries deleted while still running: `snapfuse` (PIDs `105`, `109`, `113`, `16075`) running a deleted `/usr/bin/snapfuse`, and `systemd-logind` (PID `408`) running a deleted `/usr/lib/systemd/systemd-logind`, meaning packages were updated without restarting those services (matching the "System restart required" banner). `apache2` (PID `231052` as root and `www-data` workers) holds `/tmp/.ZendSem.B9aX8S (deleted)`, a normal PHP opcache semaphore. An attacker notes the stale processes may still run vulnerable code, and that deleted-but-open files can be recovered from `/proc/<PID>/fd`; defenders hunt for the same pattern because malware uses it to hide.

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
