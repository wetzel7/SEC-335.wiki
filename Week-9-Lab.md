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
| GitHub repo path for outputs | [All 32 output files (wetzel7/SEC-335)](https://github.com/wetzel7/SEC-335) (also bundled as [outputfiles.zip](https://github.com/wetzel7/SEC-335/blob/main/outputfiles.zip)) |

**Setup commands**

```bash
mkdir -p /tmp/enumeration
which tar gzip zip 7z
```

<img width="415" height="107" alt="image" src="https://github.com/user-attachments/assets/a940d35b-1dae-418c-a127-d2935e63b954" />

`which` found `/usr/bin/tar` and `/usr/bin/gzip`; `zip` and `7z` are not installed, so this lab uses `tar` + gzip, which the lab setup allows.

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

---

### Baseline Commands (1-12)

> **Note on screenshots:** Each command's output was redirected to a file by `enumerate.sh` (as the assignment requires), so the screenshots below show those output files opened in Notepad rather than the live terminal. The tab title in each screenshot shows the output file name, matching the files in `/tmp/enumeration/` and the submitted archive.

### 1. Current user, groups, and privileges

**Output file:** `01_user_groups_privs.txt` | **Sudo required:** No

**Command:**

```bash
{ whoami; id; groups; } > /tmp/enumeration/01_user_groups_privs.txt 2>&1
```

<img width="560" height="150" alt="image" src="https://github.com/user-attachments/assets/f608915a-f75b-4f19-8af6-bffc65de8fe6" />

**What the output reveals to an attacker:**

I'm `bthomas` with `uid=1004` and `gid=1004`, and my only supplementary group is `lab` (GID `1011`). I'm not in `sudo`, `adm`, `lxd`, or `docker`, and the UID isn't `0`, so group membership alone doesn't get me to root. The `lab` group is worth following up on. It isn't a default group, so an attacker would next look for files and directories owned by or writable by `lab` (for example under `/opt/lab`), since admins often hand out extra access through a custom group.

**MITRE ATT&CK:** T1033 (System Owner/User Discovery), T1087.001 (Account Discovery: Local Account)

---

### 2. Running processes

**Output file:** `02_processes.txt` | **Sudo required:** No

**Command:**

```bash
ps aux > /tmp/enumeration/02_processes.txt 2>&1
```

<img width="1322" height="665" alt="image" src="https://github.com/user-attachments/assets/3928ffcb-a5d4-4a52-8d82-7f5b674a2a60" />

**What the output reveals to an attacker:**

The process list shows what the host does and who runs it. `root` runs `/lib/systemd/systemd` as PID `1`, plus `apache2` (PID `231052`, with workers as `www-data`), `sshd`, `cron`, and `rsyslogd`. The `postgres` user runs a PostgreSQL 14 cluster from `/etc/postgresql/14/main/postgresql.conf`. PID `258266` is the one to note: `/opt/easytier/easytier-core -i 192.168.77.50 --network-name ws-21 --network-secret [redacted] -p tcp://108.x.x.156:20210`, running as root. The VPN's shared secret is on the command line, so any user can read it with `ps` and use it to join the overlay network and reach other hosts. My own `bash /tmp/enumeration/enumerate.sh` and `ps aux` show up too, so a defender checking processes would see this activity.

**MITRE ATT&CK:** T1057 (Process Discovery)

---

### 3. Open network sockets and connections

**Output file:** `03_sockets.txt` | **Sudo required:** No

**Command:**

```bash
ss -tulpn > /tmp/enumeration/03_sockets.txt 2>&1
```

<img width="560" height="363" alt="image" src="https://github.com/user-attachments/assets/8f5ba1c7-d44d-4532-8a76-eff04c43f4e3" />

**What the output reveals to an attacker:**

`ss -tulpn` lists what's listening. SSH is on `0.0.0.0:22` and `[::]:22`, a web server is on `*:443`, and an unknown service is on `0.0.0.0:15888`, which I'd want to fingerprint. PostgreSQL listens only on `127.0.0.1:5432`. It can't be reached from the network, but I can reach it from this shell, so it's a local target for credentials or a pivot. Ports `11010`–`11013` (TCP and UDP) belong to the EasyTier VPN from #2, and `192.168.200.31%eth0:68` means the host gets its address from DHCP. The Process column is blank because I ran this without root, so I can't see which PID owns each port.

**MITRE ATT&CK:** T1049 (System Network Connections Discovery)

---

### 4. Running services

**Output file:** `04_services.txt` | **Sudo required:** No

**Command:**

```bash
systemctl list-units --type=service --state=running > /tmp/enumeration/04_services.txt 2>&1
```

<img width="642" height="430" alt="image" src="https://github.com/user-attachments/assets/beb1458e-4f0b-41b0-bc21-dfbb6f300def" />

**What the output reveals to an attacker:**

Twenty services are running, including `apache2.service`, `postgresql@14-main.service`, `ssh.service`, `cron.service`, `rsyslog.service`, `snapd.service`, and `easytier.service`, described as `EasyTier Client (ws-21 -> bigserver)`. So this workstation has a tunnel to a host called `bigserver`, which would be a good next target. Apache and PostgreSQL together point to a web application backed by a database, and its config files may hold database credentials. No auditd, EDR, or other security agent is running, so there's little host monitoring to avoid.

**MITRE ATT&CK:** T1007 (System Service Discovery)

---

### 5. All local user accounts

**Output file:** `05_users.txt` | **Sudo required:** No

**Command:**

```bash
cat /etc/passwd > /tmp/enumeration/05_users.txt 2>&1
```

<img width="569" height="678" alt="image" src="https://github.com/user-attachments/assets/306846ef-3d22-4132-919d-7560c5314a3b" />

**What the output reveals to an attacker:**

`/etc/passwd` lists every account. `root` (UID `0`) uses `/bin/bash`, and eleven human accounts with UIDs `1000`–`1010` (`ubuntu`, `tcarpenter`, `rnovelli`, `nkatz`, `bthomas`, `llyons`, `bcarver`, `zschultz`, `pgreen`, `ldekula`, `ggeorge`) have home directories and `/bin/bash` login shells. That's a username list for password spraying over SSH. The `postgres` service account (UID `112`) also has a `/bin/bash` shell, which is unusual, and makes the account worth going after if its password or the database is compromised. The `x` in the password field means the hashes are stored in `/etc/shadow` (see #25).

**MITRE ATT&CK:** T1087.001 (Account Discovery: Local Account)

---

### 6. All local groups

**Output file:** `06_groups.txt` | **Sudo required:** No

**Command:**

```bash
cat /etc/group > /tmp/enumeration/06_groups.txt 2>&1
```

<img width="560" height="762" alt="image" src="https://github.com/user-attachments/assets/9032c23d-657f-4455-9688-fa0e01ede3b7" />

**What the output reveals to an attacker:**

`/etc/group` shows which accounts hold privilege. `sudo:x:27:ubuntu,tcarpenter,rnovelli,nkatz` names the four administrators, and `adm:x:4:syslog,ubuntu` lets `ubuntu` read system logs as well. `lxd:x:119:ubuntu` matters because `lxd` members can start a privileged container and get root. `shadow:x:42:` is empty, so no regular user can read password hashes. My group, `lab:x:1011:bthomas`, contains only my account, so the lab permissions under `/opt/lab` were probably set up for it.

**MITRE ATT&CK:** T1069.001 (Permission Groups Discovery: Local Groups)

---

### 7. Users in the sudo (administrators) group

**Output file:** `07_sudo_group.txt` | **Sudo required:** No

**Command:**

```bash
getent group sudo > /tmp/enumeration/07_sudo_group.txt 2>&1
```

<img width="560" height="150" alt="image" src="https://github.com/user-attachments/assets/9c1d489d-2b12-47bf-b2d1-db36eda57402" />

**What the output reveals to an attacker:**

`getent group sudo` returns `sudo:x:27:ubuntu,tcarpenter,rnovelli,nkatz`. These four accounts can run commands as root, so getting any one of their passwords (through spraying, reuse, or a key left on disk) gives full control of the host. `bthomas` isn't on the list, so I need another way to escalate, such as the sudo rule in #13.

**MITRE ATT&CK:** T1069.001 (Permission Groups Discovery: Local Groups)

---

### 8. Network configuration (IP, gateway, DNS)

**Output file:** `08_network_config.txt` | **Sudo required:** No

**Command:**

```bash
{ ip a; ip route; cat /etc/resolv.conf; } > /tmp/enumeration/08_network_config.txt 2>&1
```

<img width="672" height="690" alt="image" src="https://github.com/user-attachments/assets/2028ae9c-9c5f-4374-89bd-1bb02a3978cf" />

**What the output reveals to an attacker:**

The host is on two networks. `eth0@if308` has `192.168.200.31/24` from DHCP with a default route `via 192.168.200.1`, and its MAC `00:16:3e:42:e3:fc` has the `00:16:3e` prefix LXD uses for containers. `tun0` has `192.168.77.50/24` and a route to `192.168.77.0/24`; that's the EasyTier overlay from #2 and #4. An attacker could use this host to pivot between the lab LAN and the VPN network. DNS goes to the local stub at `nameserver 127.0.0.53` with `search lxd`, another sign of LXD.

**MITRE ATT&CK:** T1016 (System Network Configuration Discovery)

---

### 9. Firewall policies

**Output file:** `09_firewall.txt` | **Sudo required:** Yes (needs root; run as the sudo user)

**Command:**

```bash
sudo iptables -L -n -v > /tmp/enumeration/09_firewall.txt 2>&1
```

<img width="684" height="201" alt="image" src="https://github.com/user-attachments/assets/a2e68664-d4fc-408b-9dde-5f7083e5e77a" />

**What the output reveals to an attacker:**

This needed root, so I ran it as the sudo user `tcarpenter`. The `INPUT` and `OUTPUT` chains have `policy ACCEPT` and no rules, so nothing in or out is filtered and every listening port from #3 is reachable from the network. The only rule is in `FORWARD`: `DROP all -- wg0 * 0.0.0.0/0 0.0.0.0/0 /* sec335-wg-ctl */` with `0` packets. It drops forwarded traffic from `wg0`, an interface that doesn't exist right now. There's no host firewall to get around, and outbound traffic for C2 or exfiltration won't be blocked here.

**MITRE ATT&CK:** T1016 (System Network Configuration Discovery)

---

### 10. ARP table

**Output file:** `10_arp.txt` | **Sudo required:** No

**Command:**

```bash
ip neigh > /tmp/enumeration/10_arp.txt 2>&1
```

<img width="560" height="150" alt="image" src="https://github.com/user-attachments/assets/15fd3a0d-8f9d-4b0f-8484-ad650cf1825d" />

**What the output reveals to an attacker:**

The ARP table has one entry: `192.168.200.1 dev eth0 lladdr 00:16:3e:8f:12:05 REACHABLE`. That's the default gateway from #8, and the `00:16:3e` MAC suggests it's the LXD host bridge rather than physical hardware. With only one neighbor, this host hasn't talked to other machines on `192.168.200.0/24` recently, so finding more targets would mean scanning or looking at the overlay network (#8).

**MITRE ATT&CK:** T1016 (System Network Configuration Discovery)

---

### 11. SMB sessions

**Output file:** `11_smb_sessions.txt` | **Sudo required:** No

**Command:**

```bash
{
  if command -v smbstatus >/dev/null 2>&1; then smbstatus; else
    echo "smbstatus not installed - substitute: ss on port 445"
    ss -tn | grep ':445' || echo "no connections on port 445"
  fi
} > /tmp/enumeration/11_smb_sessions.txt 2>&1
```

<img width="560" height="150" alt="image" src="https://github.com/user-attachments/assets/125b0f02-e920-4c69-b00c-486b020d192d" />

**What the output reveals to an attacker:**

`smbstatus` isn't installed, so I used `ss -tn | grep ':445'` instead, which returned `no connections on port 445`. #3 also shows nothing listening on 445, so the host runs no Samba/SMB service and has no SMB sessions. SMB is out as a source of credentials or a route for lateral movement from this host, which leaves SSH, HTTPS, and the VPN.

**MITRE ATT&CK:** T1049 (System Network Connections Discovery)

---

### 12. System information

**Output file:** `12_system_info.txt` | **Sudo required:** No

**Command:**

```bash
{ uname -a; cat /etc/os-release; hostnamectl; } > /tmp/enumeration/12_system_info.txt 2>&1
```

<img width="751" height="376" alt="image" src="https://github.com/user-attachments/assets/005e80a8-95b6-40d1-b0ad-fda092f5ce18" />

**What the output reveals to an attacker:**

`uname -a` and `hostnamectl` show hostname `ws-21`, `Ubuntu 22.04.5 LTS (Jammy Jellyfish)`, kernel `7.0.0-30-generic`, architecture `x86-64`, and also `Chassis: container` and `Virtualization: lxc`. With the exact OS and kernel, an attacker can look up matching public privilege-escalation exploits. Because this is an LXC container, it shares the physical host's kernel, so a kernel exploit could also break out of the container and reach the host underneath.

**MITRE ATT&CK:** T1082 (System Information Discovery)

---

### Threat Actor Tradecraft Commands (13-32)

Commands 13-32 were researched using man pages, GTFOBins, and MITRE ATT&CK (see Sources).

### 13. Sudo privileges for the current account, including NOPASSWD entries

**Output file:** `13_sudo_privs.txt` | **Sudo required:** Yes (prompts for the user's own password; rule listing needs sudo)

**Command:**

```bash
sudo -l > /tmp/enumeration/13_sudo_privs.txt 2>&1
```

<img width="592" height="173" alt="image" src="https://github.com/user-attachments/assets/a7daa362-029e-4dd4-b2df-b23cd15d043d" />

**What the output reveals to an attacker:**

`sudo -l` shows `(ALL) NOPASSWD: /usr/bin/find /opt/lab/tools/*`. I can run `find` as root without a password, and the wildcard at the end lets me pass extra arguments. `find` is on GTFOBins because `-exec` runs any command, so this rule amounts to passwordless root. The Defaults (`env_reset`, `secure_path`, `use_pty`) block environment tricks but not `-exec`. Of everything I found on this host, this is the most direct way to root.

**MITRE ATT&CK:** T1033 (System Owner/User Discovery), T1548.003 (Abuse Elevation Control Mechanism: Sudo and Sudo Caching)

---

### 14. Logged-in users, active sessions, and login history

**Output file:** `14_logins.txt` | **Sudo required:** No

**Command:**

```bash
{ who -a; w; last -a; lastlog; } > /tmp/enumeration/14_logins.txt 2>&1
```

<img width="560" height="762" alt="image" src="https://github.com/user-attachments/assets/4fabbd8e-4570-4a2f-8f05-02fb1b692c29" />

**What the output reveals to an attacker:**

`who -a`, `w`, `last`, and `lastlog` show the system booted at `2026-10-04 21:56` and has been up 21 days. I'm the only interactive user (`bthomas` on `pts/1` from `184.x.x.135`), with an earlier session from `17:43` to `18:24`. `lastlog` shows every other account, including `root` and the sudo users, as `**Never logged in**`. Admins don't log in interactively, so nobody is likely to notice activity as it happens, and my account is the only one with a login trail to clean up.

**MITRE ATT&CK:** T1033 (System Owner/User Discovery)

---

### 15. Shell command history left behind by local users

**Output file:** `15_shell_history.txt` | **Sudo required:** No

**Command:**

```bash
{
  ls -la ~ /home/*/ 2>&1 | grep -i hist
  echo "HISTFILE=$HISTFILE"
  cat /home/*/.bash_history ~/.bash_history 2>&1
  echo "(end of history search)"
} > /tmp/enumeration/15_shell_history.txt 2>&1
```

<img width="611" height="569" alt="image" src="https://github.com/user-attachments/assets/2e233e6d-6e9a-41f9-bf5b-6de7cf93dace" />

**What the output reveals to an attacker:**

The search found one history file, `-rw------- bthomas bthomas 386 Oct 26 18:24 .bash_history`, and nothing readable in other users' home directories. My own history shows `whoami`, `ip addr`, `mkdir -p /tmp/enumeration`, `vim /tmp/enumeration/enumerate.sh`, `tar -czvf enumeration.tar.gz`, and `scp` commands, which give away my tools, file paths, and the archive I made. Other users' histories can leak passwords and hostnames, but an attacker's own history is evidence for defenders, so attackers often run `unset HISTFILE`. `HISTFILE=` is empty here only because the script runs non-interactively.

**MITRE ATT&CK:** T1552.003 (Unsecured Credentials: Bash History)

---

### 16. Environment variables of the current shell and running processes

**Output file:** `16_environment.txt` | **Sudo required:** No

**Command:**

```bash
{ env; for p in /proc/[0-9]*/environ; do tr '\0' '\n' < "$p"; done; } > /tmp/enumeration/16_environment.txt 2>&1
```

<img width="1453" height="762" alt="image" src="https://github.com/user-attachments/assets/bb47f746-8530-4833-b2e7-2d789dfce871" />

**What the output reveals to an attacker:**

My environment shows `USER=bthomas`, `HOME=/home/bthomas`, `SHELL=/bin/bash`, and `SSH_CONNECTION=184.x.x.135 33060 192.168.200.31 22`, which gives both my source IP and the host's SSH address. The important line is `PATH=/opt/lab/bin:/usr/local/sbin:...`. `/opt/lab/bin` comes first and is world-writable (#31), so anyone can put a fake `ls`, `tar`, or `find` there, and it will run in place of the real program for any user or script that uses this PATH. Reading other processes' `/proc/*/environ` failed with `Permission denied`, so no other users' secrets came out, and my own variables had no credentials in them.

**MITRE ATT&CK:** T1082 (System Information Discovery), T1552.001 (Unsecured Credentials: Credentials In Files)

---

### 17. SUID and SGID binaries on the filesystem

**Output file:** `17_suid_sgid.txt` | **Sudo required:** No

**Command:**

```bash
find / -xdev \( -perm -4000 -o -perm -2000 \) -type f > /tmp/enumeration/17_suid_sgid.txt 2>/dev/null
```

<img width="560" height="378" alt="image" src="https://github.com/user-attachments/assets/fdd46dbd-151a-41b3-a75d-c620e3ea61cf" />

**What the output reveals to an attacker:**

Most results are the usual SUID/SGID binaries, such as `/usr/bin/sudo`, `/usr/bin/su`, `/usr/bin/passwd`, `/usr/bin/pkexec`, `/usr/bin/mount`, and `/usr/lib/openssh/ssh-keysign`. An attacker would check their versions for known exploits (`pkexec`, for example). `/opt/lab/bin/python3` doesn't belong here. A SUID Python interpreter is a known GTFOBins escalation, since it can call `os.setuid(0)` and start a root shell. The search matches either SUID or SGID, so the next step is `ls -l /opt/lab/bin/python3` to see which bit is set and who owns the file.

**MITRE ATT&CK:** T1548.001 (Abuse Elevation Control Mechanism: Setuid and Setgid)

---

### 18. File capabilities assigned to installed binaries

**Output file:** `18_capabilities.txt` | **Sudo required:** No

**Command:**

```bash
getcap -r / > /tmp/enumeration/18_capabilities.txt 2>/dev/null
```

<img width="1164" height="173" alt="image" src="https://github.com/user-attachments/assets/f01efcfc-4fb3-41b1-ae95-7a5ceea20de5" />

**What the output reveals to an attacker:**

`getcap` found seven binaries with file capabilities. `/usr/bin/ping` and `/usr/bin/mtr-packet` have `cap_net_raw=ep`, and `gst-ptp-helper` has `cap_net_bind_service,cap_net_admin=ep`, which is normal for those tools. `snap-confine` (three copies) has strong capabilities like `cap_sys_admin` and `cap_setuid`, but only in the permitted set (`=p`), which is expected for snapd. No interpreter or general-purpose tool has `cap_setuid` or `cap_dac_override`, so capabilities don't offer an easy escalation here. The SUID `python3` (#17) and the sudo rule (#13) are better options.

**MITRE ATT&CK:** T1548 (Abuse Elevation Control Mechanism)

---

### 19. Scheduled tasks: cron jobs and systemd timers

**Output file:** `19_scheduled_tasks.txt` | **Sudo required:** No

**Command:**

```bash
{ crontab -l; cat /etc/crontab; ls -la /etc/cron*; systemctl list-timers --all; } > /tmp/enumeration/19_scheduled_tasks.txt 2>&1
```

<img width="641" height="760" alt="image" src="https://github.com/user-attachments/assets/5189d681-e47e-4d94-a29b-c0eadba8c542" />

**What the output reveals to an attacker:**

I have no crontab of my own (`no crontab for bthomas`), and `/etc/crontab` only runs the standard `cron.hourly/daily/weekly/monthly` jobs. `/etc/cron.d` has three custom root-owned files: `lab-agent`, `lab-backup`, and `lab-rotate`, all dated `Oct 5 12:04`. Their names line up with the world-writable scripts `/opt/lab/bin/backup.sh` and `/opt/lab/scripts/rotate.sh` from #31. If these cron jobs run those scripts as root, any user can edit them and have their code run as root on the next run. The 15 systemd timers (`logrotate.timer`, `apt-daily.timer`, `phpsessionclean.timer`, etc.) are standard.

**MITRE ATT&CK:** T1053.003 (Scheduled Task/Job: Cron), T1053.006 (Scheduled Task/Job: Systemd Timers)

---

### 20. Installed security tools and EDR agents, and whether they are running

**Output file:** `20_security_tools.txt` | **Sudo required:** No

**Command:**

```bash
{
  ps aux | grep -iE 'falcon|osquery|auditd|wazuh|clam|ossec|fail2ban|aide' | grep -v grep || echo "no security tool processes found"
  systemctl status auditd
} > /tmp/enumeration/20_security_tools.txt 2>&1
```

<img width="560" height="150" alt="image" src="https://github.com/user-attachments/assets/9049fec0-053d-4b2f-82e8-bba4890afe57" />

**What the output reveals to an attacker:**

The process search returned `no security tool processes found` for CrowdStrike Falcon, osquery, auditd, Wazuh, ClamAV, OSSEC, fail2ban, and AIDE, and systemctl reported `Unit auditd.service could not be found`. The host has no EDR, no file-integrity monitoring, no kernel audit logging, and no fail2ban to block SSH brute forcing. `rsyslog` (#4) is the only logging, so enumeration, escalation, and persistence are unlikely to be caught, apart from what gets written to `/var/log/auth.log` (#26).

**MITRE ATT&CK:** T1518.001 (Software Discovery: Security Software Discovery)

---

### 21. Installed software package inventory

**Output file:** `21_packages.txt` | **Sudo required:** No

**Command:**

```bash
dpkg -l > /tmp/enumeration/21_packages.txt 2>&1
```

<img width="1163" height="762" alt="image" src="https://github.com/user-attachments/assets/5aea4b00-c13f-4553-9d59-7f05dbccda2f" />

**What the output reveals to an attacker:**

`dpkg -l` lists `639` installed packages. Versions worth checking against known CVEs include `apache2 2.4.52-1ubuntu4.25`, `php8.1 8.1.2-1ubuntu2.28` (with `php8.1-pgsql` and `php8.1-mysql`), `postgresql-14 14.24`, `openssh-server 8.9p1-3ubuntu0.18`, `sudo 1.9.9-1ubuntu2.7`, and `pkexec 0.105-33ubuntu0.2`. The list also shows which tools are already on the box for living off the land: `netcat-openbsd`, `curl`, `wget`, `git`, `python3`, `perl`, and `tcpdump`. With these, an attacker can transfer files, open reverse shells, exfiltrate data, and sniff traffic without uploading anything.

**MITRE ATT&CK:** T1518 (Software Discovery)

---

### 22. Kernel version and build information

**Output file:** `22_kernel.txt` | **Sudo required:** No

**Command:**

```bash
{ uname -r; cat /proc/version; } > /tmp/enumeration/22_kernel.txt 2>&1
```

<img width="1303" height="150" alt="image" src="https://github.com/user-attachments/assets/3d08dd6c-1d9a-4d0e-9580-70fc4aa685d5" />

**What the output reveals to an attacker:**

The kernel is `7.0.0-30-generic`, `#30-Ubuntu SMP PREEMPT_DYNAMIC Fri Jul 31 18:22:54 UTC 2026`, built with `gcc 15.2.0`. That's far newer than the stock Ubuntu 22.04 kernel, which makes sense for an LXC container (#12) running on the physical host's kernel. With the exact version and build date, an attacker can check which kernel privilege-escalation CVEs are patched. Since the kernel is shared with the host, a working kernel exploit would also escape the container.

**MITRE ATT&CK:** T1082 (System Information Discovery)

---

### 23. Mounted filesystems and free disk space

**Output file:** `23_mounts_disk.txt` | **Sudo required:** No

**Command:**

```bash
{ df -h; mount; findmnt; } > /tmp/enumeration/23_mounts_disk.txt 2>&1
```

<img width="847" height="762" alt="image" src="https://github.com/user-attachments/assets/4b8ddcb6-27fe-4945-8ede-2ffdbfbe3395" />

**What the output reveals to an attacker:**

`df -h` shows root (`/`) is `/dev/mapper/ubuntu--vg-ubuntu--lv`, `467G` with `233G` used (`53%`), along with snap squashfs mounts that are always `100%` full. `mount` shows `/` is `ext4 (rw,relatime,idmapped)`, with `lxcfs` mounts over `/proc/cpuinfo` and `/proc/meminfo` and a `/dev/.lxd-mounts` tmpfs. The `idmapped` root and lxcfs mean this is an unprivileged LXD container, where container root maps to an unprivileged UID on the host, so escaping is harder. The large LVM volume and the `31G` `/dev/shm` give an idea of the host's size, and there's plenty of room to stage data for exfiltration.

**MITRE ATT&CK:** T1082 (System Information Discovery)

---

### 24. SSH keys, authorized_keys files, and SSH client/server configuration

**Output file:** `24_ssh.txt` | **Sudo required:** No

**Command:**

```bash
{ ls -la ~/.ssh; cat ~/.ssh/authorized_keys; cat /etc/ssh/sshd_config /etc/ssh/ssh_config; } > /tmp/enumeration/24_ssh.txt 2>&1
```

<img width="672" height="762" alt="image" src="https://github.com/user-attachments/assets/b4ac2332-eafa-40ec-be4b-a291bdbf1be7" />

**What the output reveals to an attacker:**

My account has no SSH keys (`ls: cannot access '/home/bthomas/.ssh'`), so there's nothing to steal, though an attacker could create `~/.ssh/authorized_keys` to keep access. `sshd_config` is mostly defaults: `#Port 22`, `#PermitRootLogin prohibit-password` (no root password logins), `KbdInteractiveAuthentication no`, `UsePAM yes`, `X11Forwarding yes`, and `Include /etc/ssh/sshd_config.d/*.conf`. `PasswordAuthentication` isn't set here, and the `Failed password for bthomas` entry in #26 shows password logins are accepted, so the usernames from #5 can be sprayed over SSH. `HashKnownHosts yes` in `ssh_config` hashes saved host names, which makes it harder to tell where users connect.

**MITRE ATT&CK:** T1552.004 (Unsecured Credentials: Private Keys), T1021.004 (Remote Services: SSH)

---

### 25. Password hash store - permissions and readability

**Output file:** `25_shadow_perms.txt` | **Sudo required:** No

**Command:**

```bash
{ ls -l /etc/shadow; test -r /etc/shadow && echo readable || echo not readable; } > /tmp/enumeration/25_shadow_perms.txt 2>&1
```

<img width="560" height="150" alt="image" src="https://github.com/user-attachments/assets/d5206f18-0a23-4465-a714-9c7f0a2b4e1a" />

**What the output reveals to an attacker:**

`ls -l` shows `-rw-r----- 1 root shadow 1958 Oct 5 10:45 /etc/shadow`, and the test returned `not readable`. Only root and the `shadow` group can read the hashes, and #6 shows `shadow` has no members, so I can't dump or crack passwords from this account. The permissions are set correctly. The `Oct 5 10:45` timestamp is when the lab passwords were last changed. After escalating through #13 or #17, an attacker would grab this file first for offline cracking.

**MITRE ATT&CK:** T1003.008 (OS Credential Dumping: /etc/passwd and /etc/shadow)

---

### 26. Authentication events and failed login attempts in system logs

**Output file:** `26_auth_logs.txt` | **Sudo required:** Yes (auth.log and lastb are root-only)

**Command:**

```bash
{ sudo grep -iE 'failed|invalid user|authentication failure' /var/log/auth.log; sudo lastb; } > /tmp/enumeration/26_auth_logs.txt 2>&1
```

<img width="1200" height="187" alt="image" src="https://github.com/user-attachments/assets/baa1af2a-243c-4f51-bbc2-91f3c6452448" />

**What the output reveals to an attacker:**

This needed root, so I ran it as `tcarpenter`. `auth.log` recorded `pam_unix(sshd:auth): authentication failure ... rhost=184.x.x.135 user=bthomas` and `Failed password for bthomas ... port 46458 ssh2` at `17:43`, so SSH password authentication is on. It also logged my enumeration: `sudo: bthomas : command not allowed ; ... COMMAND=/usr/bin/grep ... /var/log/auth.log` at `17:55:53` and `18:47:38`, and `tcarpenter` running the same `grep` at `18:48:34` from `PWD=/home/bthomas`. `lastb` shows one bad login (`ssh:notty`). The logs capture denied sudo attempts and user switches, so an attacker would need root to clean up `auth.log` and `btmp`.

**MITRE ATT&CK:** T1654 (Log Enumeration)

---

### 27. Running containers and container runtime socket permissions

**Output file:** `27_containers.txt` | **Sudo required:** No

**Command:**

```bash
{
  if command -v docker >/dev/null 2>&1; then docker ps -a; else echo "docker not installed"; fi
  if command -v podman >/dev/null 2>&1; then podman ps -a; else echo "podman not installed"; fi
  ls -l /var/run/docker.sock 2>&1
} > /tmp/enumeration/27_containers.txt 2>&1
```

<img width="560" height="150" alt="image" src="https://github.com/user-attachments/assets/3b6073b1-553b-4d7f-8e60-de2dab6cf7a7" />

**What the output reveals to an attacker:**

`docker` and `podman` are `not installed` and `/var/run/docker.sock` doesn't exist, so the usual container-runtime escalations (docker group membership or a writable socket) don't apply. The host is itself an LXC/LXD container (#12, #23), so the `lxd` group is what to look at instead. It contains `ubuntu` (#6), and compromising that account could let an attacker launch a privileged container and get root.

**MITRE ATT&CK:** T1613 (Container and Resource Discovery)

---

### 28. SELinux or AppArmor status

**Output file:** `28_mac_status.txt` | **Sudo required:** Yes (aa-status needs root)

**Command:**

```bash
{
  if command -v getenforce >/dev/null 2>&1; then getenforce; else echo "SELinux (getenforce) not installed"; fi
  if command -v sestatus >/dev/null 2>&1; then sestatus; else echo "sestatus not installed"; fi
  echo "AppArmor enabled flag: $(cat /sys/module/apparmor/parameters/enabled 2>&1)"
  sudo aa-status
} > /tmp/enumeration/28_mac_status.txt 2>&1
```

<img width="560" height="762" alt="image" src="https://github.com/user-attachments/assets/07008a58-705c-4c12-8324-d2f487c3f393" />

**What the output reveals to an attacker:**

`aa-status` needs root, so I ran it as `tcarpenter`. SELinux is `not installed`. AppArmor is enabled (`AppArmor enabled flag: Y`) with `38 profiles` loaded, all in enforce mode (e.g., `/usr/bin/man`, `tcpdump`, `/{,usr/}sbin/dhclient`, `snap.lxd.*`). But `0 processes have profiles defined`, so none of the running services (`apache2`, `postgres`, `sshd`, `easytier-core`) is confined. If an attacker compromises one of them, AppArmor won't limit what that process can read or run.

**MITRE ATT&CK:** T1518.001 (Software Discovery: Security Software Discovery)

---

### 29. Exported NFS / network file shares

**Output file:** `29_nfs_exports.txt` | **Sudo required:** No

**Command:**

```bash
{
  cat /etc/exports 2>&1
  if command -v showmount >/dev/null 2>&1; then showmount -e localhost; else echo "showmount not installed"; fi
} > /tmp/enumeration/29_nfs_exports.txt 2>&1
```

<img width="560" height="150" alt="image" src="https://github.com/user-attachments/assets/e9b233e6-e1fd-4b27-bc47-f669b4f21485" />

**What the output reveals to an attacker:**

`cat` returned `/etc/exports: No such file or directory` and `showmount` is `not installed`, so this host exports no NFS shares. There's no misconfigured share (such as one with `no_root_squash`) to abuse and no shared storage to pivot through. The findings in #13, #17, and #19 are more promising.

**MITRE ATT&CK:** T1135 (Network Share Discovery)

---

### 30. Hostname, FQDN, and configured domain membership

**Output file:** `30_hostname_domain.txt` | **Sudo required:** No

**Command:**

```bash
{
  hostname; hostname -f; dnsdomainname
  grep -E '^(search|domain)' /etc/resolv.conf
  if command -v realm >/dev/null 2>&1; then realm list; else echo "realm not installed (host not domain-joined via realmd/sssd)"; fi
} > /tmp/enumeration/30_hostname_domain.txt 2>&1
```

<img width="560" height="150" alt="image" src="https://github.com/user-attachments/assets/7a6485d1-42b3-4bcc-a338-bb4626b38c02" />

**What the output reveals to an attacker:**

`hostname` and `hostname -f` both return `ws-21`, `dnsdomainname` returns nothing, and `/etc/resolv.conf` has only `search lxd`. `realm` is `not installed`, so the host isn't joined to an Active Directory or Kerberos domain. There are no domain credentials or Kerberos tickets to collect, so lateral movement would go through local accounts and SSH. The name `ws-21` suggests a numbered series of lab workstations (`ws-01`, `ws-02`, and so on) that probably share this setup and its weaknesses.

**MITRE ATT&CK:** T1082 (System Information Discovery)

---

### 31. World-writable files and directories in system locations

**Output file:** `31_world_writable.txt` | **Sudo required:** No

**Command:**

```bash
find /etc /usr /bin /sbin /opt /var -xdev -perm -0002 \( -type f -o -type d \) > /tmp/enumeration/31_world_writable.txt 2>/dev/null
```

<img width="560" height="173" alt="image" src="https://github.com/user-attachments/assets/1d74e092-1df0-47ff-9db2-add81cee2e42" />

**What the output reveals to an attacker:**

Seven system locations are world-writable. `/var/tmp`, `/var/crash`, and `/var/lib/php/sessions` are expected; the rest are a problem. Ubuntu runs the scripts in `/etc/update-motd.d` as root at every SSH login, so a script dropped there runs as root the next time someone logs in. `/opt/lab/bin` is first in `PATH` (#16) and holds the SUID `python3` (#17). `/opt/lab/bin/backup.sh` and `/opt/lab/scripts/rotate.sh` match the `lab-backup` and `lab-rotate` cron jobs (#19). Each of these is a likely way for a low-privileged user to get root.

**MITRE ATT&CK:** T1083 (File and Directory Discovery)

---

### 32. Files opened by running processes, including deleted-but-still-open files

**Output file:** `32_open_files.txt` | **Sudo required:** Yes (needs root; run as the sudo user)

**Command:**

```bash
{
  sudo lsof -nP +L1
  sudo lsof -nP
  echo "--- deleted-but-open files visible to this user via /proc ---"
  ls -l /proc/[0-9]*/fd 2>/dev/null | grep deleted
} > /tmp/enumeration/32_open_files.txt 2>&1
```

<img width="951" height="762" alt="image" src="https://github.com/user-attachments/assets/5d4a003e-c661-467e-b4fc-c45405d93831" />

**What the output reveals to an attacker:**

This needed root, so I ran it as `tcarpenter`. `lsof -nP +L1` shows binaries that were deleted while still running: `snapfuse` (PIDs `105`, `109`, `113`, `16075`) is running a deleted `/usr/bin/snapfuse`, and `systemd-logind` (PID `408`) a deleted `/usr/lib/systemd/systemd-logind`. Packages were updated without restarting those services, which matches the "System restart required" banner. `apache2` (PID `231052` as root, plus the `www-data` workers) holds `/tmp/.ZendSem.B9aX8S (deleted)`, a normal PHP opcache semaphore. The stale processes may still be running vulnerable code, and deleted-but-open files can be recovered from `/proc/<PID>/fd`. Defenders look for this too, since malware uses it to hide.

**MITRE ATT&CK:** T1057 (Process Discovery), T1083 (File and Directory Discovery)

---

## Additional Research - 5 LOLBin Commands

Five more native Linux commands, not among the 32 above, that an attacker can use to enumerate a host without putting any tools on disk.

| # | Command (with flags) | Information gathered | Why an attacker wants it | MITRE ATT&CK |
|---|----------------------|----------------------|--------------------------|--------------|
| A1 | `lsmod` | Loaded kernel modules, their size, and what depends on them | Pick kernel exploits that match loaded drivers; spot security or rootkit-detection modules | T1082 |
| A2 | `cat /etc/hosts` | Static hostname-to-IP mappings | Find internal servers and their roles for lateral movement without scanning | T1018 |
| A3 | `systemd-detect-virt` | Whether the host is a VM, a container, or bare metal | Detect sandboxes; decide whether container-escape techniques apply | T1497.001 |
| A4 | `find / -name 'id_rsa*' -o -name '*.pem' 2>/dev/null` | Readable SSH private keys and PEM keys/certificates | Steal keys for passwordless access to other hosts and services | T1552.004 |
| A5 | `grep -rIl 'password' /etc 2>/dev/null` | Config files under /etc that mention a password | Find files likely to hold reusable credentials | T1552.001 |

### A1. `lsmod`

**Command and flags:**

```bash
lsmod
```

| Flag | Meaning |
|------|---------|
| (none) | Reads `/proc/modules` and prints each loaded module with its size and the modules that use it |

**What information it gathers:** Each loaded kernel module, with its name, memory size, use count, and the modules that depend on it. This shows which drivers and kernel features are active, such as filesystems, networking (`wireguard`, `tun`), virtualization, and security modules.

**Why an attacker wants it:** Many Linux privilege-escalation exploits target one kernel subsystem or driver, so the loaded modules plus the kernel version from #22 narrow down which exploits could work. The list also shows whether security or monitoring modules are loaded and whether the attacker could load a module of their own, an old rootkit persistence technique. Unusual modules can hint at what the host is used for, such as a VPN or storage node.

**Reference:** [man 8 lsmod](https://man7.org/linux/man-pages/man8/lsmod.8.html) | **MITRE ATT&CK:** T1082 (System Information Discovery)

---

### A2. `cat /etc/hosts`

**Command and flags:**

```bash
cat /etc/hosts
```

| Flag | Meaning |
|------|---------|
| (none) | Prints the static name-resolution file, which is checked before DNS |

**What information it gathers:** Hard-coded IP-to-hostname mappings. Admins often add internal database, backup, monitoring, or management servers here so the host can reach them without DNS.

**Why an attacker wants it:** It lists systems this host talks to, often with names that say what each server does. That gives the attacker lateral-movement targets without a network scan, which is noisy and could set off IDS alerts. With root, an attacker can also edit the file to point a hostname at a machine they control.

**Reference:** [man 5 hosts](https://man7.org/linux/man-pages/man5/hosts.5.html) | **MITRE ATT&CK:** T1018 (Remote System Discovery)

---

### A3. `systemd-detect-virt`

**Command and flags:**

```bash
systemd-detect-virt
```

| Flag | Meaning |
|------|---------|
| (none) | Prints the detected virtualization technology (e.g. `kvm`, `vmware`, `lxc`, `docker`) or `none` for bare metal |

**What information it gathers:** Whether the shell is running in a virtual machine, a container, or on bare hardware, and which technology is in use.

**Why an attacker wants it:** Malware checks for virtualization so it doesn't run inside analysis sandboxes. A hands-on attacker who finds they're inside a container (LXC on this host, per #12) knows the container host may be the better target, and can look for escape paths such as exposed runtime sockets, privileged mounts, or kernel bugs.

**Reference:** [man 1 systemd-detect-virt](https://man7.org/linux/man-pages/man1/systemd-detect-virt.1.html) | **MITRE ATT&CK:** T1497.001 (Virtualization/Sandbox Evasion: System Checks)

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

**What information it gathers:** The path of every SSH key and PEM file the current user can see, including keys left in other users' home directories, backup folders, or application directories.

**Why an attacker wants it:** A readable private key often allows passwordless SSH to other machines as the key's owner, which gives lateral movement and persistence without cracking a password. A PEM key may let the attacker impersonate a web service or decrypt its traffic. Looking for keys is usually quicker and quieter than running an exploit.

**Reference:** [man 1 find](https://man7.org/linux/man-pages/man1/find.1.html) | **MITRE ATT&CK:** T1552.004 (Unsecured Credentials: Private Keys)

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

**What information it gathers:** Readable configuration files in `/etc` that contain the word "password", such as application, database, mail, or service configs.

**Why an attacker wants it:** Admins often hard-code credentials in config files, and people reuse passwords across services and accounts. This cuts thousands of files down to a short list to read, which can lead to database access, another user's login, or root if a password is reused.

**Reference:** [man 1 grep](https://man7.org/linux/man-pages/man1/grep.1.html) | **MITRE ATT&CK:** T1552.001 (Unsecured Credentials: Credentials In Files)

---

## Enumeration Script

**Script file:** [`enumerate.sh`](https://github.com/wetzel7/SEC-335/blob/main/enumerate.sh)

One bash script runs all 32 commands and writes each command's output to its own file in `/tmp/enumeration/`. Running it again regenerates every output file.

```bash
#!/bin/bash
# SEC-335 Week 9 - Linux Host Enumeration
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

<img width="778" height="353" alt="image" src="https://github.com/user-attachments/assets/d4fd478c-4c0a-425a-a326-682d17601123" />

The verbose output lists each output file being added to `submit/` in the archive.

### Verify the archive

```bash
ls -lh /tmp/enumeration.tar.gz
tar -tzf /tmp/enumeration.tar.gz | wc -l
mkdir -p /tmp/extract_test && tar -xzf /tmp/enumeration.tar.gz -C /tmp/extract_test
diff -r /tmp/submit /tmp/extract_test/submit && echo "archive verified"
```

<img width="930" height="165" alt="image" src="https://github.com/user-attachments/assets/1bf9e063-dbe0-4ea5-ba57-31fde13a20c9" />

The archive is 65K. `tar -tzf` lists 33 entries (the `submit/` folder plus the 32 output files). It extracts cleanly, and `diff -r` finds no differences from the originals, which confirms the archive is complete and valid.

To extract: `tar -xzvf enumeration.tar.gz`

**Archive link:** [enumeration.tar.gz](https://github.com/wetzel7/SEC-335/blob/main/enumeration.tar.gz)

---

## Sources

- MITRE ATT&CK - [T1003.008](https://attack.mitre.org/techniques/T1003/008/), [T1007](https://attack.mitre.org/techniques/T1007/), [T1016](https://attack.mitre.org/techniques/T1016/), [T1018](https://attack.mitre.org/techniques/T1018/), [T1021.004](https://attack.mitre.org/techniques/T1021/004/), [T1033](https://attack.mitre.org/techniques/T1033/), [T1049](https://attack.mitre.org/techniques/T1049/), [T1053.003](https://attack.mitre.org/techniques/T1053/003/), [T1053.006](https://attack.mitre.org/techniques/T1053/006/), [T1057](https://attack.mitre.org/techniques/T1057/), [T1059](https://attack.mitre.org/techniques/T1059/), [T1059.004](https://attack.mitre.org/techniques/T1059/004/), [T1069.001](https://attack.mitre.org/techniques/T1069/001/), [T1082](https://attack.mitre.org/techniques/T1082/), [T1083](https://attack.mitre.org/techniques/T1083/), [T1087](https://attack.mitre.org/techniques/T1087/), [T1087.001](https://attack.mitre.org/techniques/T1087/001/), [T1135](https://attack.mitre.org/techniques/T1135/), [T1497.001](https://attack.mitre.org/techniques/T1497/001/), [T1518](https://attack.mitre.org/techniques/T1518/), [T1518.001](https://attack.mitre.org/techniques/T1518/001/), [T1548](https://attack.mitre.org/techniques/T1548/), [T1548.001](https://attack.mitre.org/techniques/T1548/001/), [T1548.003](https://attack.mitre.org/techniques/T1548/003/), [T1552.001](https://attack.mitre.org/techniques/T1552/001/), [T1552.003](https://attack.mitre.org/techniques/T1552/003/), [T1552.004](https://attack.mitre.org/techniques/T1552/004/), [T1613](https://attack.mitre.org/techniques/T1613/), [T1654](https://attack.mitre.org/techniques/T1654/)
- GTFOBins - https://gtfobins.org/
- Man pages consulted: id, ps, ss, systemctl, getent, ip, iptables, hostnamectl, sudo, who, w, last, lastlog, find, getcap, crontab, dpkg, uname, df, mount, findmnt, sshd_config, lsof, aa-status, tar, gzip, lsmod, hosts, systemd-detect-virt, grep
