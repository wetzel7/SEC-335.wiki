# Living Off the Land Binaries (LOLBins) - Execution and Documentation
 
## Task 1 - LOLBin Identification and Documentation

### Objective: Read both advisories and extract every LOLBin referenced. Update your Tech Journal mapping each binary to its legitimate purpose, abuse capability, and MITRE ATT&CK technique ID.

| # | Binary | Full Path | Legitimate Purpose | Abuse Method | MITRE ATT&CK |
|---|---|---|---|---|---|
| 1 | wmic.exe | `C:\Windows\System32\wbem\wmic.exe` | Command line interface for Windows Management Instrumentation. It queries and manages local/remote systems | Used to collect system information and execute processes, and it can launch other LOLBins (e.g., ntdsutil.exe) to copy Active Directory data | T1047 |
| 2 | ntdsutil.exe | `C:\Windows\System32\ntdsutil.exe` | Administrative utility tool for managing/maintaining Active Directory Domain Services | Can be used to create copies of the NTDS.dit database and registry hives, which can expose domain password hashes | T1003.003 |
| 3 | powershell.exe | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` | Scripting and automation shell for administration/configuration | Used to query Security Event Log entries (e.g., Event ID 4624) to identify successful logons, users, and authentication activity | T1059.001 |
| 4 | netsh.exe | `C:\Windows\System32\netsh.exe` | Displays/modifies network, interface, and firewall settings | PortProxy rules used to forward network traffic through compromised systems | T1090 |
| 5 | vssadmin.exe | `C:\Windows\System32\vssadmin.exe` | Manages Volume Shadow Copies for backup/recovery | Volume Shadow Copy functionality used to access locked files such as NTDS.dit | T1006 |
| 6 | cmd.exe | `C:\Windows\System32\cmd.exe` | Standard Windows command line interpreter | Used to run discovery commands, launch other LOLBins, perform file operations, and redirect output | T1059.003 |
| 7 | systeminfo.exe | `C:\Windows\System32\systeminfo.exe` | Displays OS and hardware configuration details | Used to collect OS details and system configuration | T1082 |
| 8 | tasklist.exe | `C:\Windows\System32\tasklist.exe` | Displays currently running processes | Used (e.g., `tasklist /v`) to identify running applications, processes, and process details | T1057 |
| 9 | net.exe | `C:\Windows\System32\net.exe` | Manages users, groups, services, shares, and network resources | Commands like `net localgroup administrators` or `net group "Domain Admins" /dom` identify privileged users/groups | T1069.001 / T1069.002 |
| 10 | whoami.exe | `C:\Windows\System32\whoami.exe` | Displays the username and security context of the current account | Used to identify the operating account and determine group memberships/privileges | T1033 |
| 11 | ipconfig.exe | `C:\Windows\System32\ipconfig.exe` | Displays TCP/IP configuration (IP, gateway, DNS, interfaces) | `ipconfig /all` used to gather network configuration and map the victim environment | T1016 |
| 12 | ping.exe | `C:\Windows\System32\ping.exe` | Tests network connectivity via ICMP echo requests | Used to determine whether remote systems/IPs are reachable | T1016.001 |
| 13 | certutil.exe | `C:\Windows\System32\certutil.exe` | Certificate-services utility; can also encode/decode files | Documented as a living-off-the-land tool in both advisories; can decode previously encoded text using a trusted Windows binary | T1140 |

## Task 1 - Questions

1. Which LOLBin appears in both advisories? 

More than one, at least 10 overlap in advisory databases including certutil, wevtutil, WMIC, xcopy, net, netsh, nltest, ntdsutil, PowerShell, and makecab.

2. Why do state-sponsored actors prefer LOLBins over custom malware? 

An already installed/trusted program ready for use/abuse on a machine is much more efficient than getting custom proprietary malware onto a box and ready for exploiting. LOLBins on windows systems are often already trusted programs as well so there's no need to install any other malicious program, which reduces a risk of getting caught as it blends into regular windows activity.

3. What is the "living off the land" naming convention based on?

The term refers to attackers utilizing legitimate tools that are preexisting on compromised environments and repurposing them for malicious activity rather than loading up and bringing their own malware tools. 

## Task 2 - Discovery and Reconnaissance

### Objective: Execute LOLBins used for system discovery and reconnaissance. Capture output and explain what each reveals to an attacker.

## Task 2 - Discovery and Reconnaissance

### 1. systeminfo.exe

Run:
```
systeminfo
```

<img width="766" height="626" alt="image" src="https://github.com/user-attachments/assets/a1b8516f-852f-4d15-962b-2661eee52468" />

An attacker could use this information to check which vulnerabilities might be available for exploitation

**MITRE ATT&CK:** T1082

### 2. ipconfig.exe

Run:
```
ipconfig /all
```

<img width="653" height="476" alt="image" src="https://github.com/user-attachments/assets/6ccf8b0b-1f29-4025-8967-8be9c4e2f0a9" />

Attackers could use information in this screenshot to identify network infrastructure and configuration, as well as localized subnets and nearby systems

**MITRE ATT&CK:** T1016

### 3. whoami.exe

Run:
```
whoami /all
```

<img width="670" height="607" alt="image" src="https://github.com/user-attachments/assets/84903ba8-4191-453f-bed5-3dda87e741d2" />


<img width="653" height="179" alt="image" src="https://github.com/user-attachments/assets/fb4709e8-05b0-4dae-85e3-dc18cf4831e5" />

This command outputs user SIDs, group memberships, and privileges, which all can be abused to determine whether the active account they're in has elevated rights. 

**MITRE ATT&CK:** T1033

### 4. tasklist.exe

Run:
```
tasklist /v
```

<img width="970" height="531" alt="image" src="https://github.com/user-attachments/assets/671b7c53-ab52-4111-a225-b8d0f1e0d58a" />

Listing processes like this could give an attacker the ability to identify security software, admin programs, active applications and other useful processes. The output could be several screens long, giving them a lot of programs to choose from

**MITRE ATT&CK:** T1057

### 5. netstat.exe

Run:
```
netstat -ano
```

<img width="675" height="619" alt="image" src="https://github.com/user-attachments/assets/9e3cbe60-fd08-4189-accc-a329121986cf" />

The output of this command displays TCP connections, UDP endpoints, local and remote addresses plus connection states, and process IDs

A connection in the screenshot is listed as an ESTABLISHED state with PID 2496 is a process associated with that connection. An attacker could use this information to ID listening services, active communications and processes that may be useful for recon or lateral movement

**MITRE ATT&CK:** T1016

### 6. net.exe

Run:
```
net localgroup administrators
```

<img width="761" height="190" alt="image" src="https://github.com/user-attachments/assets/e2bf7ad6-2e7c-4798-8079-5e7d5e14f734" />

The lab vm shsows two users of the local admin group, champuser and administrator. The output also states members of the admin group have complete and unrestricted access to the computer and domain, and an attacker could use this command to ID privileged accounts.


**MITRE ATT&CK:** T1069.001

### 7. wmic.exe

Run:
```
wmic path win32_logicaldisk get caption,filesystem,freespace,size,volumename
```

<img width="800" height="62" alt="image" src="https://github.com/user-attachments/assets/aeaf368e-2ce4-408c-918e-90a570448ec3" />

The VM showed a single C: NTF volume, as well as it's available free space and total size. An attacker could use this information to determine how much storage is available for collected data, temp files, and tools.

**MITRE ATT&CK:** T1082

### 8. PowerShell.exe

Run:
```
powershell.exe -Command "Get-EventLog Security -InstanceId 4624 -Newest 10"
```

<img width="942" height="222" alt="image" src="https://github.com/user-attachments/assets/4ec1fe09-09bb-423f-a0c4-13511abc87e5" />

The command returns successful logon events. Event ID 4624 represents a successful windows logon, these events can expose usernames and authentication activity, and attackers could use this information to ID users who have recently logged in.

**MITRE ATT&CK:** T1033 (execution method: T1059.001)

### Task 2 Questions

**1. Which binary revealed the most useful information for lateral movement?**

**2. Which binary's output would be most suspicious to a defender?**

**3. Why might a threat actor use wmic.exe instead of PowerShell for system queries?**

---

> Formatted with Claude