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

[screenshot]

**MITRE ATT&CK:** T1082

### 2. ipconfig.exe

Run:
```
ipconfig /all
```

[screenshot]

**MITRE ATT&CK:** T1016

### 3. whoami.exe

Run:
```
whoami /all
```

[screenshot]

**MITRE ATT&CK:** T1033

### 4. tasklist.exe

Run:
```
tasklist /v
```

[screenshot]

**MITRE ATT&CK:** T1057

### 5. netstat.exe

Run:
```
netstat -ano
```

[screenshot]

**MITRE ATT&CK:** T1016

### 6. net.exe

Run:
```
net localgroup administrators
```

[screenshot]

**MITRE ATT&CK:** T1069.001

### 7. wmic.exe

Run:
```
wmic path win32_logicaldisk get caption,filesystem,freespace,size,volumename
```

[screenshot]

**MITRE ATT&CK:** T1082

### 8. PowerShell.exe

Run:
```
powershell.exe -Command "Get-EventLog Security -InstanceId 4624 -Newest 10"
```

[screenshot]

**MITRE ATT&CK:** T1033 (execution method: T1059.001)

### Task 2 Questions

**1. Which binary revealed the most useful information for lateral movement?**

**2. Which binary's output would be most suspicious to a defender?**

**3. Why might a threat actor use wmic.exe instead of PowerShell for system queries?**

---

> Formatted with Claude