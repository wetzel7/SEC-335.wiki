# SEC335: Initial Access and Execution Techniques - Phishing, Backdooring, and Lateral Movement
 
## Lab Environment Setup
 
Document your environment before starting the tasks (Windows 10 VM on Proxmox, champuser/admin access, Kali/attack VM with Metasploit, network connectivity between the two).
 
```bash
# TODO: command(s) confirming network connectivity between attack VM and Windows 10 target
```
<img width="" height="" alt="image" src="" />
```bash
# TODO: command(s) confirming Metasploit Framework is installed/available on attack VM
```
<img width="" height="" alt="image" src="" />
Confirm Microsoft Word was installed successfully on the Windows 10 host as champuser.
 
<img width="" height="" alt="image" src="" />
>TODO: caption
 
---
 
## Task 1: Macro Creation and Delivery (25 pts)
 
**Objective:** Create a malicious macro in Microsoft Word that downloads and executes a payload from your Metasploit handler.
 
**MITRE ATT&CK Technique ID:** TODO
 
### Open Word and create the AutoOpen macro
 
Navigate to View > Macros > View Macros, enter `AutoOpen` as the Macro Name, and click Create.
 
<img width="" height="" alt="image" src="" />
>TODO: caption (VBA editor open, macro name entered)
 
### Paste and configure the macro code
 
Paste the provided macro code into the VBA editor and replace `YOUR_ACTUAL_IP` (and `PORT`) with your attack VM's IP and listener port.
 
```vba
' TODO: paste final macro code here with your real IP/port filled in
```
<img width="" height="" alt="image" src="" />
>TODO: caption (VBA editor with your macro code pasted — required deliverable #1)
 
### Set up the Metasploit listener
 
```bash
# TODO: msfconsole handler setup (use exploit/multi/handler, set PAYLOAD, LHOST, LPORT, run)
```
<img width="" height="" alt="image" src="" />
### Execute the macro and verify the download
 
Click the Play button in the VBA editor to run `AutoOpen`.
 
```bash
# TODO: any commands showing RAT.exe placed on attack VM web root / being served
```
<img width="" height="" alt="image" src="" />
>TODO: caption (macro executing and the download occurring — required deliverable #2)
 
### Verify the Meterpreter session
 
```bash
# TODO: msfconsole output showing session opened
```
<img width="" height="" alt="image" src="" />
>TODO: caption (Meterpreter session established — required deliverable #3)
 
### Explanation: How this macro achieves code execution
 
TODO: write explanation (how AutoOpen + XMLHTTP download + ADODB.Stream save + WScript.Shell.Run chain together to achieve execution).
 
### Kill session and restart listener
 
```bash
# TODO: sessions -K, then relaunch exploit/multi/handler for next task
```
<img width="" height="" alt="image" src="" />
### Questions to Answer
 
1. Why is the "AutoOpen" macro name significant?
   TODO
2. What defensive measures can organizations implement to block macro-based attacks?
   TODO
---
 
## Task 2: Backdoor an Executable (25 pts)
 
**Objective:** Embed a Meterpreter payload into a legitimate Windows executable using msfvenom while preserving its original functionality.
 
**MITRE ATT&CK Technique ID:** TODO
 
### Download a legitimate executable
 
Identify the legitimate Windows program you will backdoor (e.g., PuTTY, WinSCP).
 
<img width="" height="" alt="image" src="" />
>TODO: caption (legitimate exe downloaded, original version)
 
### Backdoor the executable with msfvenom
 
```bash
# TODO: msfvenom command embedding a meterpreter payload into the chosen exe
```
<img width="" height="" alt="image" src="" />
>TODO: caption (msfvenom commands used to embed the payload — required deliverable #1)
 
### Set up the Metasploit listener
 
```bash
# TODO: exploit/multi/handler setup matching the msfvenom payload/LHOST/LPORT
```
<img width="" height="" alt="image" src="" />
### Execute the backdoored program and verify the session
 
```bash
# TODO: msfconsole output showing session opened when backdoored exe is run on Windows 10 VM
```
<img width="" height="" alt="image" src="" />
>TODO: caption (Meterpreter session established when executing the backdoored program — required deliverable #2)
 
### Verify original functionality still works
 
Demonstrate the backdoored application still performs its normal function (e.g., PuTTY still connects to an SSH server).
 
<img width="" height="" alt="image" src="" />
>TODO: caption (original program still functions correctly — required deliverable #3)
 
### Explanation: How this technique achieves persistence and evasion
 
TODO: write explanation.
 
### Kill session and restart listener
 
```bash
# TODO: sessions -K, then relaunch handler for next task
```
<img width="" height="" alt="image" src="" />
### Questions to Answer
 
1. Why is it difficult for antivirus software to detect backdoored executables?
   TODO
2. How could an attacker distribute a backdoored executable at scale?
   TODO
3. What is the risk of using unsigned or unverified software from third-party sources?
   TODO
---
 
## Task 3: Credential-Based Lateral Movement with PSExec (25 pts)
 
**Objective:** Use stolen champuser credentials with Metasploit's PSExec module to gain remote access, then enumerate the host with Meterpreter.
 
**MITRE ATT&CK Technique ID:** TODO
 
### Lab Setup: Registry Key and Firewall
 
Add the required registry key on the Windows 10 VM to allow PSExec (non-admin token filtering bypass), then disable the Windows Firewall for this exercise.
 
```cmd
REG ADD HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\system /v LocalAccountTokenFilterPolicy /t REG_DWORD /d 1 /f
```
<img width="" height="" alt="image" src="" />
>TODO: caption (registry key added)
 
```cmd
# TODO: command(s) disabling Windows Firewall
```
<img width="" height="" alt="image" src="" />
>TODO: caption (firewall disabled)
 
### Configure the PSExec module in Metasploit
 
```bash
# TODO: use exploit/windows/smb/psexec
# set RHOSTS, SMBUSER, SMBPASS, PAYLOAD windows/x64/meterpreter/reverse_https, LPORT (non-default), show options
```
<img width="" height="" alt="image" src="" />
>TODO: caption (module configured, show options output)
 
### Execute the module and verify the session
 
```bash
# TODO: run/exploit, confirm session established
getuid
```
<img width="" height="" alt="image" src="" />
>TODO: caption (PSExec module execution establishing the session — required video deliverable)
 
### Enumeration Commands (document each of the 9 below)
 
For each command: exact command run, screenshot/clip, and an explanation of what the output reveals to an attacker.
 
#### 1. ipconfig
```
ipconfig
```
<img width="" height="" alt="image" src="" />
TODO: explanation paragraph
 
#### 2. sysinfo
```
sysinfo
```
<img width="" height="" alt="image" src="" />
TODO: explanation paragraph
 
#### 3. ps
```
ps
```
<img width="" height="" alt="image" src="" />
TODO: explanation paragraph
 
#### 4. netstat -an
```
netstat -an
```
<img width="" height="" alt="image" src="" />
TODO: explanation paragraph
 
#### 5. TODO: enumeration command 5
```
TODO
```
<img width="" height="" alt="image" src="" />
TODO: explanation paragraph
 
#### 6. TODO: enumeration command 6
```
TODO
```
<img width="" height="" alt="image" src="" />
TODO: explanation paragraph
 
#### 7. TODO: enumeration command 7
```
TODO
```
<img width="" height="" alt="image" src="" />
TODO: explanation paragraph
 
#### 8. TODO: enumeration command 8
```
TODO
```
<img width="" height="" alt="image" src="" />
TODO: explanation paragraph
 
#### 9. TODO: enumeration command 9
```
TODO
```
<img width="" height="" alt="image" src="" />
TODO: explanation paragraph
 
### Screenshare Module
 
```bash
# TODO: run post/windows/manage/screen_spy or screenshare, showing Windows 10 desktop
```
<img width="" height="" alt="image" src="" />
>TODO: caption (screenshare module showing the Windows 10 desktop — required video deliverable)
 
### Questions to Answer
 
1. Why would you use reverse_https instead of reverse_tcp?
   TODO
2. Why is using a non-default port important for operational security?
   TODO
3. Which of the 9 enumeration commands revealed the most valuable information for lateral movement and why?
   TODO
4. How does the getuid output confirm the stolen credential attack was successful?
   TODO
---
 
## Task 4: RDP as Initial Access (25 pts)
 
**Objective:** Enable RDP on the Windows 10 target and establish a graphical remote session using compromised (champuser) credentials.
 
**MITRE ATT&CK Technique ID:** TODO
 
### Enable RDP on the Windows 10 VM
 
Enable Remote Desktop via System Properties or Group Policy.
 
<img width="" height="" alt="image" src="" />
>TODO: caption (RDP enabled in System Properties)
 
### Verify RDP is listening on port 3389
 
```cmd
netstat -an | findstr 3389
```
<img width="" height="" alt="image" src="" />
>TODO: caption
 
### Connect from the attack VM with xfreerdp3
 
```bash
# TODO: xfreerdp3 command connecting to Windows 10 VM with champuser credentials
```
<img width="" height="" alt="image" src="" />
>TODO: caption (RDP client connection command through to desktop appearing — required video deliverable)
 
### Explore the remote desktop to confirm interactive access
 
<img width="" height="" alt="image" src="" />
>TODO: caption (brief exploration of remote desktop)
 
### Explanation: How RDP is used for initial access and lateral movement
 
TODO: write explanation.
 
### Questions to Answer
 
1. How does an RDP session differ from a Meterpreter session in terms of attacker capabilities?
   TODO
2. Why is RDP a preferred method for attackers who want to interact with a graphical environment?
   TODO
3. What network monitoring indicators would suggest unauthorized RDP access?
   TODO
4. How can organizations restrict RDP access to reduce the attack surface?
   TODO
---
 
## Reflection
 
1. What did you like the most about this exercise?
   TODO
2. What did you like the least about this exercise?
   TODO
