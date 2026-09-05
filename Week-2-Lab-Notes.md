## Lab Environment Setup

### Task 1: WinPEAS Enumeration
* Download the WinPEAS PowerShell script from the official GitHub repository on target system - Able to do with copy paste to bypass chrome blocking download
* Open an non-elevated Powershell prompt which is your “champuser” account
* Change to the directory of the WinPeas Powershell script file. - cd, ls
* Verify the file hash before execution
* Set the PowerShell execution policy so it bypasses the Current User. Do not enable global “Unrestricted” policies. Using “Bypass” is a technique used by threat actors to run scripts quickly. - Set-ExecutionPolicy cmdlet
*  Perform the step above before running the script below.
* Run WinPEAS and capture the output with a powershell pipe > output.txt

### Task 1: Tech Journal Deliverables 
* Screenshot of WinPEAS banner and initial execution
<img width="553" height="319" alt="{2804FF5E-E5BB-48FE-829E-7B17E65F8398}" src="https://github.com/user-attachments/assets/f3bc3388-1c6f-4cb9-b47d-bf9b84af2ea3" />

* Screenshot of the color-coded output summary
<img width="571" height="126" alt="{BFC6CA07-EF58-4251-A65A-59EC77C0F1C4}" src="https://github.com/user-attachments/assets/efa1c016-6da4-4569-a7d9-d8022bda7643" />

* Output file saved as winpeas_output_[yourname].txt
<img width="608" height="395" alt="{1676F166-AFC0-427C-A9D0-D702C491DC5D}" src="https://github.com/user-attachments/assets/bae0daaf-472c-4baa-94d2-fa85d2a7794b" />

* Document the command(s) used to run WinPEAS in your Tech Journal

### Questions to Answer:

* What hash algorithm does WinPEAS use for verification? What is the file hash?
* What does the RED/YELLOW/GREEN color coding indicate?
* How long did the full scan take? What factors affect scan duration?

### Task 2: Setup Vulnerable VM

