## Lab Environment Setup

### Task 1: WinPEAS Enumeration
* Download the WinPEAS PowerShell script from the official GitHub repository on target system - Able to do with copy paste to bypass chrome blocking download
* Open an non-elevated Powershell prompt which is your “champuser” account
* Change to the directory of the WinPeas Powershell script file. - cd, ls
* Verify the file hash before execution
* Set the PowerShell execution policy so it bypasses the Current User. Do not enable global “Unrestricted” policies. Using “Bypass” is a technique used by threat actors to run scripts quickly. - Set-ExecutionPolicy cmdlet
*  Perform the step above before running the script below.
* Run WinPEAS and capture the output with a powershell pipe > output.txt
