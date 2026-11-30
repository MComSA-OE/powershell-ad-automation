# PowerShell AD Automation

![PowerShell](https://img.shields.io/badge/PowerShell-5.1%20%7C%207.x-5391FE?logo=powershell&logoColor=white)
![Active Directory](https://img.shields.io/badge/Active%20Directory-Automation-0078D4)
![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)

A PowerShell toolkit that automates the Active Directory **user lifecycle**: bulk onboarding, safe offboarding and security audit reports.

Manual account work is slow and error-prone: a missed group, a weak temporary password or a leaver who keeps access. These scripts turn those tasks into repeatable, logged and auditable processes. They are generic, sanitized versions of the kind of automation I build for enterprise IT environments.

## ✨ Features

| Script | What it does |
|---|---|
| `New-ADUserOnboarding.ps1` | Creates users in bulk from a CSV: unique usernames, secure random temporary passwords, forced password change, manager and group membership |
| `Disable-ADUserOffboarding.ps1` | Backs up group memberships, disables the account, resets the password, removes groups, stamps the ticket number and moves the account to a disabled OU |
| `Get-ADAuditReport.ps1` | Flags inactive accounts, passwords that never expire, locked-out accounts and disabled accounts still in groups, with CSV and HTML reports |

### Built for safe operations

- **Dry runs everywhere:** every change supports `-WhatIf`
- **Confirmation by default** for destructive actions (offboarding)
- **Rollback data:** group memberships are backed up before removal
- **Full logging:** every action is written to a timestamped log file
- **Secure passwords:** generated with a cryptographic random number generator
- **Error isolation:** one failed user never stops the whole batch

## 📋 Requirements

- Windows PowerShell 5.1 or PowerShell 7.x
- The **ActiveDirectory** module (RSAT: Active Directory Domain Services tools)
- An account with delegated rights to create, modify and move users in the target OUs

## 🚀 Usage

### Onboarding

Prepare a CSV file (see `config/users-sample.csv`):

| Column | Required | Example |
|---|---|---|
| FirstName | ✅ | Dana |
| LastName | ✅ | Levi |
| Department | ✅ | IT |
| Title | ✅ | System Administrator |
| OU | | OU=Finance,OU=Users,DC=contoso,DC=com |
| Manager | | yossi.cohen |
| Groups | | IT-Team;VPN-Users |

~~~powershell
# Dry run first
.\scripts\New-ADUserOnboarding.ps1 -CsvPath .\config\users-sample.csv `
    -DefaultOU "OU=Users,OU=Company,DC=contoso,DC=com" -UpnSuffix contoso.com -WhatIf

# Create the users
.\scripts\New-ADUserOnboarding.ps1 -CsvPath .\config\users-sample.csv `
    -DefaultOU "OU=Users,OU=Company,DC=contoso,DC=com" -UpnSuffix contoso.com
~~~

### Offboarding

~~~powershell
# Single user, dry run
.\scripts\Disable-ADUserOffboarding.ps1 -Identity dana.levi `
    -DisabledOU "OU=Disabled Users,DC=contoso,DC=com" -Ticket IT-1234 -WhatIf

# Several users from a file, without prompting
Get-Content .\leavers.txt | .\scripts\Disable-ADUserOffboarding.ps1 `
    -DisabledOU "OU=Disabled Users,DC=contoso,DC=com" -Ticket IT-1250 -Confirm:$false
~~~

### Audit report

~~~powershell
.\scripts\Get-ADAuditReport.ps1 -InactiveDays 90 -SearchBase "OU=Users,OU=Company,DC=contoso,DC=com"
~~~

The report is saved as CSV (for filtering) and HTML (for sharing with management).

## 📁 Project structure

~~~text
powershell-ad-automation/
├── scripts/
│   ├── New-ADUserOnboarding.ps1
│   ├── Disable-ADUserOffboarding.ps1
│   └── Get-ADAuditReport.ps1
├── config/
│   └── users-sample.csv
├── .gitignore        # keeps logs, reports and backups out of Git
└── LICENSE
~~~

## 🗺️ Roadmap

- [ ] Pester tests with mocked AD cmdlets
- [ ] Microsoft 365 / Entra ID license assignment during onboarding
- [ ] Scheduled audit report with email delivery
- [ ] GitHub Actions workflow running PSScriptAnalyzer on every push

## 👤 Author

**Shai Madar** · IT & DevOps Engineer
[LinkedIn](https://www.linkedin.com/in/shai-madar) · [Email](mailto:shai@mcomsa.email)
