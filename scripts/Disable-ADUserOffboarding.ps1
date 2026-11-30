#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    Offboards Active Directory users safely and consistently.

.DESCRIPTION
    For each user the script:
      - backs up current group memberships to a CSV file (for easy rollback)
      - disables the account and resets its password to a random value
      - removes all group memberships (the primary group is kept by AD)
      - stamps the description with the offboarding date and ticket number
      - moves the account to the disabled-users OU
    The script asks for confirmation per user by default and supports -WhatIf.

.PARAMETER Identity
    One or more sAMAccountNames. Accepts pipeline input.

.PARAMETER DisabledOU
    Distinguished name of the OU that holds disabled accounts.

.PARAMETER Ticket
    Ticket or request number, written to the account description for auditing.

.PARAMETER BackupPath
    Folder for group-membership backups. Created if it does not exist.

.PARAMETER LogPath
    Folder for log files. Created if it does not exist.

.EXAMPLE
    .\Disable-ADUserOffboarding.ps1 -Identity dana.levi -DisabledOU "OU=Disabled Users,DC=contoso,DC=com" -Ticket IT-1234 -WhatIf

    Dry run for a single user.

.EXAMPLE
    Get-Content .\leavers.txt | .\Disable-ADUserOffboarding.ps1 -DisabledOU "OU=Disabled Users,DC=contoso,DC=com" -Ticket IT-1250 -Confirm:$false

    Offboards every user listed in leavers.txt without prompting.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory, ValueFromPipeline)]
    [string[]]$Identity,

    [Parameter(Mandatory)]
    [string]$DisabledOU,

    [Parameter(Mandatory)]
    [string]$Ticket,

    [string]$BackupPath = '.\backups',

    [string]$LogPath = '.\logs'
)

begin {
    foreach ($dir in $BackupPath, $LogPath) {
        if (-not (Test-Path -Path $dir)) {
            New-Item -ItemType Directory -Path $dir -WhatIf:$false | Out-Null
        }
    }

    $timestamp      = Get-Date -Format 'yyyyMMdd-HHmmss'
    $script:LogFile = Join-Path -Path $LogPath -ChildPath "offboarding-$timestamp.log"
    $rng            = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $summary        = [System.Collections.Generic.List[object]]::new()

    function Write-Log {
        param(
            [Parameter(Mandatory)][string]$Message,
            [ValidateSet('INFO', 'WARN', 'ERROR')][string]$Level = 'INFO'
        )
        $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
        Add-Content -Path $script:LogFile -Value $line -WhatIf:$false
        switch ($Level) {
            'ERROR' { Write-Host $line -ForegroundColor Red }
            'WARN'  { Write-Host $line -ForegroundColor Yellow }
            default { Write-Host $line }
        }
    }

    function New-RandomPassword {
        # 24 random bytes as Base64, plus a fixed suffix that satisfies complexity rules.
        # Nobody needs to know this password: it only locks the account.
        $bytes = [byte[]]::new(24)
        $rng.GetBytes($bytes)
        [Convert]::ToBase64String($bytes) + 'aA1!'
    }

    if (-not (Get-ADOrganizationalUnit -Identity $DisabledOU -ErrorAction SilentlyContinue)) {
        throw "The disabled-users OU was not found: $DisabledOU"
    }

    Write-Log "Offboarding started. Ticket: $Ticket"
}

process {
    foreach ($id in $Identity) {
        try {
            $user   = Get-ADUser -Identity $id -Properties MemberOf, Description -ErrorAction Stop
            $sam    = $user.SamAccountName
            $groups = @($user.MemberOf)

            # Backup first, so the change can always be reversed
            $backupFile = Join-Path -Path $BackupPath -ChildPath "$sam-groups-$timestamp.csv"
            $groups |
                ForEach-Object { [pscustomobject]@{ SamAccountName = $sam; GroupDN = $_ } } |
                Export-Csv -Path $backupFile -NoTypeInformation -Encoding UTF8 -WhatIf:$false

            if (-not $PSCmdlet.ShouldProcess($sam, "Disable, reset password, remove $($groups.Count) group(s) and move to $DisabledOU")) {
                $summary.Add([pscustomobject]@{ SamAccountName = $sam; Status = 'Skipped' })
                continue
            }

            Disable-ADAccount -Identity $user -Confirm:$false -ErrorAction Stop
            Write-Log "Disabled $sam"

            $newPassword = ConvertTo-SecureString -String (New-RandomPassword) -AsPlainText -Force
            Set-ADAccountPassword -Identity $user -Reset -NewPassword $newPassword -Confirm:$false -ErrorAction Stop
            Write-Log "Reset password for $sam"

            foreach ($group in $groups) {
                try {
                    Remove-ADGroupMember -Identity $group -Members $user -Confirm:$false -ErrorAction Stop
                    Write-Log "Removed $sam from $group"
                }
                catch {
                    Write-Log "Could not remove $sam from $($group): $($_.Exception.Message)" -Level WARN
                }
            }

            $note = "Offboarded $(Get-Date -Format 'yyyy-MM-dd') | Ticket $Ticket"
            if ($user.Description) { $note = "$note | Was: $($user.Description)" }
            if ($note.Length -gt 1024) { $note = $note.Substring(0, 1024) }
            Set-ADUser -Identity $user -Description $note -Confirm:$false -ErrorAction Stop

            Move-ADObject -Identity $user.DistinguishedName -TargetPath $DisabledOU -Confirm:$false -ErrorAction Stop
            Write-Log "Moved $sam to $DisabledOU. Group backup: $backupFile"

            $summary.Add([pscustomobject]@{ SamAccountName = $sam; Status = 'Offboarded' })
        }
        catch {
            Write-Log "Failed to offboard '$id': $($_.Exception.Message)" -Level ERROR
            $summary.Add([pscustomobject]@{ SamAccountName = $id; Status = "Failed: $($_.Exception.Message)" })
        }
    }
}

end {
    $done   = @($summary | Where-Object { $_.Status -eq 'Offboarded' }).Count
    $failed = @($summary | Where-Object { $_.Status -like 'Failed*' }).Count
    Write-Log "Finished. Offboarded: $done | Failed: $failed | Total: $($summary.Count)"
    $summary
}
