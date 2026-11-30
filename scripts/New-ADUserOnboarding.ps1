#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    Bulk-creates Active Directory users from a CSV file.

.DESCRIPTION
    Reads new-hire records from a CSV file and, for each one:
      - builds a unique sAMAccountName (first.last) and UPN
      - creates the account in the target OU with a random temporary password
      - forces a password change at first logon
      - sets the manager and adds the user to the groups listed in the CSV
    Every action is logged, and the script supports -WhatIf for safe dry runs.

.PARAMETER CsvPath
    Path to the CSV file. Required columns: FirstName, LastName, Department, Title.
    Optional columns: OU, Manager (sAMAccountName), Groups (separated by ';').

.PARAMETER DefaultOU
    Distinguished name of the OU used when a row has no OU value.

.PARAMETER UpnSuffix
    UPN suffix for new accounts, for example contoso.com.

.PARAMETER LogPath
    Folder for the log and results files. Created if it does not exist.

.PARAMETER ExportPasswords
    Adds the temporary passwords to the results file.
    Deliver that file through a secure channel and delete it afterwards.

.EXAMPLE
    .\New-ADUserOnboarding.ps1 -CsvPath .\config\users-sample.csv -DefaultOU "OU=Users,OU=Company,DC=contoso,DC=com" -UpnSuffix contoso.com -WhatIf

    Dry run: shows what would be created without changing Active Directory.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [ValidateScript({ Test-Path -Path $_ -PathType Leaf })]
    [string]$CsvPath,

    [Parameter(Mandatory)]
    [string]$DefaultOU,

    [Parameter(Mandatory)]
    [string]$UpnSuffix,

    [string]$LogPath = '.\logs',

    [switch]$ExportPasswords
)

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

function Get-SecureRandomIndex {
    param([Parameter(Mandatory)][int]$Max)
    $bytes = [byte[]]::new(4)
    $script:Rng.GetBytes($bytes)
    [int]([BitConverter]::ToUInt32($bytes, 0) % [uint32]$Max)
}

function New-RandomPassword {
    param([int]$Length = 16)
    $sets = @('ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnopqrstuvwxyz', '23456789', '!@#%^&*-_=+?')
    $all = -join $sets

    # One character from every set guarantees complexity rules are met
    $chars = [System.Collections.Generic.List[char]]::new()
    foreach ($set in $sets) { $chars.Add($set[(Get-SecureRandomIndex -Max $set.Length)]) }
    while ($chars.Count -lt $Length) { $chars.Add($all[(Get-SecureRandomIndex -Max $all.Length)]) }

    # Fisher-Yates shuffle so the guaranteed characters are not always first
    for ($i = $chars.Count - 1; $i -gt 0; $i--) {
        $j = Get-SecureRandomIndex -Max ($i + 1)
        $tmp = $chars[$i]; $chars[$i] = $chars[$j]; $chars[$j] = $tmp
    }
    -join $chars
}

function Get-UniqueSamAccountName {
    param(
        [Parameter(Mandatory)][string]$FirstName,
        [Parameter(Mandatory)][string]$LastName
    )
    $first = ($FirstName -replace '[^a-zA-Z]', '').ToLower()
    $last  = ($LastName  -replace '[^a-zA-Z]', '').ToLower()
    if (-not $first -or -not $last) {
        throw "Cannot build a username from '$FirstName $LastName'. Use Latin characters in the CSV."
    }

    # sAMAccountName is limited to 20 characters
    $base = "$first.$last"
    if ($base.Length -gt 20) { $base = $base.Substring(0, 20) }

    $candidate = $base
    $counter = 1
    while (Get-ADUser -Filter "SamAccountName -eq '$candidate'" -ErrorAction SilentlyContinue) {
        $suffix = [string]$counter
        $candidate = $base.Substring(0, [Math]::Min($base.Length, 20 - $suffix.Length)) + $suffix
        $counter++
    }
    $candidate
}

# --- Setup ---------------------------------------------------------------
if (-not (Test-Path -Path $LogPath)) {
    New-Item -ItemType Directory -Path $LogPath -WhatIf:$false | Out-Null
}
$timestamp      = Get-Date -Format 'yyyyMMdd-HHmmss'
$script:LogFile = Join-Path -Path $LogPath -ChildPath "onboarding-$timestamp.log"
$script:Rng     = [System.Security.Cryptography.RandomNumberGenerator]::Create()

$rows = @(Import-Csv -Path $CsvPath)
if ($rows.Count -eq 0) { throw 'The CSV file has no rows.' }

$required = 'FirstName', 'LastName', 'Department', 'Title'
$missing  = $required | Where-Object { $_ -notin $rows[0].PSObject.Properties.Name }
if ($missing) { throw "The CSV file is missing required columns: $($missing -join ', ')" }

Write-Log "Starting onboarding of $($rows.Count) user(s) from $CsvPath"

# --- Main loop -----------------------------------------------------------
$results = foreach ($row in $rows) {
    $displayName = "$($row.FirstName) $($row.LastName)".Trim()
    $sam = $null
    $upn = $null
    $ou  = if ($row.OU) { $row.OU } else { $DefaultOU }

    try {
        $sam      = Get-UniqueSamAccountName -FirstName $row.FirstName -LastName $row.LastName
        $upn      = "$sam@$UpnSuffix"
        $password = New-RandomPassword

        $userParams = @{
            Name                  = $displayName
            GivenName             = $row.FirstName
            Surname               = $row.LastName
            DisplayName           = $displayName
            SamAccountName        = $sam
            UserPrincipalName     = $upn
            Department            = $row.Department
            Title                 = $row.Title
            Path                  = $ou
            AccountPassword       = ConvertTo-SecureString -String $password -AsPlainText -Force
            ChangePasswordAtLogon = $true
            Enabled               = $true
            ErrorAction           = 'Stop'
        }
        if ($row.Manager) {
            $userParams.Manager = (Get-ADUser -Identity $row.Manager -ErrorAction Stop).DistinguishedName
        }

        if ($PSCmdlet.ShouldProcess($upn, "Create AD user in $ou")) {
            New-ADUser @userParams
            Write-Log "Created $upn in $ou"

            $groups = @($row.Groups -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            foreach ($group in $groups) {
                try {
                    Add-ADGroupMember -Identity $group -Members $sam -ErrorAction Stop
                    Write-Log "Added $sam to '$group'"
                }
                catch {
                    Write-Log "Could not add $sam to '$group': $($_.Exception.Message)" -Level WARN
                }
            }
            $status = 'Created'
        }
        else {
            $status = 'WhatIf'
        }

        $tempPassword = ''
        if ($ExportPasswords -and $status -eq 'Created') { $tempPassword = $password }

        [pscustomobject]@{
            DisplayName       = $displayName
            SamAccountName    = $sam
            UserPrincipalName = $upn
            OU                = $ou
            Status            = $status
            TempPassword      = $tempPassword
        }
    }
    catch {
        Write-Log "Failed to create '$displayName': $($_.Exception.Message)" -Level ERROR
        [pscustomobject]@{
            DisplayName       = $displayName
            SamAccountName    = $sam
            UserPrincipalName = $upn
            OU                = $ou
            Status            = "Failed: $($_.Exception.Message)"
            TempPassword      = ''
        }
    }
}

# --- Summary -------------------------------------------------------------
$resultFile = Join-Path -Path $LogPath -ChildPath "onboarding-results-$timestamp.csv"
$results | Export-Csv -Path $resultFile -NoTypeInformation -Encoding UTF8 -WhatIf:$false

$created = @($results | Where-Object { $_.Status -eq 'Created' }).Count
$failed  = @($results | Where-Object { $_.Status -like 'Failed*' }).Count
Write-Log "Finished. Created: $created | Failed: $failed | Total: $(@($results).Count)"
Write-Log "Results saved to $resultFile"
if ($ExportPasswords) {
    Write-Log 'The results file contains temporary passwords. Deliver it securely and delete it afterwards.' -Level WARN
}
