#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    Generates an Active Directory security and hygiene report (CSV + HTML).

.DESCRIPTION
    Scans user accounts and flags common risks:
      - Inactive accounts: enabled, older than the threshold, with no logon in that period
      - Passwords that never expire on enabled accounts
      - Locked-out accounts
      - Disabled accounts that are still members of groups
    Results are saved as a CSV file for filtering and as an HTML report for sharing.

    Note: LastLogonDate is based on lastLogonTimestamp, which can lag by up to 14 days.

.PARAMETER InactiveDays
    Number of days without a logon after which an account is flagged. Default: 90.

.PARAMETER SearchBase
    Optional OU distinguished name to limit the scan.

.PARAMETER OutputPath
    Folder for the reports. Created if it does not exist.

.EXAMPLE
    .\Get-ADAuditReport.ps1 -InactiveDays 60 -SearchBase "OU=Users,OU=Company,DC=contoso,DC=com"
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 3650)]
    [int]$InactiveDays = 90,

    [string]$SearchBase,

    [string]$OutputPath = '.\reports'
)

if (-not (Test-Path -Path $OutputPath)) {
    New-Item -ItemType Directory -Path $OutputPath | Out-Null
}

$timestamp = Get-Date -Format 'yyyyMMdd-HHmm'
$now       = Get-Date
$cutoff    = $now.AddDays(-$InactiveDays)

$adParams = @{
    Filter     = '*'
    Properties = 'LastLogonDate', 'PasswordNeverExpires', 'PasswordLastSet', 'LockedOut', 'MemberOf', 'WhenCreated', 'Department'
}
if ($SearchBase) { $adParams.SearchBase = $SearchBase }

Write-Host 'Collecting user accounts...'
$users = @(Get-ADUser @adParams)
Write-Host "Scanning $($users.Count) accounts..."

$findings = [System.Collections.Generic.List[object]]::new()

function Add-Finding {
    param($User, [string]$Check, [string]$Detail)
    $findings.Add([pscustomobject]@{
        Check          = $Check
        SamAccountName = $User.SamAccountName
        Name           = $User.Name
        Department     = $User.Department
        Enabled        = $User.Enabled
        LastLogonDate  = $User.LastLogonDate
        Detail         = $Detail
    })
}

foreach ($u in $users) {
    $isOldEnough = $u.WhenCreated -lt $cutoff
    $noRecentLogon = (-not $u.LastLogonDate) -or ($u.LastLogonDate -lt $cutoff)

    if ($u.Enabled -and $isOldEnough -and $noRecentLogon) {
        $detail = if ($u.LastLogonDate) {
            "No logon for $([int]($now - $u.LastLogonDate).TotalDays) days"
        }
        else {
            'Never logged on'
        }
        Add-Finding -User $u -Check 'Inactive account' -Detail $detail
    }

    if ($u.Enabled -and $u.PasswordNeverExpires) {
        Add-Finding -User $u -Check 'Password never expires' -Detail "Password last set: $($u.PasswordLastSet)"
    }

    if ($u.LockedOut) {
        Add-Finding -User $u -Check 'Locked out' -Detail ''
    }

    if (-not $u.Enabled -and $u.MemberOf.Count -gt 0) {
        Add-Finding -User $u -Check 'Disabled account still in groups' -Detail "$($u.MemberOf.Count) group(s)"
    }
}

# --- CSV ----------------------------------------------------------------
$csvFile = Join-Path -Path $OutputPath -ChildPath "ad-audit-$timestamp.csv"
$findings | Sort-Object Check, SamAccountName | Export-Csv -Path $csvFile -NoTypeInformation -Encoding UTF8

# --- HTML ---------------------------------------------------------------
$summary = $findings |
    Group-Object -Property Check |
    Sort-Object -Property Count -Descending |
    Select-Object @{ Name = 'Check'; Expression = { $_.Name } }, Count

$style = @'
<style>
  body  { font-family: Segoe UI, Arial, sans-serif; margin: 24px; color: #1f2937; }
  h1    { color: #0e3a5c; margin-bottom: 4px; }
  p     { color: #6b7280; margin-top: 0; }
  table { border-collapse: collapse; margin-bottom: 28px; }
  th    { background: #0e3a5c; color: #ffffff; text-align: left; padding: 6px 12px; }
  td    { border-bottom: 1px solid #e5e7eb; padding: 6px 12px; }
  tr:nth-child(even) td { background: #f9fafb; }
</style>
'@

$header      = "<h1>Active Directory Audit Report</h1><p>Generated $($now.ToString('yyyy-MM-dd HH:mm')) | $($users.Count) accounts scanned | Inactivity threshold: $InactiveDays days</p>"
$summaryHtml = $summary | ConvertTo-Html -Fragment -PreContent '<h2>Summary</h2>'
$detailHtml  = $findings | Sort-Object Check, SamAccountName | ConvertTo-Html -Fragment -PreContent '<h2>Findings</h2>'

$htmlFile = Join-Path -Path $OutputPath -ChildPath "ad-audit-$timestamp.html"
ConvertTo-Html -Title 'AD Audit Report' -Head $style -Body (@($header) + $summaryHtml + $detailHtml) |
    Out-File -FilePath $htmlFile -Encoding UTF8

# --- Console summary ----------------------------------------------------
Write-Host ''
Write-Host "Findings: $($findings.Count)" -ForegroundColor Cyan
$summary | Format-Table -AutoSize | Out-Host
Write-Host "CSV report : $csvFile"
Write-Host "HTML report: $htmlFile"
