# Contoso IT - Local Administrators Audit (READ-ONLY) - "REMEDIATION" = REPORTER ONLY
#
# This script REMEDIATES NOTHING. It re-enumerates local Administrators and prints one compact
# JSON line so per-device detail is captured in policy_run_results. There is deliberately no
# write/delete/add/set/Remove-LocalGroupMember call anywhere below - review before deploying.
#
# Emits: serial (the join key - hostnames differ across Intune/ScreenConnect/Automox), every
# Administrators member with its raw SID, and the machine's local user profiles. Raw SIDs are
# enough: S-1-12-1-a-b-c-d decodes to an Entra objectId centrally, so the endpoint never needs
# to resolve org identity.

$ErrorActionPreference = 'Continue'

# Contoso-tenant-specific SIDs (directoryRole / group object ids). See evaluation.ps1 for why the
# two role SIDs must be here: Windows materialises them as real local-group members.
$ApprovedSids = @(
    'S-1-12-1-1602275853-1247425718-1480465330-2895230542', # AZ-PROD-EUC-Z_Users (Intune policy)
    'S-1-12-1-1335867716-1273466623-4193217720-95081985', # Global Administrator role
    'S-1-12-1-3888894953-1124834824-1796821168-3142196691'  # Azure AD Joined Device Local Admin role
)
# These two role SIDs are grants-by-reference: report them so a central join can expand the role
# membership, since the endpoint cannot see who holds the role.
$RoleSids = @(
    'S-1-12-1-1335867716-1273466623-4193217720-95081985',
    'S-1-12-1-3888894953-1124834824-1796821168-3142196691'
)
$ApprovedSidPattern = '-500$'

# --- local Administrators (ADSI WinNT: bitness-neutral, tolerates unresolvable SIDs) ---
$members = New-Object System.Collections.ArrayList
$enumError = $null
try {
    $grp = [ADSI]'WinNT://./Administrators,group'
    foreach ($m in @($grp.psbase.Invoke('Members'))) {
        $sid = 'UNRESOLVED'; $nm = ''; $cl = 'unknown'; $disabled = $null
        try { $nm = $m.GetType().InvokeMember('Name', 'GetProperty', $null, $m, $null) } catch {}
        try { $cl = $m.GetType().InvokeMember('Class', 'GetProperty', $null, $m, $null) } catch {}
        try {
            $b = $m.GetType().InvokeMember('objectSid', 'GetProperty', $null, $m, $null)
            $sid = (New-Object System.Security.Principal.SecurityIdentifier($b, 0)).Value
        } catch {}
        if ($cl -eq 'User') {
            try {
                $uf = $m.GetType().InvokeMember('UserFlags', 'GetProperty', $null, $m, $null)
                $disabled = [bool]($uf -band 0x2)   # UF_ACCOUNTDISABLE
            } catch {}
        }
        [void]$members.Add([pscustomobject]@{ sid = $sid; name = $nm; class = $cl; disabled = $disabled })
    }
}
catch { $enumError = $_.Exception.Message }

# --- machine SID, to tell a truly local account from a domain one ---
# The ADSI computer-object route returns bytes SecurityIdentifier rejects on some builds
# (observed returning $null on WKS-SN0047), so fall back to the RID-500 account that ADSI
# already gave us: the local Administrator is always machineSid + '-500'.
$machineSid = $null
try {
    $cs = New-Object System.Security.Principal.SecurityIdentifier(([ADSI]'WinNT://./,computer').psbase.InvokeGet('objectSid'), 0)
    $machineSid = $cs.AccountDomainSid.Value
}
catch {}
if (-not $machineSid) {
    $b500 = @($members | Where-Object { $_.sid -match '^S-1-5-21-[\d-]+-500$' } | Select-Object -First 1)
    if ($b500.Count -gt 0) { $machineSid = $b500[0].sid -replace '-500$', '' }
}

# --- local user profiles, from the 64-bit registry view (worklet host is 32-bit) ---
$profiles = New-Object System.Collections.ArrayList
try {
    $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    $pl = $hklm.OpenSubKey('SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList')
    if ($pl) {
        foreach ($sub in $pl.GetSubKeyNames()) {
            if ($sub -notmatch '^S-1-(5-21|12-1)-') { continue }   # skip service SIDs
            $k = $pl.OpenSubKey($sub)
            if ($k) { [void]$profiles.Add([pscustomobject]@{ sid = $sub; path = $k.GetValue('ProfileImagePath') }) }
        }
    }
}
catch {}
$profileSids = @($profiles | ForEach-Object { $_.sid })

function Get-Kind($sid) {
    if ($RoleSids -contains $sid) { return 'entra-role' }
    if ($sid -like 'S-1-12-1-*') { return 'entra' }
    if ($sid -like 'S-1-5-32-*') { return 'builtin' }
    if ($machineSid -and $sid -like "$machineSid-*") { return 'local' }
    if ($sid -like 'S-1-5-21-*') { return 'domain' }
    return 'other'
}

$detail = @($members | ForEach-Object {
        $approved = ($ApprovedSids -contains $_.sid) -or ($_.sid -match $ApprovedSidPattern)
        [pscustomobject]@{
            sid        = $_.sid
            name       = $_.name
            class      = $_.class
            kind       = Get-Kind $_.sid
            disabled   = $_.disabled
            approved   = $approved
            hasProfile = ($profileSids -contains $_.sid)   # true => admin on a machine they log into
        }
    })

$serial = $null
try { $serial = (Get-CimInstance -ClassName Win32_BIOS -ErrorAction Stop).SerialNumber } catch {}
$console = $null
try { $console = (Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop).UserName } catch {}

$unapproved = @($detail | Where-Object { -not $_.approved })

$report = [pscustomobject]@{
    schema        = 'contoso.localadmin.audit/1'
    host          = $env:COMPUTERNAME
    serial        = $serial
    consoleUser   = $console
    machineSid    = $machineSid
    memberCount   = @($detail).Count
    unapprovedCnt = @($unapproved).Count
    # An unapproved admin who also has a profile here holds admin on a machine they log into.
    # Deliberately NOT called "own account": the endpoint cannot tell a person's primary account
    # from a z_ admin account or a shared local one. That IT/non-IT judgement is a central join
    # on the raw SIDs below, not something to decide here.
    unapprovedWithProfile = @($unapproved | Where-Object { $_.hasProfile }).Count
    enumError     = $enumError
    members       = $detail
    profiles      = @($profiles)
}

Write-Output 'LOCALADMIN_AUDIT_JSON_BEGIN'
Write-Output ($report | ConvertTo-Json -Depth 4 -Compress)
Write-Output 'LOCALADMIN_AUDIT_JSON_END'

exit 0
