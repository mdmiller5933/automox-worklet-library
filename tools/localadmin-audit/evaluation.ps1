# Contoso IT - Local Administrators Audit (READ-ONLY) - EVALUATION
# Enumerates the local Administrators group and compares it against the approved set.
# Makes NO changes of any kind. Contains no write, delete, add, or set operation.
#
# exit 0 = every member is approved (or device unreadable-but-clean)  -> remediation never runs
# exit 1 = at least one member outside the approved set, OR enumeration failed
#          -> the READ-ONLY reporter in remediation_code runs and prints full detail
#
# Runs 32-bit as SYSTEM under the Automox agent. Registry reads therefore use the explicit
# Registry64 view; group enumeration uses ADSI WinNT (bitness-neutral, and unlike
# Get-LocalGroupMember it does not throw on members whose SIDs no longer resolve).

$ErrorActionPreference = 'Stop'

# --- Approved local Administrators -------------------------------------------------
# All three SIDs below are Contoso-tenant-specific (they encode the directoryRole / group OBJECT
# id, not the well-known roleTemplateId) - do not copy them to another tenant.
# Verified against a live endpoint 2026-08-05: Windows materialises Entra role SIDs as real
# members of the local group, and ADSI reports them with class 'User'. Omitting the two role
# SIDs flags every Entra-joined device non-compliant.
$ApprovedSids = @(
    # AZ-PROD-EUC-Z_Users - added by Intune Settings Catalog policy "PROD_Workstation Admins"
    # (72771141-9ce2-e244-a016-42b6cfbe9b9d, assigned All Devices)
    'S-1-12-1-1602275853-1247425718-1480465330-2895230542',
    # Global Administrator role - present because tenant deviceRegistrationPolicy
    # azureADJoin.localAdmins.enableGlobalAdmins = true
    'S-1-12-1-1335867716-1273466623-4193217720-95081985',
    # Azure AD Joined Device Local Administrator role - the "additional local administrators"
    # slot. Currently ZERO members, so it grants nothing today, but anyone added to that role
    # becomes admin on every device instantly. Watch the role, not this SID.
    'S-1-12-1-3888894953-1124834824-1796821168-3142196691'
)
# The built-in Administrator account (RID 500) is always a member and is not a person.
$ApprovedSidPattern = '-500$'

function Get-AdminMembers {
    $grp = [ADSI]'WinNT://./Administrators,group'
    $out = New-Object System.Collections.ArrayList
    foreach ($m in @($grp.psbase.Invoke('Members'))) {
        $sid = 'UNRESOLVED'; $nm = ''; $cl = 'unknown'
        try { $nm = $m.GetType().InvokeMember('Name', 'GetProperty', $null, $m, $null) } catch {}
        try { $cl = $m.GetType().InvokeMember('Class', 'GetProperty', $null, $m, $null) } catch {}
        try {
            $b = $m.GetType().InvokeMember('objectSid', 'GetProperty', $null, $m, $null)
            $sid = (New-Object System.Security.Principal.SecurityIdentifier($b, 0)).Value
        } catch {}
        [void]$out.Add([pscustomobject]@{ sid = $sid; name = $nm; class = $cl })
    }
    , $out
}

try {
    $members = Get-AdminMembers
}
catch {
    # Surface unreadable devices rather than silently counting them clean.
    Write-Output ("ERROR enumerate-failed: {0}" -f $_.Exception.Message)
    exit 1
}

$unapproved = @($members | Where-Object {
        $ApprovedSids -notcontains $_.sid -and $_.sid -notmatch $ApprovedSidPattern
    })

Write-Output ("host={0} members={1} unapproved={2}" -f $env:COMPUTERNAME, @($members).Count, $unapproved.Count)
foreach ($u in $unapproved) {
    Write-Output ("UNAPPROVED sid={0} name={1} class={2}" -f $u.sid, $u.name, $u.class)
}

if ($unapproved.Count -gt 0) { exit 1 }
exit 0
