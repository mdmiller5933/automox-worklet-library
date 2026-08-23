<#
=====================================================================
 WORKLET B - Remove Oracle WebLogic / Fusion Middleware   :: EVALUATION
=====================================================================
 Findings on LAPTOP-UNNAMED07:
   - Oracle WebLogic 12.2.1.4.0  (C:\Oracle\Middleware\Oracle_Home)
       ~230 oracle-weblogic-* CVE findings.
   - Apache Log4j Core 2.11.1 (Log4Shell family) - all hits are a
       DELETED WebLogic copy sitting in the Recycle Bin:
       C:\$Recycle.Bin\...\Middleware\Oracle_Home\oracle_common\
         modules\thirdparty\log4j-core-2.11.1.jar

 Strategy: UNINSTALL WebLogic outright (no patching). This eliminates
 every oracle-weblogic-* and bundled log4j finding by removing the
 product and purging the deleted-copy leftover.

 Automox contract:
   exit 0 -> COMPLIANT      (no Oracle middleware / homes / services /
                             inventory / vulnerable log4j present)
   exit 1 -> NON-COMPLIANT  (run remediation)
#>

$ErrorActionPreference = 'Stop'

# --- Tunables (keep in sync with the remediation script) ------------
# Oracle home / middleware roots to consider "installed".
$OracleRoots      = @('C:\Oracle')
# Central inventory locations.
$InventoryPaths   = @('C:\Program Files\Oracle\Inventory', 'C:\Program Files (x86)\Oracle\Inventory')
# Registry hives that indicate Oracle software.
$OracleRegKeys    = @('HKLM:\SOFTWARE\Oracle', 'HKLM:\SOFTWARE\WOW6432Node\Oracle')
# Service name/displayname patterns for Oracle middleware (NOT Java helpers - those are Worklet A).
$OracleSvcPatterns= @('Oracle WebLogic*', '*NodeManager*', 'Oracle*Service*', 'beasvc*')
# Vulnerable log4j-core versions (2.0 - 2.16.x are Log4Shell-family vulnerable).
$VulnLog4jPattern = 'log4j-core-2\.(?:[0-9]|1[0-6])\.'
# --------------------------------------------------------------------

$reasons = @()

# 1) Oracle home / middleware directories.
foreach ($root in $OracleRoots) {
    if (Test-Path $root) { $reasons += "Oracle home present: $root" }
}

# 2) Central inventory.
foreach ($inv in $InventoryPaths) {
    if (Test-Path $inv) { $reasons += "Oracle central inventory present: $inv" }
}

# 3) Oracle registry hives.
foreach ($rk in $OracleRegKeys) {
    if (Test-Path $rk) { $reasons += "Oracle registry key present: $rk" }
}

# 4) Oracle middleware Windows services.
$svc = Get-Service -ErrorAction SilentlyContinue | Where-Object {
    $s = $_
    ($OracleSvcPatterns | Where-Object { $s.Name -like $_ -or $s.DisplayName -like $_ }).Count -gt 0
}
if ($svc) { $svc | ForEach-Object { $reasons += "Oracle service present: $($_.Name) ($($_.DisplayName))" } }

# 5) Vulnerable log4j-core jars anywhere (incl. Recycle Bin leftovers).
$badLog4j = @()
foreach ($drive in (Get-PSDrive -PSProvider FileSystem | Where-Object { $_.Used -ne $null })) {
    try {
        Get-ChildItem -Path "$($drive.Name):\" -Recurse -File -Force -Filter 'log4j-core-*.jar' -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match $VulnLog4jPattern } |
            ForEach-Object { $badLog4j += $_.FullName }
    } catch { }
}
if ($badLog4j.Count -gt 0) {
    $reasons += "Vulnerable log4j-core jar(s) found: $($badLog4j.Count)"
    $badLog4j | Select-Object -First 10 | ForEach-Object { $reasons += "    $_" }
}

if ($reasons.Count -gt 0) {
    Write-Output "NON-COMPLIANT: Oracle middleware artifacts present:"
    $reasons | ForEach-Object { Write-Output "  - $_" }
    exit 1
}

Write-Output "COMPLIANT: No Oracle WebLogic/middleware artifacts or vulnerable log4j jars found."
exit 0
