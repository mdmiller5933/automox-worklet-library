<#
=====================================================================
 WORKLET A - Remove Oracle Java SE   :: EVALUATION
=====================================================================
 Target asset finding source: Rapid7 InsightVM report for LAPTOP-UNNAMED07
 Remediates ALL "Java CPU ..." / jre-vuln-* findings, which trace to
 two installed Oracle Java products:
   - Oracle JRE 1.8.0.441   (Java 8 Update 441, public JRE)
   - Oracle JRE/JDK 17.0.12 (C:\Program Files\Java\jdk-17)

 Automox contract:
   exit 0  -> COMPLIANT      (no Oracle Java found, do NOT remediate)
   exit 1  -> NON-COMPLIANT  (Oracle Java found, run remediation)

 Detection covers Java 8/9/10/11/17/any Oracle-published Java SE so the
 worklet stays useful as versions drift. Adjust $TargetPublishers /
 $NamePatterns if you intentionally keep a vendor-bundled Oracle Java.
#>

$ErrorActionPreference = 'Stop'

# --- Tunables -------------------------------------------------------
# Publishers that mark an install as "Oracle Java" (Sun = pre-Oracle Java 8 era).
$TargetPublishers = @('Oracle', 'Oracle Corporation', 'Oracle America', 'Sun Microsystems')
# DisplayName patterns that identify Java SE / JDK / JRE products.
$NamePatterns     = @('Java *', 'Java(TM)*', 'Java SE *', 'Java(TM) SE *',
                      'JavaFX*', 'Java Auto Updater', 'Java SE Development Kit*')
# Parent dirs whose immediate subfolders may be ZIP-extracted JDKs/JREs with no uninstall key.
$ExtraJavaPaths   = @('C:\Program Files\Java', 'C:\Program Files (x86)\Java')
# --------------------------------------------------------------------

function Get-OracleJavaInstalls {
    $uninstallRoots = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
    )
    $found = @()
    foreach ($root in $uninstallRoots) {
        if (-not (Test-Path $root)) { continue }
        Get-ChildItem $root -ErrorAction SilentlyContinue | ForEach-Object {
            $p = $null
            try { $p = Get-ItemProperty $_.PSPath -ErrorAction Stop } catch { return }
            if (-not $p.DisplayName) { return }

            $pubMatch  = $false
            foreach ($pub in $TargetPublishers) {
                if ($p.Publisher -and ($p.Publisher -like "*$pub*")) { $pubMatch = $true; break }
            }
            $nameMatch = $false
            foreach ($pat in $NamePatterns) {
                if ($p.DisplayName -like $pat) { $nameMatch = $true; break }
            }
            # Require a Java-ish name AND (Oracle/Sun publisher OR name explicitly says Java SE/JDK).
            $looksJavaSE = ($p.DisplayName -like '*Java*') -and `
                           (($p.DisplayName -like '*Development Kit*') -or ($p.DisplayName -like '*Java 8*') -or ($p.DisplayName -like '*Java SE*'))
            if ($nameMatch -and ($pubMatch -or $looksJavaSE)) {
                $found += [pscustomobject]@{
                    DisplayName     = $p.DisplayName
                    DisplayVersion  = $p.DisplayVersion
                    Publisher       = $p.Publisher
                    ProductCode     = $_.PSChildName        # MSI GUID when MSI-based
                    UninstallString = $p.UninstallString
                    QuietUninstall  = $p.QuietUninstallString
                    Source          = 'registry'
                }
            }
        }
    }

    # Filesystem-only JDKs (ZIP/extract installs with no uninstall key).
    foreach ($base in $ExtraJavaPaths) {
        if (Test-Path $base) {
            Get-ChildItem $base -Directory -ErrorAction SilentlyContinue | ForEach-Object {
                $dirFull = $_.FullName
                $javaExe = Join-Path $dirFull 'bin\java.exe'
                if (Test-Path $javaExe) {
                    $already = $found | Where-Object { $_.UninstallString -and ($_.UninstallString -like "*$dirFull*") }
                    if (-not $already) {
                        $ver = (Get-Item $javaExe).VersionInfo.ProductVersion
                        $found += [pscustomobject]@{
                            DisplayName     = "Filesystem JDK/JRE: $dirFull"
                            DisplayVersion  = $ver
                            Publisher       = '(filesystem)'
                            ProductCode     = $null
                            UninstallString = $null
                            QuietUninstall  = $null
                            Source          = $dirFull
                        }
                    }
                }
            }
        }
    }

    # De-dupe by DisplayName + version.
    $found | Sort-Object DisplayName, DisplayVersion -Unique
}

$installs = @(Get-OracleJavaInstalls)

if ($installs.Count -gt 0) {
    Write-Output "NON-COMPLIANT: Oracle Java SE detected ($($installs.Count) install(s)):"
    $installs | ForEach-Object {
        Write-Output ("  - {0} [{1}] ({2})" -f $_.DisplayName, $_.DisplayVersion, $_.Source)
    }
    exit 1
}

Write-Output "COMPLIANT: No Oracle Java SE installs detected."
exit 0
