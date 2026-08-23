<#
=====================================================================
 WORKLET A - Remove Oracle Java SE   :: REMEDIATION
=====================================================================
 Uninstalls every Oracle Java SE product found by the evaluation
 (Oracle JRE 1.8.0.441 + Oracle JDK/JRE 17.0.12 on LAPTOP-UNNAMED07),
 then removes common leftovers. Idempotent and silent.

 NOTE: Running Java processes can block an MSI uninstall. This script
 stops the Java Quick Starter / Auto Updater services and (optionally)
 running java/javaw processes. Set $KillRunningJava = $false if a
 business-critical Java app may be running on the endpoint.
#>

$ErrorActionPreference = 'Continue'

# --- Tunables (keep in sync with the evaluation script) -------------
$TargetPublishers = @('Oracle', 'Oracle Corporation', 'Oracle America', 'Sun Microsystems')
$NamePatterns     = @('Java *', 'Java(TM)*', 'Java SE *', 'Java(TM) SE *',
                      'JavaFX*', 'Java Auto Updater', 'Java SE Development Kit*')
$ExtraJavaPaths   = @('C:\Program Files\Java\jdk-17', 'C:\Program Files\Java')
$KillRunningJava  = $true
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
            $pubMatch = $false
            foreach ($pub in $TargetPublishers) {
                if ($p.Publisher -and ($p.Publisher -like "*$pub*")) { $pubMatch = $true; break }
            }
            $nameMatch = $false
            foreach ($pat in $NamePatterns) { if ($p.DisplayName -like $pat) { $nameMatch = $true; break } }
            $looksJavaSE = ($p.DisplayName -like '*Java*') -and `
                           (($p.DisplayName -like '*Development Kit*') -or ($p.DisplayName -like '*Java 8*') -or ($p.DisplayName -like '*Java SE*'))
            if ($nameMatch -and ($pubMatch -or $looksJavaSE)) {
                $found += [pscustomobject]@{
                    DisplayName     = $p.DisplayName
                    ProductCode     = $_.PSChildName
                    UninstallString = $p.UninstallString
                    QuietUninstall  = $p.QuietUninstallString
                }
            }
        }
    }
    $found
}

Write-Output "=== Oracle Java removal started: $(Get-Date -Format s) ==="

# 1) Stop Java helper services / processes that block uninstall.
foreach ($svc in @('JavaQuickStarterService', 'jqs', 'Java Update Scheduler')) {
    $s = Get-Service -Name $svc -ErrorAction SilentlyContinue
    if ($s) {
        Write-Output "Stopping service: $($s.Name)"
        Stop-Service -Name $s.Name -Force -ErrorAction SilentlyContinue
    }
}
if ($KillRunningJava) {
    foreach ($proc in @('java', 'javaw', 'javaws', 'jusched', 'jucheck')) {
        Get-Process -Name $proc -ErrorAction SilentlyContinue | ForEach-Object {
            Write-Output "Stopping process: $($_.ProcessName) (PID $($_.Id))"
            Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue
        }
    }
}

# 2) Uninstall each registered Oracle Java product.
$installs = @(Get-OracleJavaInstalls)
if ($installs.Count -eq 0) {
    Write-Output "No registered Oracle Java products found."
} else {
    foreach ($i in $installs) {
        Write-Output "Uninstalling: $($i.DisplayName)"
        $done = $false

        # Prefer MSI product-code uninstall (silent, no reboot).
        if ($i.ProductCode -match '^\{[0-9A-Fa-f\-]+\}$') {
            $msiArgs = "/x $($i.ProductCode) /qn /norestart REBOOT=ReallySuppress"
            $p = Start-Process -FilePath 'msiexec.exe' -ArgumentList $msiArgs -Wait -PassThru -WindowStyle Hidden
            Write-Output "  msiexec exit code: $($p.ExitCode)"
            if ($p.ExitCode -in 0,1605,3010) { $done = $true }
        }

        # Fall back to a quiet/uninstall string.
        if (-not $done -and $i.QuietUninstall) {
            Write-Output "  Using QuietUninstallString"
            cmd.exe /c "$($i.QuietUninstall)" | Out-Null
            $done = $true
        } elseif (-not $done -and $i.UninstallString) {
            $u = $i.UninstallString
            if ($u -match 'msiexec' -and $u -match '\{[0-9A-Fa-f\-]+\}') {
                $u = $u -replace '/I', '/X'
                if ($u -notmatch '/qn') { $u = "$u /qn /norestart" }
            }
            Write-Output "  Using UninstallString: $u"
            cmd.exe /c "$u" | Out-Null
            $done = $true
        }
    }
}

# 3) Remove filesystem-only JDK/JRE roots (ZIP installs, e.g. jdk-17).
$jdk17 = 'C:\Program Files\Java\jdk-17'
if (Test-Path $jdk17) {
    Write-Output "Removing leftover JDK folder: $jdk17"
    Remove-Item -LiteralPath $jdk17 -Recurse -Force -ErrorAction SilentlyContinue
}

# 4) Clean common leftovers.
$leftovers = @(
    'HKLM:\SOFTWARE\MozillaPlugins\@java.com/JavaPlugin',
    'HKLM:\SOFTWARE\WOW6432Node\MozillaPlugins\@java.com/JavaPlugin',
    'C:\ProgramData\Oracle\Java'
)
foreach ($l in $leftovers) {
    if (Test-Path $l) {
        Write-Output "Removing leftover: $l"
        Remove-Item -LiteralPath $l -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# 5) Clear JAVA_HOME if it points at a now-removed Oracle Java path.
$jh = [Environment]::GetEnvironmentVariable('JAVA_HOME', 'Machine')
if ($jh -and ($jh -like '*\Java\*') -and -not (Test-Path $jh)) {
    Write-Output "Clearing stale JAVA_HOME: $jh"
    [Environment]::SetEnvironmentVariable('JAVA_HOME', $null, 'Machine')
}

# 6) Re-verify.
$remaining = @(Get-OracleJavaInstalls)
if ($remaining.Count -gt 0 -or (Test-Path $jdk17)) {
    Write-Output "WARNING: Oracle Java still present after remediation:"
    $remaining | ForEach-Object { Write-Output "  - $($_.DisplayName)" }
    if (Test-Path $jdk17) { Write-Output "  - $jdk17 (folder still present)" }
    Write-Output "=== Completed WITH WARNINGS: $(Get-Date -Format s) ==="
    exit 1
}

Write-Output "SUCCESS: All Oracle Java SE installs removed."
Write-Output "=== Completed: $(Get-Date -Format s) ==="
exit 0
