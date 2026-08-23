<#
    Regenerates remediation.ps1 by embedding payload\Show-WURebootNag.ps1 as
    base64 into remediation.template.ps1. Run this after ANY payload edit, then
    bump $PayloadVersion in all three files so deployed devices redeploy.
#>
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path

$payloadPath  = Join-Path $root 'payload\Show-WURebootNag.ps1'
$templatePath = Join-Path $root 'remediation.template.ps1'
$outPath      = Join-Path $root 'remediation.ps1'

$bytes = [System.IO.File]::ReadAllBytes($payloadPath)
$b64   = [Convert]::ToBase64String($bytes)

$tpl = [System.IO.File]::ReadAllText($templatePath)
if ($tpl -notmatch '@@PAYLOAD_B64@@') { throw "Placeholder @@PAYLOAD_B64@@ not found in template." }
$out = $tpl.Replace('@@PAYLOAD_B64@@', $b64)

[System.IO.File]::WriteAllText($outPath, $out, (New-Object System.Text.UTF8Encoding($false)))

# Verify the round trip so a mangled embed can never reach the fleet.
$rt = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b64))
$orig = [Text.Encoding]::UTF8.GetString($bytes)
if ($rt -ne $orig) { throw "Round-trip verification FAILED." }

$vPayload = ([regex]::Match($orig, "\`$PayloadVersion\s*=\s*'([^']+)'")).Groups[1].Value
$vRemed   = ([regex]::Match($out,  "\`$PayloadVersion\s*=\s*'([^']+)'")).Groups[1].Value
$vEval    = ([regex]::Match([System.IO.File]::ReadAllText((Join-Path $root 'evaluation.ps1')), "\`$PayloadVersion\s*=\s*'([^']+)'")).Groups[1].Value

Write-Output ("payload bytes    : {0}" -f $bytes.Length)
Write-Output ("base64 length    : {0}" -f $b64.Length)
Write-Output ("remediation.ps1  : {0} chars" -f $out.Length)
Write-Output ("round-trip       : OK")
Write-Output ("version payload  : {0}" -f $vPayload)
Write-Output ("version remediate: {0}" -f $vRemed)
Write-Output ("version evaluate : {0}" -f $vEval)
if ($vPayload -ne $vRemed -or $vPayload -ne $vEval) {
    Write-Output "WARNING: PayloadVersion mismatch across the three files."
    exit 2
}
Write-Output "versions aligned : OK"
