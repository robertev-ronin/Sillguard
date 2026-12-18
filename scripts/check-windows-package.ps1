[CmdletBinding()]
param([switch]$Wfp)
$ErrorActionPreference='Stop'
Push-Location (Split-Path $PSScriptRoot -Parent)
try {
    $zip=(Resolve-Path '.\artifacts\Sillguard-WindowsLab-0.3.0-win-x64.zip').Path
    if ((Get-FileHash -LiteralPath $zip).Hash -ne (Get-Content -LiteralPath "$zip.sha256").Split(' ')[0]) {
        throw 'WindowsLab package digest mismatch.'
    }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $dest=Join-Path (Get-Location) ('artifacts\check-windows-'+[Guid]::NewGuid().ToString('N'))
    [IO.Compression.ZipFile]::ExtractToDirectory($zip,$dest)
    foreach ($name in 'Sillguard.WindowsLab.exe','sample.json','README.md','SECURITY.md','Fixtures\Note.exe','Fixtures\Courier.exe') {
        if (!(Test-Path -LiteralPath (Join-Path $dest $name) -PathType Leaf)) { throw "Missing $name." }
    }
    if (Get-ChildItem -LiteralPath $dest -Recurse -File | Where-Object { $_.Name -in 'Tree.exe','Probe.exe','sillguard.exe' }) {
        throw 'Unexpected test or desktop binary.'
    }
    $cli=Join-Path $dest 'Sillguard.WindowsLab.exe'
    $sample=Join-Path $dest 'sample.json'
    $result=& $cli --disposable-vm plan $sample | ConvertFrom-Json
    if ($LASTEXITCODE -or !$result.plan.canApply -or $result.filters.Count -ne 9 -or
        $result.services.Count -ne 1 -or $result.services[0].serviceName -ne 'SillguardCourier' -or
        $result.services[0].runAs -ne 'NT AUTHORITY\LocalService' -or
        @($result.filters | Where-Object { $_.action -eq 'permit' -and $_.peer -eq '192.0.2.20' -and $_.remotePort -eq 42100 }).Count -ne 1) {
        throw 'Unexpected service and filter plan.'
    }
    $policy=Get-Content -LiteralPath $sample -Raw | ConvertFrom-Json
    foreach ($mode in 'disabled','audit') {
        $policy.mode=$mode
        $draft=Join-Path $dest "$mode.json"
        $policy | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $draft -Encoding utf8
        $passive=& $cli --disposable-vm plan $draft | ConvertFrom-Json
        if ($LASTEXITCODE -or $passive.filters.Count -ne 0 -or $passive.services.Count -ne 0) {
            throw "Unexpected changes in $mode plan."
        }
    }
    Write-Output 'PASS WindowsLab archive SHA-256, extraction, fixtures, service, network, audit and removal plans.'
    if ($Wfp) {
        & $cli preflight-fixture
        if ($LASTEXITCODE) { throw 'Readback failed.' }
    }
} finally { Pop-Location }
