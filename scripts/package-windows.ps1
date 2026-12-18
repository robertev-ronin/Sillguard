[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
Push-Location (Split-Path $PSScriptRoot -Parent)
try {
    & "$PSScriptRoot\build-probe.ps1"
    $out=Join-Path (Get-Location) ('artifacts\windows-'+[Guid]::NewGuid().ToString('N'))
    $zip=Join-Path (Get-Location) 'artifacts\Sillguard-WindowsLab-0.2.0-win-x64.zip'
    if (Test-Path -LiteralPath $zip) {throw 'Move the existing Windows lab archive first.'}
    $publish=$out+'-publish'
    dotnet publish windows-lab -c Release -r win-x64 --self-contained true -p:DebugType=None -o $publish
    if ($LASTEXITCODE) { throw 'Build failed.' }
    [void][IO.Directory]::CreateDirectory($out)
    # The shared project also builds a desktop entry point. Keep its managed library only.
    Get-ChildItem -LiteralPath $publish | Where-Object {
        $_.Name -notin 'sillguard.exe','sillguard.deps.json','sillguard.runtimeconfig.json','wwwroot'
    } | Copy-Item -Destination $out -Recurse
    Copy-Item -LiteralPath 'windows-lab\README.md','windows-lab\sample.json','SECURITY.md' -Destination $out
    $fixtures=Join-Path $out 'Fixtures'
    [void][IO.Directory]::CreateDirectory($fixtures)
    Copy-Item -LiteralPath 'artifacts\lab\Note.exe','artifacts\lab\Courier.exe' -Destination $fixtures
    $exe=Join-Path $out 'Sillguard.WindowsLab.exe'
    $result=& $exe --disposable-vm plan "$out\sample.json" | ConvertFrom-Json
    if($LASTEXITCODE -or !$result.plan.canApply -or $result.filters.Count -ne 9){ throw 'Check sample plan.' }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::CreateFromDirectory($out,$zip)
    $digest=(Get-FileHash -LiteralPath $zip).Hash
    [IO.File]::WriteAllText("$zip.sha256","$digest  $([IO.Path]::GetFileName($zip))")
    Write-Output "Bundle $out"
    Write-Output "SHA256 $digest"
} finally {Pop-Location}
