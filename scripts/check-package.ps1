[CmdletBinding()]
param([switch]$Studio)
$ErrorActionPreference='Stop'
Push-Location (Split-Path $PSScriptRoot -Parent)
try {
    $zip=(Resolve-Path '.\artifacts\Sillguard-0.2.0-win-x64.zip').Path
    if ((Get-FileHash -LiteralPath $zip).Hash -ne (Get-Content -LiteralPath "$zip.sha256").Split(' ')[0]) {
        throw 'Package digest mismatch.'
    }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $dest=Join-Path (Get-Location) ('artifacts\check-'+[Guid]::NewGuid().ToString('N'))
    [IO.Compression.ZipFile]::ExtractToDirectory($zip,$dest)
    $cli=Join-Path $dest 'sillguard.exe'
    $rows=& $cli explain "$dest\wwwroot\demo\policy.json" "$dest\wwwroot\demo\observations.json" | ConvertFrom-Json
    if ($LASTEXITCODE -or $rows.Count -ne 7 -or @($rows | Where-Object decision -eq 'deny').Count -ne 4) {
        throw 'Packaged evaluation results differ from the fixture.'
    }
    $markdown=Get-ChildItem -LiteralPath $dest -File -Recurse -Filter '*.md'
    foreach ($doc in $markdown) {
        $links=[regex]::Matches([IO.File]::ReadAllText($doc.FullName),'\]\(([^)]+)\)')
        foreach ($link in $links) {
            $v=$link.Groups[1].Value.Split('#')[0]
            if($v -and $v -notlike 'https:*' -and !(Test-Path -LiteralPath (Join-Path $doc.DirectoryName $v))) {
                throw "Missing local link in $($doc.Name) to $v."
            }
        }
    }
    Write-Output 'PASS archive SHA-256, extraction, demo decisions and local Markdown links.'
    if ($Studio) {
        $previous=$env:SILLGUARD_EXE
        try {
            $env:SILLGUARD_EXE=$cli
            node.exe scripts\studio-check.cjs
            if ($LASTEXITCODE) {throw 'Packaged Studio checks failed.'}
        } finally { $env:SILLGUARD_EXE=$previous }
    }
} finally {Pop-Location}
