[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
Push-Location (Split-Path $PSScriptRoot -Parent)
try {
    & "$PSScriptRoot\build-probe.ps1"
    $out=Join-Path (Get-Location) ('artifacts\package-'+[Guid]::NewGuid().ToString('N'))
    $zip=Join-Path (Get-Location) 'artifacts\Sillguard-0.3.0-win-x64.zip'
    dotnet publish src -c Release -r win-x64 --self-contained true -p:DebugType=None -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o $out
    if ($LASTEXITCODE) {throw 'Publish failed.'}
    Copy-Item -LiteralPath 'scripts\Start Studio.cmd','scripts\Start Demo.cmd','README.md','SECURITY.md' -Destination $out
    Copy-Item -LiteralPath 'docs','schema' -Destination $out -Recurse
    $noteDir=Join-Path $out 'Sample\Bin'
    [void][IO.Directory]::CreateDirectory($noteDir)
    [void][IO.Directory]::CreateDirectory((Join-Path $out 'Sample\Data'))
    Copy-Item -LiteralPath 'samples\note.json' -Destination (Join-Path $out 'Sample')
    Copy-Item -LiteralPath 'artifacts\lab\Note.exe' -Destination $noteDir
    $origin='https://github.com/robertev-ronin/Sillguard/blob/v0.3.0/'
    foreach ($doc in (Get-ChildItem -LiteralPath (Join-Path $out 'docs') -Filter '*.md')) {
        $text=[IO.File]::ReadAllText($doc.FullName).Replace('](../src/wwwroot/demo/','](../wwwroot/demo/')
        foreach ($folder in 'src','tests','samples','windows-lab','scripts') {
            $text=$text.Replace("](../$folder/","]($origin$folder/")
        }
        [IO.File]::WriteAllText($doc.FullName,$text,[Text.UTF8Encoding]::new($false))
    }
    $cli=Join-Path $out 'sillguard.exe'
    & $cli plan "$out\wwwroot\demo\policy.json" | Out-Null
    if ($LASTEXITCODE) { throw 'Packaged CLI failed to validate the demo.' }
    & $cli new sillguard-note "$noteDir\Note.exe" | Out-Null
    if ($LASTEXITCODE) { throw 'Packaged CLI failed to enroll Note.' }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    if (Test-Path -LiteralPath $zip) { throw "An archive already exists. Move $zip before packaging again." }
    [IO.Compression.ZipFile]::CreateFromDirectory($out,$zip)
    $digest=(Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash
    [IO.File]::WriteAllText("$zip.sha256", "$digest  $([IO.Path]::GetFileName($zip))")
    Write-Output "Bundle $out"
    Write-Output "SHA256 $digest"
} finally { Pop-Location }
