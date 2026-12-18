[CmdletBinding()]
param([switch]$Lab,[switch]$Wfp,[switch]$Studio)
$ErrorActionPreference='Stop'
Push-Location (Split-Path $PSScriptRoot -Parent)
try {
    if ($Wfp -and !$Lab) {throw 'Use -Wfp with -Lab to check only the synthetic fixture.'}
    if ($Lab) { & "$PSScriptRoot\build-probe.ps1" }
    dotnet build tests -c Release
    if ($LASTEXITCODE) { throw 'Build failed.' }
    $options=@()
    if ($Lab) {$options+='--lab'}
    if ($Wfp) {$options+='--wfp'}
    & '.\tests\bin\Release\net10.0-windows\win-x64\Sillguard.Tests.exe' @options
    if ($LASTEXITCODE) {throw 'Tests failed.'}
    if ($Studio) {
        node.exe scripts\studio-check.cjs
        if ($LASTEXITCODE) {throw 'Studio checks failed.'}
    }
} finally { Pop-Location }
