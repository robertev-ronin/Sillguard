[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
$out=Join-Path $root 'artifacts\lab'
[void][IO.Directory]::CreateDirectory($out)
$cl=Get-Command cl.exe -ErrorAction SilentlyContinue
if ($cl) { $tools=Split-Path $cl.Source -Parent }
else {
    $compiler=Get-ChildItem "$env:ProgramFiles\Microsoft Visual Studio\*\*\VC\Tools\MSVC\*\bin\Hostx64\x64\cl.exe" |
        Sort-Object FullName -Descending | Select-Object -First 1
    if (!$compiler) {throw 'Install Visual Studio C++ x64 build tools.'}
    $tools=Split-Path $compiler.FullName -Parent
}
$sdk=Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\Lib\*\um\x64\kernel32.lib" | Sort-Object FullName -Descending | Select-Object -First 1
if (!$sdk) {throw 'Install the Windows SDK x64 libraries.'}
$lib=Split-Path $sdk.FullName -Parent
& "$tools\cl.exe" /nologo /W4 /WX /c /GS- /Zl /O1 "/Fo$out\Probe.obj" "$root\tests\Probe.c"
if ($LASTEXITCODE) {throw 'Probe compile failed.'}
& "$tools\link.exe" /nologo /nodefaultlib /subsystem:windows /entry:entry /machine:x64 /dynamicbase /nxcompat "/out:$out\Probe.exe" "$out\Probe.obj" "$lib\kernel32.lib" "$lib\ws2_32.lib"
if ($LASTEXITCODE) {throw 'Probe link failed.'}
& "$tools\cl.exe" /nologo /W4 /WX /c /GS- /Zl /O1 "/Fo$out\Note.obj" "$root\samples\Note.c"
if ($LASTEXITCODE) {throw 'Note compile failed.'}
& "$tools\link.exe" /nologo /nodefaultlib /subsystem:windows /entry:entry /machine:x64 /dynamicbase /nxcompat "/out:$out\Note.exe" "$out\Note.obj" "$lib\kernel32.lib" "$lib\advapi32.lib"
if ($LASTEXITCODE) {throw 'Note link failed.'}
& "$tools\cl.exe" /nologo /W4 /WX /c /GS- /Zl /O1 "/Fo$out\Tree.obj" "$root\tests\Tree.c"
if ($LASTEXITCODE) {throw 'Tree compile failed.'}
& "$tools\link.exe" /nologo /nodefaultlib /subsystem:windows /entry:entry /machine:x64 /dynamicbase /nxcompat "/out:$out\Tree.exe" "$out\Tree.obj" "$lib\kernel32.lib" "$lib\advapi32.lib"
if ($LASTEXITCODE) {throw 'Tree link failed.'}
& "$tools\cl.exe" /nologo /W4 /WX /c /GS- /Zl /O1 "/Fo$out\Courier.obj" "$root\windows-lab\Courier.c"
if ($LASTEXITCODE) {throw 'Courier compile failed.'}
& "$tools\link.exe" /nologo /nodefaultlib /subsystem:windows /entry:entry /machine:x64 /dynamicbase /nxcompat "/out:$out\Courier.exe" "$out\Courier.obj" "$lib\kernel32.lib" "$lib\advapi32.lib" "$lib\ws2_32.lib"
if ($LASTEXITCODE) {throw 'Courier link failed.'}
