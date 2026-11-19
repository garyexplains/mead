# Run from an x64 Visual Studio Developer PowerShell.
$ErrorActionPreference = 'Stop'

$src = Join-Path $PSScriptRoot 'main.c'
$obj = Join-Path $PSScriptRoot 'main.obj'
$exe = Join-Path (Split-Path $PSScriptRoot -Parent) 'win32-listbox-sample.exe'

& cl.exe /nologo /utf-8 /std:c11 /GS- /Zl /O2 $src /Fo"$obj" /Fe"$exe" user32.lib gdi32.lib kernel32.lib /link /SUBSYSTEM:WINDOWS /ENTRY:SampleEntry /NODEFAULTLIB
if ($LASTEXITCODE -ne 0) {
    throw "Compilation failed with exit code $LASTEXITCODE"
}
Remove-Item $obj -Force
Write-Output "Built $exe"
