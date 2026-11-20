$ErrorActionPreference = 'Stop'

$src = Join-Path $PSScriptRoot 'main.cpp'
$obj = Join-Path $PSScriptRoot 'main.obj'
$exe = Join-Path (Split-Path $PSScriptRoot -Parent) 'win32-drive-sample.exe'

# Run from an x64 Native Tools Command Prompt or Developer PowerShell.
& cl.exe /nologo /c /O2 /GS- /Fo"$obj" "$src"
if ($LASTEXITCODE -ne 0) { throw "Compilation failed with exit code $LASTEXITCODE" }

& link.exe /nologo /machine:x64 /subsystem:console /entry:entry /nodefaultlib /out:"$exe" "$obj" kernel32.lib
if ($LASTEXITCODE -ne 0) { throw "Linking failed with exit code $LASTEXITCODE" }
Write-Output "Built $exe"
