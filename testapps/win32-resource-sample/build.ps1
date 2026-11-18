$ErrorActionPreference = 'Stop'

$cl = 'C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\cl.exe'
$rc = 'C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\rc.exe'
$msvcInc = 'C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\MSVC\14.44.35207\include'
$msvcLib = 'C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\MSVC\14.44.35207\lib\x64'
$sdkInc = 'C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0'
$sdkLib = 'C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0'

$env:INCLUDE = "$msvcInc;$sdkInc\ucrt;$sdkInc\um;$sdkInc\shared"
$env:LIB = "$msvcLib;$sdkLib\ucrt\x64;$sdkLib\um\x64"

$rcSrc = Join-Path $PSScriptRoot 'resources.rc'
$resFile = Join-Path $PSScriptRoot 'resources.res'
$src = Join-Path $PSScriptRoot 'main.cpp'
$obj = Join-Path $PSScriptRoot 'main.obj'
$exe = Join-Path (Split-Path $PSScriptRoot -Parent) 'win32-resource-sample.exe'

& $rc /nologo /fo "$resFile" "$rcSrc"
if ($LASTEXITCODE -ne 0) {
    throw "rc.exe failed with exit code $LASTEXITCODE"
}

& $cl /nologo /utf-8 $src $resFile /Fo"$obj" /Fe"$exe" user32.lib gdi32.lib /link /SUBSYSTEM:WINDOWS
if ($LASTEXITCODE -ne 0) {
    throw "Compilation failed with exit code $LASTEXITCODE"
}
Remove-Item $obj,$resFile -Force -ErrorAction SilentlyContinue
Write-Output "Built $exe"
