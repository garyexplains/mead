$ErrorActionPreference = 'Stop'

$cl = 'C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\cl.exe'
$msvcInc = 'C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\MSVC\14.44.35207\include'
$msvcLib = 'C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\MSVC\14.44.35207\lib\x64'
$sdkInc = 'C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0'
$sdkLib = 'C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0'

$env:INCLUDE = "$msvcInc;$sdkInc\ucrt;$sdkInc\um;$sdkInc\shared"
$env:LIB = "$msvcLib;$sdkLib\ucrt\x64;$sdkLib\um\x64"

$testappsDir = Split-Path $PSScriptRoot -Parent

$pluginSrc = Join-Path $PSScriptRoot 'plugin.cpp'
$pluginObj = Join-Path $PSScriptRoot 'plugin.obj'
$pluginDll = Join-Path $testappsDir 'mead-plugin.dll'
$pluginLib = Join-Path $testappsDir 'mead-plugin.lib'
$pluginExp = Join-Path $testappsDir 'mead-plugin.exp'

Write-Host "[build] Compiling guest DLL $pluginSrc -> $pluginDll ..."
& $cl /nologo /utf-8 /LD $pluginSrc /Fo"$pluginObj" /Fe"$pluginDll" kernel32.lib user32.lib /link '/EXPORT:PluginTransformByOrdinal,@7' /IMPLIB:"$pluginLib"
if ($LASTEXITCODE -ne 0) {
    throw "DLL compilation failed with exit code $LASTEXITCODE"
}
Remove-Item $pluginObj,$pluginLib,$pluginExp -Force -ErrorAction SilentlyContinue
Write-Host "[build] Built $pluginDll"

$src = Join-Path $PSScriptRoot 'main.cpp'
$obj = Join-Path $PSScriptRoot 'main.obj'
$exe = Join-Path $testappsDir 'win32-dll-sample.exe'

Write-Host "[build] Compiling $src -> $exe ..."
& $cl /nologo /utf-8 $src /Fo"$obj" /Fe"$exe" user32.lib gdi32.lib /link /SUBSYSTEM:WINDOWS
if ($LASTEXITCODE -ne 0) {
    throw "EXE compilation failed with exit code $LASTEXITCODE"
}
Remove-Item $obj -Force -ErrorAction SilentlyContinue
Write-Host "[build] Built $exe"
