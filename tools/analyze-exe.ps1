param(
    [string[]]$Paths,
    [switch]$Brief
)

$ErrorActionPreference = 'Stop'

$targets = @()
if (-not $Paths) {
    $targets = Get-ChildItem -Path $PSScriptRoot -Recurse -Filter *.exe -File | ForEach-Object { $_.FullName }
} else {
    foreach ($p in $Paths) {
        if (Test-Path $p -PathType Leaf) { $targets += (Resolve-Path $p).Path }
        else { $targets += (Get-ChildItem -Path $p -Recurse -Filter *.exe -File | ForEach-Object { $_.FullName }) }
    }
}

$MachineNames = @{ 0x8664='x64'; 0x14C='x86'; 0xAA64='ARM64'; 0x1C0='ARM' }
$SubsysNames  = @{ 1='NATIVE'; 2='GUI'; 3='CONSOLE'; 9='CE'; 14='XBOX' }
$DirNames = @('Export','Import','Resource','Exception','Certificate','BaseReloc','Debug','Arch','GlobalPtr','TLS','LoadConfig','BoundImport','IAT','DelayImport','COM','.reserved14')

foreach ($exe in $targets) {
    $fi = Get-Item $exe
    Write-Output ""
    Write-Output ("########## {0}  ({1} bytes)" -f $fi.FullName, $fi.Length)
    $vi = $fi.VersionInfo
    Write-Output ("    VersionInfo: [{0}] v{1} / product [{2}]" -f $vi.FileDescription, $vi.FileVersion, $vi.ProductName)

    try {
        $b = [System.IO.File]::ReadAllBytes($exe)
    } catch {
        Write-Output "    !! cannot read: $_"
        continue
    }
    if ($b.Length -lt 0x40 -or $b[0] -ne 0x4D -or $b[1] -ne 0x5A) {
        Write-Output "    !! not MZ"
        continue
    }
    $peOff = [BitConverter]::ToInt32($b, 0x3C)
    if ($peOff -le 0 -or ($peOff + 24) -ge $b.Length) { Write-Output "    !! bad PE offset"; continue }
    $sig = [BitConverter]::ToUInt32($b, $peOff)
    if ($sig -ne 0x00004550) { Write-Output "    !! bad PE signature"; continue }

    $machine      = [BitConverter]::ToUInt16($b, $peOff + 4)
    $numSections  = [BitConverter]::ToUInt16($b, $peOff + 6)
    $sizeOpt      = [BitConverter]::ToUInt16($b, $peOff + 20)
    $chars        = [BitConverter]::ToUInt16($b, $peOff + 22)
    $optOff       = $peOff + 24
    $magic        = [BitConverter]::ToUInt16($b, $optOff)

    $isPE32plus = ($magic -eq 0x20B)
    if ($isPE32plus) {
        $subsys  = [BitConverter]::ToUInt16($b, $optOff + 68)
        $numRva  = [BitConverter]::ToInt32($b, $optOff + 108)
        $dirBase = $optOff + 112
        $imgBase = [BitConverter]::ToUInt64($b, $optOff + 24)
        $ep      = [BitConverter]::ToUInt32($b, $optOff + 16)
    } else {
        $subsys  = [BitConverter]::ToUInt16($b, $optOff + 68)
        $numRva  = [BitConverter]::ToInt32($b, $optOff + 92)
        $dirBase = $optOff + 96
        $imgBase = [BitConverter]::ToUInt32($b, $optOff + 28)
        $ep      = [BitConverter]::ToUInt32($b, $optOff + 16)
    }

    Write-Output ("    Machine={0}  PE32{1}  Subsystem={2}  EntryPoint=RVA 0x{3:X}  ImageBase=0x{4:X}  Characteristics=0x{5:X}" -f `
        $MachineNames[[int]$machine], $(if($isPE32plus){'+ (PE32+)'}else{''}), $SubsysNames[[int]$subsys], $ep, $imgBase, $chars)

    # sections
    $sections = @()
    for ($i = 0; $i -lt $numSections; $i++) {
        $s = $optOff + $sizeOpt + $i * 40
        $name = [System.Text.Encoding]::ASCII.GetString($b, $s, 8).TrimEnd([char]0)
        $sections += [pscustomobject]@{
            Name   = $name
            VA     = [BitConverter]::ToUInt32($b, $s + 12)
            VSize  = [BitConverter]::ToUInt32($b, $s + 8)
            RawSz  = [BitConverter]::ToUInt32($b, $s + 16)
            RawPtr = [BitConverter]::ToUInt32($b, $s + 20)
        }
    }
    Write-Output ("    Sections: " + (($sections | ForEach-Object { "{0}(VA 0x{1:X},raw 0x{2:X})" -f $_.Name,$_.VA,$_.RawSz }) -join ' '))

    # data dirs present
    $dirs = @()
    for ($i = 0; $i -lt [Math]::Min($numRva, 16); $i++) {
        $rva = [BitConverter]::ToUInt32($b, $dirBase + $i * 8)
        $sz  = [BitConverter]::ToUInt32($b, $dirBase + $i * 8 + 4)
        if ($rva -ne 0) { $dirs += ("{0}(0x{1:X},$sz)" -f $DirNames[$i], $rva) }
    }
    Write-Output ("    DataDirs: " + ($dirs -join ' '))

    $net = [BitConverter]::ToUInt32($b, $dirBase + 14 * 8)
    if ($net -ne 0) { Write-Output "    *** .NET (CLI) image ***" }

    function Rva2Off([uint32]$rva) {
        foreach ($s in $sections) {
            if ($rva -ge $s.VA -and $rva -lt ($s.VA + [Math]::Max($s.RawSz, 1))) {
                return [int64]$s.RawPtr + [int64]($rva - $s.VA)
            }
        }
        return [int64]-1
    }

    # imports
    $impRva = [BitConverter]::ToUInt32($b, $dirBase + 1 * 8)
    if ($impRva -eq 0) { Write-Output "    Imports: none"; continue }
    $off = Rva2Off $impRva
    $total = 0
    $dllSummaries = @()
    while ($off -ge 0) {
        $nameRva    = [BitConverter]::ToUInt32($b, $off + 12)
        $firstThunk = [BitConverter]::ToUInt32($b, $off + 16)
        if ($nameRva -eq 0) { break }
        $nOff = Rva2Off $nameRva
        $dll = ""
        while ($nOff -ge 0 -and $nOff -lt $b.Length -and $b[$nOff] -ne 0) { $dll += [char]$b[$nOff]; $nOff++ }
        $names = New-Object System.Collections.Generic.List[string]
        $iOff = Rva2Off $firstThunk
        $step = $(if ($isPE32plus) { 8 } else { 4 })
        $guard = 0
        while ($iOff -ge 0 -and $guard -lt 8192) {
            $guard++
            $v = $(if ($isPE32plus) { [BitConverter]::ToUInt64($b, $iOff) } else { [BitConverter]::ToUInt32($b, $iOff) })
            if ($v -eq 0) { break }
            $ordFlag = $(if ($isPE32plus) { ($v -shr 63) } else { ($v -shr 31) })
            if ($ordFlag -ne 0) {
                $names.Add(("<ord " + ($v -band 0xFFFF) + ">"))
            } else {
                $hRva = [uint32]($v -band 0x7FFFFFFF)
                $hOff = Rva2Off $hRva
                if ($hOff -ge 0 -and ($hOff + 2) -lt $b.Length) {
                    $n = ""
                    while (($hOff + 2) -lt $b.Length -and $b[$hOff + 2] -ne 0) { $n += [char]$b[$hOff + 2]; $hOff++ }
                    $names.Add($n)
                } else {
                    $names.Add(("?rva 0x" + $hRva.ToString('X')))
                }
            }
            $iOff += $step
        }
        $dllSummaries += [pscustomobject]@{ Dll = $dll; Count = $names.Count; Names = $names }
        $total += $names.Count
        $off += 20
    }
    Write-Output ("    Import summary: {0} DLLs, {1} functions" -f $dllSummaries.Count, $total)
    if ($Brief) {
        Write-Output ("      " + (($dllSummaries | ForEach-Object { "{0}({1})" -f $_.Dll, $_.Count }) -join ', '))
    } else {
        foreach ($d in ($dllSummaries | Sort-Object Dll)) {
            Write-Output ("      === {0} ({1}) ===" -f $d.Dll, $d.Count)
            Write-Output ("        " + (($d.Names | Sort-Object) -join ', '))
        }
    }
}
