$ErrorActionPreference = 'Stop'
$targets = @('C:\Users\garys\src\mead\testapps\notepad.exe', 'C:\Users\garys\src\mead\testapps\cmd.exe')

foreach ($t in $targets) {
    $b = [System.IO.File]::ReadAllBytes($t)
    Write-Output ""
    Write-Output ("##### {0}" -f $t)
    $peOff = [BitConverter]::ToInt32($b, 0x3C)
    $optOff = $peOff + 24
    $numSections = [BitConverter]::ToUInt16($b, $peOff + 6)
    $sizeOpt = [BitConverter]::ToUInt16($b, $peOff + 20)
    $dirBase = $optOff + 112
    $imgBase = [BitConverter]::ToUInt64($b, $optOff + 24)
    $sections = @()
    for ($i = 0; $i -lt $numSections; $i++) {
        $s = $optOff + $sizeOpt + $i * 40
        $sections += [pscustomobject]@{
            VA = [BitConverter]::ToUInt32($b, $s + 12); RawSz = [BitConverter]::ToUInt32($b, $s + 16); RawPtr = [BitConverter]::ToUInt32($b, $s + 20)
        }
    }
    function Rva2Off([uint64]$rva) {
        foreach ($s in $sections) {
            if ($rva -ge $s.VA -and $rva -lt ($s.VA + [Math]::Max($s.RawSz, 1))) { return [int64]$s.RawPtr + [int64]($rva - $s.VA) }
        }
        return [int64]-1
    }
    function Ptr2Off([uint64]$v, [bool]$isRvaMode) {
        if ($isRvaMode) { return (Rva2Off $v) }
        $imgBaseU = [uint64]$imgBase
        if ($v -gt $imgBaseU) { return (Rva2Off ($v - $imgBaseU)) }
        return (Rva2Off $v)
    }
    $delayRva = [BitConverter]::ToUInt32($b, $dirBase + 13 * 8)
    if ($delayRva -eq 0) { Write-Output "    (no delay imports)"; continue }
    $off = Rva2Off $delayRva
    $guard = 0
    while ($off -ge 0 -and $guard -lt 64) {
        $guard++
        $grAttrs   = [BitConverter]::ToUInt32($b, $off)
        $szNameV   = [BitConverter]::ToUInt32($b, $off + 4)
        $phmodV    = [BitConverter]::ToUInt32($b, $off + 8)
        $piatV     = [BitConverter]::ToUInt32($b, $off + 16)   # pINT: hint/name pointers
        if ($grAttrs -eq 0 -and $szNameV -eq 0 -and $piatV -eq 0) { break }
        $isRvaMode = ($grAttrs -band 1) -ne 0
        $nOff = Ptr2Off $szNameV $isRvaMode
        $dll = ""
        while ($nOff -ge 0 -and $nOff -lt $b.Length -and $b[$nOff] -ne 0) { $dll += [char]$b[$nOff]; $nOff++ }
        $names = New-Object System.Collections.Generic.List[string]
        $iOff = Ptr2Off $piatV $isRvaMode
        $g2 = 0
        while ($iOff -ge 0 -and $g2 -lt 512) {
            $g2++
            $v = [BitConverter]::ToUInt64($b, $iOff)
            if ($v -eq 0) { break }
            if (($v -shr 63) -eq 0) {
                $hOff = Ptr2Off ($v -band 0x7FFFFFFF) $isRvaMode
                if ($hOff -ge 0 -and ($hOff + 2) -lt $b.Length) {
                    $n = ""
                    while (($hOff + 2) -lt $b.Length -and $b[$hOff + 2] -ne 0) { $n += [char]$b[$hOff + 2]; $hOff++ }
                    $names.Add($n)
                } else { $names.Add("?ptr") }
            } else { $names.Add("<ord>") }
            $iOff += 8
        }
        Write-Output ("    DELAY-IMPORT {0} ({1}): {2}" -f $dll, $names.Count, (($names | Sort-Object) -join ', '))
        $off += 32
    }
}
