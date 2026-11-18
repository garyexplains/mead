# Scan relocation entries: report entries whose RVA falls in a given range.
param([string]$Path = "testapps\diskpart.exe", [int]$Lo = 0x27800, [int]$Hi = 0x27900)
$b = [System.IO.File]::ReadAllBytes((Resolve-Path $Path))
$peOff = [BitConverter]::ToInt32($b, 0x3C)
$optOff = $peOff + 24
$n = [BitConverter]::ToUInt16($b, $peOff + 6)
$szOpt = [BitConverter]::ToUInt16($b, $peOff + 20)
$dirBase = $optOff + 112
$sections = @()
for ($i = 0; $i -lt $n; $i++) {
    $s = $optOff + $szOpt + $i * 40
    $sections += [pscustomobject]@{
        VA = [BitConverter]::ToUInt32($b, $s + 12); RawSz = [BitConverter]::ToUInt32($b, $s + 16); RawPtr = [BitConverter]::ToUInt32($b, $s + 20)
    }
}
function Rva2Off([uint32]$rva) {
    foreach ($s in $sections) {
        if ($rva -ge $s.VA -and $rva -lt ($s.VA + [Math]::Max($s.RawSz, 1))) { return [int64]$s.RawPtr + [int64]($rva - $s.VA) }
    }
    return [int64]-1
}
$relocRva = [BitConverter]::ToUInt32($b, $dirBase + 5 * 8)
$off = Rva2Off $relocRva
$hits = 0
while ($true) {
    if ($off -lt 0) { break }
    $bsz = [BitConverter]::ToUInt32($b, $off + 4)
    if ($bsz -lt 8) { break }
    $page = [BitConverter]::ToUInt32($b, $off)
    $cnt = ($bsz - 8) / 2
    for ($i = 0; $i -lt $cnt; $i++) {
        $e = [BitConverter]::ToUInt16($b, $off + 8 + $i * 2)
        $t = $e -shr 12
        $rva = $page + ($e -band 0xFFF)
        if ($rva -ge $Lo -and $rva -le $Hi) {
            "reloc: rva 0x$($rva.ToString('X')) type $t"
            $hits++
        }
    }
    $off += $bsz
}
"total hits: $hits"
