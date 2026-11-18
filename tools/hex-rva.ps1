# Dump raw bytes at an RVA of a PE image (debug aid).
param([string]$Path = "testapps\calc.exe", [int]$Rva = 0x1740, [int]$Len = 384)
$b = [System.IO.File]::ReadAllBytes((Resolve-Path $Path))
$peOff = [BitConverter]::ToInt32($b, 0x3C)
$optOff = $peOff + 24
$n = [BitConverter]::ToUInt16($b, $peOff + 6)
$szOpt = [BitConverter]::ToUInt16($b, $peOff + 20)
$off = -1
for ($i = 0; $i -lt $n; $i++) {
    $s = $optOff + $szOpt + $i * 40
    $va = [BitConverter]::ToUInt32($b, $s + 12)
    $rawsz = [BitConverter]::ToUInt32($b, $s + 16)
    $rawptr = [BitConverter]::ToUInt32($b, $s + 20)
    if ($Rva -ge $va -and $Rva -lt ($va + $rawsz)) { $off = $rawptr + ($Rva - $va) }
}
if ($off -lt 0) { "unmapped RVA"; exit 1 }
for ($i = 0; $i -lt $Len; $i += 16) {
    $line = ""
    for ($j = 0; $j -lt 16; $j++) { $line += "{0:X2} " -f $b[$off + $i + $j] }
    ("RVA {0:X5}: {1}" -f ($Rva + $i), $line)
}
