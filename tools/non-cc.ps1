# Find non-0xCC regions in a PE image section (debug aid).
param([string]$Path = "testapps\diskpart.exe", [int]$Rva = 0x1F000, [int]$Len = 0x1000)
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
$runs = @()
$i = 0
while ($i -lt $Len) {
    if ($b[$off + $i] -ne 0xCC) {
        $start = $i
        while ($i -lt $Len -and $b[$off + $i] -ne 0xCC) { $i++ }
        $runs += [pscustomobject]@{ Rva = $Rva + $start; Len = $i - $start }
    } else {
        $i++
    }
}
foreach ($r in $runs) { "non-CC run: RVA 0x{0:X} len {1}" -f $r.Rva, $r.Len }
"runs: $($runs.Count)"
