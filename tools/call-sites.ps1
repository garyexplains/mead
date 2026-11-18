# Find direct call sites targeting an exact RVA (not a guessed function start).
param(
    [string]$Path = "testapps\softoxide-calculator.exe",
    [int]$Target = 0x3F7E50
)
$b = [System.IO.File]::ReadAllBytes((Resolve-Path $Path))
$peOff = [BitConverter]::ToInt32($b, 0x3C)
$optOff = $peOff + 24
$n = [BitConverter]::ToUInt16($b, $peOff + 6)
$szOpt = [BitConverter]::ToUInt16($b, $peOff + 20)
$sections = @()
for ($i = 0; $i -lt $n; $i++) {
    $s = $optOff + $szOpt + $i * 40
    $sections += [pscustomobject]@{
        Name = [System.Text.Encoding]::ASCII.GetString($b, $s, 8).TrimEnd([char]0)
        VA = [BitConverter]::ToUInt32($b, $s + 12)
        RawSz = [BitConverter]::ToUInt32($b, $s + 16)
        RawPtr = [BitConverter]::ToUInt32($b, $s + 20)
    }
}
function Rva2Off([uint32]$rva) {
    foreach ($s in $sections) {
        if ($rva -ge $s.VA -and $rva -lt ($s.VA + $s.RawSz)) { return [int64]$s.RawPtr + [int64]($rva - $s.VA) }
    }
    return [int64]-1
}
$text = $sections | Where-Object { $_.Name -eq '.text' } | Select-Object -First 1
$found = @()
for ($r = [uint32]$text.VA; $r -lt ($text.VA + $text.RawSz - 5); $r++) {
    $off = Rva2Off $r
    if ($off -lt 0) { continue }
    if ($b[$off] -ne 0xE8) { continue }
    $disp = [BitConverter]::ToInt32($b, $off + 1)
    if ([int64]$r + 5 + $disp -eq $Target) { $found += $r }
}
"call sites of 0x{0:X}:" -f $Target
foreach ($f in $found) { "  RVA 0x{0:X}" -f $f }
