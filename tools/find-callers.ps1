# Find the function containing an RVA and the direct call sites targeting it.
param(
    [string]$Path = "testapps\softoxide-calculator.exe",
    [int]$Rva = 0x3F7EF6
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

# Walk backwards for a plausible function start: a 0x40/0x48 sub rsp prologue.
$text = $sections | Where-Object { $_.Name -eq '.text' } | Select-Object -First 1
$base = [int64]$text.RawPtr
$textVa = [uint32]$text.VA
$textSize = [uint32]$text.RawSz

$funcStart = $Rva
for ($r = $Rva; $r -gt $textVa; $r--) {
    $off = Rva2Off([uint32]$r)
    if ($off -lt 0) { break }
    # Common x64 prologue: push rbp (55) or mov [rsp+X],reg (48 89 ..) after sub rsp
    if ($b[$off] -eq 0x55 -and $b[$off + 1] -eq 0x48 -and $b[$off + 2] -eq 0x83 -and $b[$off + 3] -eq 0xEC) {
        $funcStart = $r
        break
    }
}
"function start guess: 0x{0:X}" -f $funcStart

# Find direct E8 calls whose target is the function start.
$callers = @()
for ($r = $textVa; $r -lt ($textVa + $textSize - 5); $r++) {
    $off = Rva2Off([uint32]$r)
    if ($off -lt 0) { continue }
    if ($b[$off] -ne 0xE8) { continue }
    $disp = [BitConverter]::ToInt32($b, $off + 1)
    $target = [int64]$r + 5 + $disp
    if ($target -eq $funcStart) { $callers += $r }
}
"callers of 0x{0:X}:" -f $funcStart
foreach ($c in $callers) { "  RVA 0x{0:X}" -f $c }
