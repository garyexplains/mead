# For each import descriptor chain: DLL name, ILT RVA, FirstThunk (IAT) RVA,
# then each IAT slot value decoded (hint/name or ordinal).
param([string]$Path = "testapps\calc.exe")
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
function FooName([int64]$off) {
    $x = ""
    while ($off -ge 0 -and $off -lt $b.Length -and $b[$off] -ne 0) { $x += [char]$b[$off]; $off++ }
    return $x
}
$impRva = [BitConverter]::ToUInt32($b, $dirBase + 8)
$off = Rva2Off $impRva
while ($true) {
    $nameRva = [BitConverter]::ToUInt32($b, $off + 12)
    $iltRva = [BitConverter]::ToUInt32($b, $off)
    $iatRva = [BitConverter]::ToUInt32($b, $off + 16)
    if ($nameRva -eq 0) { break }
    $dll = FooName (Rva2Off $nameRva)
    "chain: $dll  ILT=0x{0:X} IAT=0x{1:X}" -f $iltRva, $iatRva
    $slotRva = $iatRva
    $guard = 0
    while ($guard -lt 24) {
        $guard++
        $v = [BitConverter]::ToUInt64($b, (Rva2Off $slotRva))
        if ($v -eq 0) { "  slot 0x{0:X}: <terminator>" -f $slotRva; break }
        if (($v -shr 63) -ne 0) {
            "  slot 0x{0:X}: ordinal" -f $slotRva
        } else {
            $hn = FooName ((Rva2Off ([uint32]($v -band 0x7FFFFFFF))) + 2)
            "  slot 0x{0:X}: hint-name RVA 0x{1:X} -> {2}" -f $slotRva, ($v -band 0x7FFFFFFF), $hn
        }
        $slotRva += 8
    }
    $off += 20
}
