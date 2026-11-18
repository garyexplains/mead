# Find indirect `FF 15` call sites in .text and resolve their IAT slot -> imported name.
param([string]$Path = "testapps\calc.exe", [string]$Only = "3258")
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
        VA = [BitConverter]::ToUInt32($b, $s + 12); RawSz = [BitConverter]::ToUInt32($b, $s + 16); RawPtr = [BitConverter]::ToUInt32($b, $s + 20)
    }
}
function Rva2Off([uint32]$rva) {
    foreach ($s in $sections) {
        if ($rva -ge $s.VA -and $rva -lt ($s.VA + [Math]::Max($s.RawSz, 1))) { return [int64]$s.RawPtr + [int64]($rva - $s.VA) }
    }
    return [int64]-1
}
# chain IAT bases + names
$dirBase = $optOff + 112
$impRva = [BitConverter]::ToUInt32($b, $dirBase + 8)
$off = Rva2Off $impRva
$chains = @()
while ($true) {
    $nameRva = [BitConverter]::ToUInt32($b, $off + 12)
    $iatRva = [BitConverter]::ToUInt32($b, $off + 16)
    if ($nameRva -eq 0) { break }
    $no = Rva2Off $nameRva
    $dll = ""
    while ($b[$no] -ne 0) { $dll += [char]$b[$no]; $no++ }
    $chains += [pscustomobject]@{ Dll = $dll; Iat = $iatRva }
    $off += 20
}
function SlotToName([uint32]$slot) {
    foreach ($c in $chains) {
        if ($slot -ge $c.Iat) {
            $idx = ($slot - $c.Iat) / 8
            $v = [BitConverter]::ToUInt64($b, (Rva2Off $slot))
            if ($v -band 0x8000000000000000) { return ("{0}!ord" -f $c.Dll) }
            $hn = Rva2Off ([uint32]($v -band 0x7FFFFFFF))
            $name = ""
            $k = $hn + 2
            while ($b[$k] -ne 0) { $name += [char]$b[$k]; $k++ }
            return ("{0}!{1}" -f $c.Dll, $name)
        }
    }
    return "?"
}
function FindInChain([uint32]$slot) { foreach ($c in $chains) { if ($slot -eq $c.Iat) { return $true } }; $false }
$onlyVal = [Convert]::ToUInt32($Only, 16)
$text = $sections | Where-Object { $_.Name -eq ".text" }
$base = [int64]$text.RawPtr
for ($i = 0; $i -lt ($text.RawSz - 6); $i++) {
    if ($b[$base + $i] -eq 0xFF -and $b[$base + $i + 1] -eq 0x15) {
        $disp = [BitConverter]::ToUInt32($b, $base + $i + 2)
        $site = [uint32]($text.VA + $i)
        $slot = $site + 6 + $disp
        $name = SlotToName $slot
        if ($name -ne "?") {
            if ($slot -eq $onlyVal -or $Only -eq "*") {
                ("call-site RVA 0x{0:X} -> slot 0x{1:X} {2}" -f $site, $slot, $name)
            }
        }
    }
}
