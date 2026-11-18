$exe = Join-Path $PSScriptRoot 'softoxide-calculator.exe'
$b = [System.IO.File]::ReadAllBytes($exe)
$peOff = [BitConverter]::ToInt32($b, 0x3C)
$optOff = $peOff + 24
$numSections = [BitConverter]::ToUInt16($b, $peOff + 6)
$sections = @()
for ($i = 0; $i -lt $numSections; $i++) {
    $s = $optOff + 240 + $i * 40
    $sections += [pscustomobject]@{
        VA     = [BitConverter]::ToUInt32($b, $s + 12)
        RawSz  = [BitConverter]::ToUInt32($b, $s + 16)
        RawPtr = [BitConverter]::ToUInt32($b, $s + 20)
    }
}
function Rva2Off([uint32]$rva) {
    foreach ($s in $sections) {
        if ($rva -ge $s.VA -and $rva -lt ($s.VA + $s.RawSz)) {
            return [int64]$s.RawPtr + [int64]($rva - $s.VA)
        }
    }
    return [int64]-1
}
$impRva = [BitConverter]::ToUInt32($b, $optOff + 112 + 8)
$off = Rva2Off $impRva
while ($true) {
    if ($off -lt 0) { break }
    $nameRva     = [BitConverter]::ToUInt32($b, $off + 12)
    $firstThunk  = [BitConverter]::ToUInt32($b, $off + 16)
    if ($nameRva -eq 0) { break }
    $nOff = Rva2Off $nameRva
    $dll = ""
    while ($b[$nOff] -ne 0) { $dll += [char]$b[$nOff]; $nOff++ }
    $names = New-Object System.Collections.Generic.List[string]
    $iOff = Rva2Off $firstThunk
    $guard = 0
    while ($guard -lt 4096) {
        $guard++
        $v = [BitConverter]::ToUInt64($b, $iOff)
        if ($v -eq 0) { break }
        if (($v -shr 63) -ne 0) {
            $names.Add(("#ord " + ($v -band 0xFFFF)))
        } else {
            $hRva = [uint32]($v -band 0xFFFFFFFF)
            $hOff = Rva2Off $hRva
            if ($hOff -ge 0 -and ($hOff + 2) -lt $b.Length) {
                $n = ""
                while ($hOff + 2 -lt $b.Length -and $b[$hOff + 2] -ne 0) { $n += [char]$b[$hOff + 2]; $hOff++ }
                $names.Add($n)
            } else {
                $names.Add("?rva 0x" + $hRva.ToString('X'))
            }
        }
        $iOff += 8
    }
    $sorted = ($names | Sort-Object) -join ', '
    Write-Output "=== $dll ($($names.Count)) ==="
    Write-Output $sorted
    $off += 20
}
