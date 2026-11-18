# Scan .text for RIP-relative stores targeting a given RVA (global initialization).
param(
    [string]$Path = "testapps\diskpart.exe",
    [int]$Target = 0x2775B
)
$b = [System.IO.File]::ReadAllBytes((Resolve-Path $Path))
$peOff = [BitConverter]::ToInt32($b, 0x3C)
$optOff = $peOff + 24
$n = [BitConverter]::ToUInt16($b, $peOff + 6)
$szOpt = [BitConverter]::ToUInt16($b, $peOff + 20)
for ($i = 0; $i -lt $n; $i++) {
    $s = $optOff + $szOpt + $i * 40
    $name = [System.Text.Encoding]::ASCII.GetString($b, $s, 8).TrimEnd([char]0)
    if ($name -ne ".text") { continue }
    $rva = [BitConverter]::ToUInt32($b, $s + 12)
    $size = [BitConverter]::ToUInt32($b, $s + 16)
    $ptr = [BitConverter]::ToUInt32($b, $s + 20)
    # mov [rip+disp32], reg  and  lea reg, [rip+disp32]
    # mov store:    48 89 /8  (mod=00 rm=101)
    # lea:          48 8D /r  (mod=00 rm=101)
    $regnames = @("rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi")
    $found = 0
    foreach ($kind in @(@{Opcode=0x89; Label="store"}, @{Opcode=0x8D; Label="lea"})) {
        for ($off = 0; $off -lt ($size - 10); $off++) {
            if ($b[$ptr + $off] -ne 0x48 -or $b[$ptr + $off + 1] -ne $kind.Opcode) { continue }
            $modrm = $b[$ptr + $off + 2]
            if (($modrm -band 0xC7) -ne 0x05) { continue }
            $reg = ($modrm -band 0x38) -shr 3
            $disp = [BitConverter]::ToInt32($b, $ptr + $off + 3)
            $effective = [int64]$rva + $off + 7 + $disp
            if ($effective -eq $Target) {
                "  {0} to 0x{1:X}: {2} {3}  at rva 0x{4:X}" -f $kind.Label, $Target, $kind.Label, $regnames[$reg], ($rva + $off)
                $found++
            }
        }
    }
    if ($found -eq 0) { "  (no lea/store to 0x{0:X} found)" -f $Target }
}
