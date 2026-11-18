# Scan .text for the Rust panic-hook dispatch pattern:
#   mov rax,[rcx]; mov rdx,[rcx+8]; mov rcx,rax; call r8
# bytes: 48 8B 01 48 8B 51 08 48 89 C1 41 FF D0
param([string]$Path = "testapps\softoxide-calculator.exe")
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
    $pattern = [byte[]](0x4C,0x0F,0x45,0xC0)
    $found = 0
    for ($off = 0; $off -lt ($size - 16); $off++) {
        $match = $true
        for ($j = 0; $j -lt $pattern.Length; $j++) {
            if ($b[$ptr + $off + $j] -ne $pattern[$j]) { $match = $false; break }
        }
        if ($match) {
            # print 16 bytes before and 16 after for context
            $before = ($b[($ptr + $off - 12)..($ptr + $off - 1)] | ForEach-Object { $_.ToString("X2") }) -join " "
            $after = ($b[($ptr + $off + 4)..($ptr + $off + 19)] | ForEach-Object { $_.ToString("X2") }) -join " "
            "  cmovne r8,rax at rva 0x{0:X}  before={1}  after={2}" -f ($rva + $off), $before, $after
            $found++
        }
    }
    if ($found -eq 0) { "no cmovne r8,rax matches in .text" }
}
