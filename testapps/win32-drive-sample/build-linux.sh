#!/bin/sh
set -eu

sample_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
rust_lld="$(rustc --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"

cat > "$work/kernel32.def" <<'DEF'
LIBRARY KERNEL32.dll
EXPORTS
CreateDirectoryW
CreateFileW
WriteFile
CloseHandle
GetLastError
ExitProcess
DEF

"$rust_lld" -flavor link /lib "/def:$work/kernel32.def" /machine:x64 "/out:$work/kernel32.lib"
g++ -O2 -mabi=ms -ffreestanding -fno-stack-protector -fno-exceptions \
    -fno-asynchronous-unwind-tables -fno-ident -fpie \
    -c "$sample_dir/main.cpp" -o "$work/main.o"
ld -mi386pep --no-insert-timestamp --subsystem console --entry entry \
    -o "$sample_dir/../win32-drive-sample.exe" "$work/main.o" "$work/kernel32.lib"
