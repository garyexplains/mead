#!/usr/bin/env bash
# Run from the repo with a built Linux runner and the Rung 4 sample executable.
# With DISPLAY unset, xvfb-run starts an isolated X server.
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
if [[ -z ${DISPLAY:-} ]]; then
    exec xvfb-run -a bash tools/test-linux-window-hierarchy.sh "$@"
fi

runner=${1:-target/debug/mead}
sample=${2:-testapps/win32-menu-sample.exe}
log=$(mktemp)
"$runner" run "$sample" >"$log" 2>&1 &
guest=$!
cleanup() {
    kill "$guest" 2>/dev/null || true
    wait "$guest" 2>/dev/null || true
    unlink "$log"
}
trap cleanup EXIT

for ((attempt = 0; attempt < 50; attempt++)); do
    if grep -q 'CreateWindowExW(class="MeadWin32MenuSampleClass".* -> hwnd' "$log"; then
        break
    fi
    if ! kill -0 "$guest" 2>/dev/null; then
        break
    fi
    sleep 0.1
done

if ! grep -q 'CreateWindowExW(class="MeadWin32MenuSampleClass".* -> hwnd' "$log" ||
   [[ $(grep -Ec 'CreateWindowExW\(class="(STATIC|BUTTON)".* -> hwnd' "$log") != 6 ]] ||
   [[ $(grep -c 'host window xid' "$log") != 1 ]]; then
    cat "$log" >&2
    exit 1
fi

xid=$(sed -n 's/.*host window xid \(0x[0-9A-F]*\).*/\1/p' "$log")
xwininfo -id "$xid" | grep 'mead Rung 4 Sample - Menus, Timer & Clipboard'
