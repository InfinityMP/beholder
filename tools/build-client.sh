#!/usr/bin/env bash
# Build the client libraries (static + shared) for the games (from macOS or Linux, with zig as the C compiler
# for ring and as the linker): dist/client/{linux-x86_64/{libbeholder_client.a,libbeholder.so},
# windows-x86_64-gnullvm/{...}, windows-x86-gnullvm/{...}, beholder.h}. One target dir: the repo's target/.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
export CC_x86_64_unknown_linux_gnu="$root/tools/zig/cc-linux.sh" AR_x86_64_unknown_linux_gnu="$root/tools/zig/ar.sh"
export CC_i686_pc_windows_gnullvm="$root/tools/zig/cc-windows-x86.sh" AR_i686_pc_windows_gnullvm="$root/tools/zig/ar.sh"
export CC_x86_64_pc_windows_gnullvm="$root/tools/zig/cc-windows.sh" AR_x86_64_pc_windows_gnullvm="$root/tools/zig/ar.sh"
out="$root/dist/client"
rm -rf "$out" && mkdir -p "$out/linux-x86_64" "$out/windows-x86_64-gnullvm"
cargo build --release -p beholder-client --target x86_64-unknown-linux-gnu
cargo build --release -p beholder-client --target x86_64-pc-windows-gnullvm
cargo build --release -p beholder-client --target i686-pc-windows-gnullvm  # 32-bit games (GoldeneyeMP)
cp target/x86_64-unknown-linux-gnu/release/libbeholder_client.a "$out/linux-x86_64/"
cp target/x86_64-unknown-linux-gnu/release/libbeholder_client.so "$out/linux-x86_64/libbeholder.so"
cp target/x86_64-pc-windows-gnullvm/release/libbeholder_client.a "$out/windows-x86_64-gnullvm/"
cp target/x86_64-pc-windows-gnullvm/release/beholder_client.dll "$out/windows-x86_64-gnullvm/beholder.dll"
cp target/x86_64-pc-windows-gnullvm/release/libbeholder_client.dll.a "$out/windows-x86_64-gnullvm/libbeholder.dll.a"
mkdir -p "$out/windows-x86-gnullvm"
cp target/i686-pc-windows-gnullvm/release/beholder_client.dll "$out/windows-x86-gnullvm/beholder.dll"
cp target/i686-pc-windows-gnullvm/release/libbeholder_client.dll.a "$out/windows-x86-gnullvm/libbeholder.dll.a"
cp target/i686-pc-windows-gnullvm/release/libbeholder_client.a "$out/windows-x86-gnullvm/"
cp crates/client/include/beholder.h LICENSE-MIT "$out/"
python3 tools/third-party-notices.py i686-pc-windows-gnullvm x86_64-pc-windows-gnullvm x86_64-unknown-linux-gnu > "$out/THIRD_PARTY_NOTICES.txt"
ls -la "$out"/*/
