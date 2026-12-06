#!/usr/bin/env bash
# Build the client static libraries for the games (from macOS or Linux, with zig as the C compiler
# for ring): dist/client/{linux-x86_64/libbeholder_client.a, windows-x86_64-gnullvm/libbeholder_client.a,
# beholder.h}. One target dir: the repo's target/.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
export CC_x86_64_unknown_linux_gnu="$root/tools/zig/cc-linux.sh" AR_x86_64_unknown_linux_gnu="$root/tools/zig/ar.sh"
export CC_x86_64_pc_windows_gnullvm="$root/tools/zig/cc-windows.sh" AR_x86_64_pc_windows_gnullvm="$root/tools/zig/ar.sh"
out="$root/dist/client"
rm -rf "$out" && mkdir -p "$out/linux-x86_64" "$out/windows-x86_64-gnullvm"
cargo build --release -p beholder-client --target x86_64-unknown-linux-gnu
cargo build --release -p beholder-client --target x86_64-pc-windows-gnullvm
cp target/x86_64-unknown-linux-gnu/release/libbeholder_client.a "$out/linux-x86_64/"
cp target/x86_64-pc-windows-gnullvm/release/libbeholder_client.a "$out/windows-x86_64-gnullvm/"
cp crates/client/include/beholder.h "$out/"
ls -la "$out"/*/
