#!/bin/sh
# C compiler and linker for the Windows (llvm-mingw / gnullvm) client build, from zig.
# cc-rs adds its own --target=<rust triple>, which zig doesn't understand: drop it. rustc hands the
# export list as -Wl,<file>.def, which zig's linker only takes as a plain input file. The prebuilt
# Rust std needs _Unwind_Resume: link zig's libunwind. rustc asks for msvcrt; zig's mingw (like
# llvm-mingw) is UCRT, which it links by itself.
for a; do
  shift
  case "$a" in
    --target=*|-target) ;;
    -Wl,*.def) set -- "$@" "${a#-Wl,}" ;;
    -lmsvcrt) ;;  # zig's mingw runtime is UCRT (as llvm-mingw's): no msvcrt
    *) set -- "$@" "$a" ;;
  esac
done
exec zig cc -target x86_64-windows-gnu "$@" -lunwind
