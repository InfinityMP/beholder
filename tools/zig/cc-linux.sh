#!/bin/sh
# C compiler for the client's ring C/asm when cross-building the staticlib (x86_64-linux-gnu.2.31).
# cc-rs adds its own --target=<rust triple>, which zig doesn't understand: drop it.
for a; do shift; case "$a" in --target=*|-target) ;; *) set -- "$@" "$a";; esac; done
exec zig cc -target x86_64-linux-gnu.2.31 "$@"
