# Smithers Zig

A native Zig port of the headless Smithers packages. [PORTING.md](PORTING.md) pins the upstream sources and records package-level parity.

## Build

Use Zig 0.17.1. The library and CLI build with the Zig standard library.

```sh
zig build check
zig build test
zig build
```

```sh
printf '%s\n' '{"b":2,"a":1}' | zig-out/bin/smithers-zig canonical
printf '%s\n' '{"b":2,"a":1}' | zig-out/bin/smithers-zig key
```

## Zig Code Mode

The CLI's `codemode` command takes a Zig source file. The library takes an injected `Runner`, `Handler`, allocator, and `std.Io`. Host tool calls use bounded JSON frames. A script terminates with a result, a successor program, or a reason to park. The host derives the successor digest from its source text.

The Linux adapter takes absolute paths to a dedicated Zig installation, Bubblewrap, and a private scratch directory. It runs compilation and execution in separate namespaces under resource limits. The execution environment gets its compiled binary, the input and output pipes, and a syscall allowlist. Bubblewrap, GNU `timeout`, and util-linux `prlimit` are runtime requirements for this adapter.

```sh
export SMITHERS_ZIG_ROOT=/absolute/path/to/zig-distribution
export SMITHERS_BUBBLEWRAP=/absolute/path/to/bwrap
export SMITHERS_CODEMODE_SCRATCH=/absolute/path/to/private/scratch
zig-out/bin/smithers-zig codemode examples/echo.zig
```

The sample CLI registers `echo`. A caller embedding the library supplies the tool registry and enforces its authorization when dispatching each call.
