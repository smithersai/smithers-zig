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

The database library accepts an injected SQL driver. To test the SQLite adapter against a system library, run `zig build test-sqlite -Dsqlite-library=/absolute/path/to/libsqlite3.so`. The SQLite adapter loads that library through the host C runtime. The base CLI and default test suite have no SQLite dependency.

Run `zig build test-jj -Djj-executable=/absolute/path/to/jj` to verify snapshots, quoted diffs, pinned workspace creation, and revert with Jujutsu 0.39 or later in a temporary checkout.

## Target inspection

The `index` and `graph` commands read a native declaration manifest. A manifest has a `packages` array and may set `current_package` for labels such as `:test`. Use `--json` for structured output or `--mermaid` on `graph` for a Mermaid diagram. These commands read the manifest and resolve its declared edges without running targets.

```json
{
  "version": 1,
  "packages": [
    {
      "path": "app",
      "targets": [
        { "name": "compile", "rule": "ZigBuild", "kinds": ["build"] },
        { "name": "test", "rule": "ZigTest", "kinds": ["test"],
          "dependencies": [{ "pattern": ":compile" }] }
      ]
    }
  ]
}
```

```sh
zig-out/bin/smithers-zig index --packages packages.json '//app:*' --json
zig-out/bin/smithers-zig graph --packages packages.json '//app:test'
```

To expose the same read-only `index` and `graph` commands to an MCP client, launch `zig-out/bin/smithers-zig --mcp --packages packages.json` as a stdio server. The client receives access to the selected manifest through tool discovery. The server does not read package paths supplied in an MCP request or run declared targets.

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

On Linux, run the sandbox integration suite with the same Zig and Bubblewrap paths.

```sh
zig build test-codemode -Dcodemode-zig-root="$SMITHERS_ZIG_ROOT" \
  -Dcodemode-bubblewrap="$SMITHERS_BUBBLEWRAP"
```
