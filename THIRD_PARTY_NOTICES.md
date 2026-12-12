# Third-party notices

This distribution contains third-party software. The notices below are
reproduced to satisfy the terms of the licenses those components are
distributed under. They are in addition to, and do not replace, the project's
own `LICENSE`.

## Smithers native FFI

The Zig ports under `ffi/` derive from `packages/smithers-ffi` at Smithers
commit `22e35152356d4d1a9f46e8e93a26be620af7a1a6`. They retain the upstream
crate's `AGPL-3.0-or-later` license. The full license is in `ffi/LICENSE`.

## Jujutsu SimpleBackend

The modules under `src/jj_wasm/simple/` port repository wire formats,
content identity, and path handling from the Smithers-pinned Jujutsu fork
at `1d7ce38af52f676c5190172773f9b9081816d985`. They retain the upstream
Apache License 2.0, reproduced in `src/jj_wasm/simple/LICENSE`.

## Effect (`Effect-TS/effect`)

`@smthrs/engine` is a fork of Effect's unstable durable-flow runtime and
contains substantial portions of that source. The fork point, upstream package
version, and a module-by-module record of what was vendored and how it was
changed are documented in `packages/smithers/flows/engine/VENDOR.md`:

- Upstream repository: `Effect-TS/effect`
- Upstream commit: `23e176a4f05ed3e81cc13a5d70111099692ea9a5`
- Upstream package: `effect@4.0.0-beta.102`
- Upstream source: `packages/effect/src/unstable/workflow`
- Vendored modules: `Flow.ts`, `Activity.ts`, `FlowEngine.ts`,
  `DurableClock.ts`, `DurableDeferred.ts`, `DurableQueue.ts`, `FlowProxy.ts`,
  `FlowProxyServer.ts`, and `index.ts`

Effect is distributed under the MIT License. Its copyright and permission
notice is reproduced here verbatim:

```
MIT License

Copyright (c) 2023 Effectful Technologies Inc

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

Every `@smthrs/*` package also depends on Effect at runtime, so the notice
above applies to those dependencies as well as to the vendored engine source.


## Unicode Character Database

The NFC tables in `src/unicode_nfc/ucd.zig` and the NFKC extension and search character ranges in `src/unicode_nfc/search_ucd.zig` are generated from Unicode 16.0.0. The generators record the input digests. [Unicode Character Database](https://www.unicode.org/Public/16.0.0/ucd/) · [Unicode license](LICENSE-UNICODE)

The MCP client name normalizer in `src/mcp/client_unicode_data.zig` uses Unicode 17.0.0 character and normalization properties. The target label case tables in `src/targets/unicode_lower_data.zig` and plan path uppercase tables in `src/plan/unicode_upper_data.zig` use Unicode 17.0.0 casing rules. [Unicode Character Database](https://www.unicode.org/Public/17.0.0/ucd/) · [Unicode license](LICENSE-UNICODE)
