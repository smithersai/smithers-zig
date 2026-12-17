const { readFileSync } = require("node:fs");
const { join } = require("node:path");

const image = readFileSync(join(__dirname, "notice.wasm"));
const { exports: wasm } = new WebAssembly.Instance(new WebAssembly.Module(image));
const bytes = new Uint8Array(wasm.memory.buffer, wasm.notice_pointer(), wasm.notice_length());
throw new Error(new TextDecoder().decode(bytes));
