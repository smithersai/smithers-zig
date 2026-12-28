#!/usr/bin/env node
import { spawn } from "node:child_process";
import { constants } from "node:os";
import { fileURLToPath } from "node:url";

const executable = process.platform === "win32" ? "smithers-zig.exe" : "smithers-zig";
const path = fileURLToPath(new URL(`./bin/${executable}`, import.meta.url));
const child = spawn(path, process.argv.slice(2), { stdio: "inherit" });
const signals = ["SIGINT", "SIGTERM", "SIGHUP"];
const forward = (signal) => child.kill(signal);
for (const signal of signals) process.on(signal, forward);

let failed = false;
child.once("error", (error) => {
  failed = true;
  process.stderr.write(`smithers-zig launch failed (${error.code ?? "unknown"})\n`);
});
child.once("close", (code, signal) => {
  for (const name of signals) process.removeListener(name, forward);
  if (signal) {
    // Node survives some signals, including SIGPIPE and SIGXFSZ.
    process.exitCode = 128 + constants.signals[signal];
    process.kill(process.pid, signal);
  } else process.exitCode = failed ? 1 : code ?? 1;
});
