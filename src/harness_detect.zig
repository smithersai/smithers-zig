//! Host-injected detection of the pinned Smithers harness table.
const std = @import("std");
const display = @import("harness_detect/display.zig");
const jwt_claims = @import("harness_detect/jwt_claims.zig");
const native = @import("harness_detect/native.zig");
const signals = @import("harness_detect/signals.zig");
const contract = @import("rpc/local_app.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const Error = Allocator.Error || Io.Cancelable;
pub const HostError = Error || error{HostUnavailable};
pub const version_timeout_ms = 3000;
pub const version_max_length = display.version_max_length;
pub const version_max_output = 8192;
pub const credential_max_bytes = 256 * 1024;
pub const parseVersionLine = display.version;
pub const sanitizeDisplayText = display.sanitize;
pub const decodeJwtClaims = jwt_claims.decode;
pub const JwtClaims = jwt_claims.Claims;
pub const NativeHost = native.Host;
pub const NativeAccounts = native.AccountReads;
pub const NativeAccountFiles = native.AccountFiles;
pub const NativeVersionProcess = native.VersionProcess;
pub const LinuxVersionSandbox = @import("harness_detect/linux_version.zig").Sandbox;
pub const Platform = enum { darwin, win32, posix };
pub const Env = struct { name: []const u8, value: []const u8 };

pub const HarnessHost = struct {
    context: ?*anyopaque,
    env: []const Env,
    home: []const u8,
    platform: ?Platform = null,
    list_dir: *const fn (?*anyopaque, Allocator, Io, []const u8) HostError![]const []const u8,
    is_file: *const fn (?*anyopaque, Io, []const u8) HostError!bool,
    /// Hosts that separate binary discovery from credential inspection
    /// supply a distinct account-presence callback.
    account_is_file: ?*const fn (?*anyopaque, Io, []const u8) HostError!bool = null,
    read_text: *const fn (?*anyopaque, Allocator, Io, []const u8, usize) HostError!?[]const u8,
    /// The host enforces the deadline and output limit and uses this exact probe environment.
    version: *const fn (?*anyopaque, Io, []const u8, []const Env, u32, []u8) HostError!?usize,

    pub fn pathKind(host: HarnessHost) Platform {
        if (host.platform) |platform| return platform;
        return if (driveRoot(host.home) or std.mem.startsWith(u8, host.home, "\\\\")) .win32 else .posix;
    }
};

pub const Id = contract.HarnessId;
pub const Status = contract.HarnessStatus;
pub const account_max_length = contract.account_max_length;
pub const Account = struct {
    email: ?[]const u8 = null,
    label: ?[]const u8 = null,

    pub fn jsonStringify(account: Account, stream: *std.json.Stringify) Io.Writer.Error!void {
        try stream.beginObject();
        if (account.email) |email| {
            try stream.objectField("email");
            try stream.write(email);
        }
        if (account.label) |label| {
            try stream.objectField("label");
            try stream.write(label);
        }
        try stream.endObject();
    }
};
pub const Signal = signals.Signal;
pub const OwnedSignal = struct {
    arena: std.heap.ArenaAllocator,
    value: Signal,

    pub fn deinit(owned: *OwnedSignal) void {
        owned.arena.deinit();
        owned.* = undefined;
    }
};
pub const Models = struct {
    flag: []const []const u8,
    suggestions: []const []const u8 = &.{},
    list: ?[]const []const u8 = null,
    credentials: []const []const u8 = &.{},
};
pub const Detector = struct {
    id: Id,
    name: []const u8,
    binary: []const u8,
    launch: []const []const u8,
    models: ?Models = null,

    pub fn signal(detector: Detector, allocator: Allocator, io: Io, host: HarnessHost) Error!OwnedSignal {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const value = try signals.readSignal(arena.allocator(), allocator, io, host, detector.id, true);
        return .{ .arena = arena, .value = value };
    }
};
pub const kimi_model = "kimi-for-coding/k3";
pub const cerebras_model = "cerebras/qwen-3.8-27b";
pub const opencode_credentials: []const []const u8 = &.{
    "OPENCODE_API_KEY", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY", "KIMI_API_KEY", "CEREBRAS_API_KEY", "OPENROUTER_API_KEY",
};
pub const detectors: []const Detector = &.{
    .{ .id = .claude, .name = "Claude Code", .binary = "claude", .launch = &.{"claude"}, .models = .{ .flag = &.{"--model"}, .suggestions = &.{ "claude-fable-5", "fable", "opus", "sonnet" } } },
    .{ .id = .codex, .name = "Codex", .binary = "codex", .launch = &.{"codex"}, .models = .{ .flag = &.{"-m"}, .suggestions = &.{ "gpt-6.1-sol", "gpt-6-sol", "gpt-6-luna" } } },
    .{ .id = .gemini, .name = "Gemini", .binary = "gemini", .launch = &.{"gemini"}, .models = .{ .flag = &.{"--model"} } },
    .{ .id = .kimi, .name = "Kimi", .binary = "kimi", .launch = &.{"kimi"}, .models = .{ .flag = &.{"--model"} } },
    .{ .id = .opencode, .name = "OpenCode", .binary = "opencode", .launch = &.{"opencode"}, .models = .{
        .flag = &.{"--model"},
        .suggestions = &.{ kimi_model, cerebras_model },
        .list = &.{ "opencode", "models" },
        .credentials = opencode_credentials,
    } },
    .{ .id = .@"opencode-kimi", .name = "OpenCode · Kimi", .binary = "opencode", .launch = &.{ "opencode", "--model", kimi_model }, .models = .{
        .flag = &.{"--model"},
        .suggestions = &.{kimi_model},
        .list = &.{ "opencode", "models", "kimi-for-coding" },
        .credentials = &.{"KIMI_API_KEY"},
    } },
    .{ .id = .@"opencode-cerebras", .name = "OpenCode · Cerebras", .binary = "opencode", .launch = &.{ "opencode", "--model", cerebras_model }, .models = .{
        .flag = &.{"--model"},
        .suggestions = &.{ cerebras_model, "cerebras/gpt-oss-120b" },
        .list = &.{ "opencode", "models", "cerebras" },
        .credentials = &.{"CEREBRAS_API_KEY"},
    } },
    .{ .id = .crush, .name = "Crush", .binary = "crush", .launch = &.{"crush"} },
    .{ .id = .amp, .name = "Amp", .binary = "amp", .launch = &.{"amp"} },
    .{ .id = .@"cursor-agent", .name = "Cursor Agent", .binary = "cursor-agent", .launch = &.{"cursor-agent"}, .models = .{ .flag = &.{"--model"}, .suggestions = &.{ "gpt-5", "sonnet-4", "sonnet-4-thinking" } } },
    .{ .id = .hermes, .name = "Hermes", .binary = "hermes", .launch = &.{"hermes"}, .models = .{ .flag = &.{"--model"}, .suggestions = &.{"anthropic/claude-sonnet-4.6"} } },
    .{ .id = .pi, .name = "Pi", .binary = "pi", .launch = &.{"pi"} },
};

pub const Harness = struct {
    detector: Detector,
    binary: ?[]const u8,
    version: ?[]const u8 = null,
    status: Status = .unavailable,
    account: ?Account = null,

    pub fn jsonStringify(row: Harness, stream: *std.json.Stringify) Io.Writer.Error!void {
        try stream.beginObject();
        try stream.objectField("id");
        try stream.write(row.detector.id);
        try stream.objectField("displayName");
        try stream.write(row.detector.name);
        try stream.objectField("binary");
        try stream.write(row.binary);
        try stream.objectField("version");
        try stream.write(row.version);
        try stream.objectField("status");
        try stream.write(row.status);
        try stream.objectField("account");
        try stream.write(row.account);
        try stream.objectField("launch");
        try stream.write(.{ .argv = row.detector.launch });
        if (row.detector.models) |models| {
            try stream.objectField("models");
            try stream.write(.{ .suggestions = models.suggestions, .listable = models.list != null });
        }
        try stream.endObject();
    }
};
pub const Detection = struct {
    arena: std.heap.ArenaAllocator,
    rows: []const Harness,

    pub fn deinit(detection: *Detection) void {
        detection.arena.deinit();
        detection.* = undefined;
    }
};

pub fn detectHarnessesWith(allocator: Allocator, io: Io, host: HarnessHost) Error!Detection {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    const owned = arena.allocator();
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const temporary = scratch.allocator();
    const inputs = try material(temporary, io, host);
    const rows = try owned.alloc(Harness, detectors.len);
    const results = try temporary.alloc(VersionProbe, rows.len);
    const env = try probeEnv(temporary, host.env, host.pathKind());
    var group: Io.Group = .init;
    defer group.cancel(io);
    for (detectors, rows, results) |detector, *row, *probe| {
        row.* = .{ .detector = detector, .binary = null };
        probe.* = .{};
        const binary = (try search(temporary, io, host, inputs, detector.binary)) orelse continue;
        row.binary = try owned.dupe(u8, binary);
        group.async(io, readVersion, .{ host, io, binary, env, probe });
    }
    try group.await(io);
    const account_files = absolute(host.pathKind(), host.home);
    for (rows, results) |*row, probe| {
        if (row.binary == null) continue;
        const outcome = try signals.readSignal(owned, allocator, io, host, row.detector.id, account_files);
        row.status = outcome.status;
        row.account = outcome.account;
        if (probe.length) |length| row.version = try display.version(owned, probe.buffer[0..length]);
    }
    return .{ .arena = arena, .rows = rows };
}

const VersionProbe = struct { buffer: [version_max_output]u8 = undefined, length: ?usize = null };
fn readVersion(host: HarnessHost, io: Io, binary: []const u8, env: []const Env, probe: *VersionProbe) Io.Cancelable!void {
    const length = host.version(host.context, io, binary, env, version_timeout_ms, &probe.buffer) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        error.OutOfMemory, error.HostUnavailable => return,
    } orelse return;
    if (length <= probe.buffer.len) probe.length = length;
}

pub fn findBinary(allocator: Allocator, io: Io, host: HarnessHost, name: []const u8) Error!?[]const u8 {
    if (!leaf(name)) return null;
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const temporary = arena.allocator();
    const found = (try search(temporary, io, host, try material(temporary, io, host), name)) orelse return null;
    return try allocator.dupe(u8, found);
}

const Search = struct { directories: []const []const u8, suffixes: []const []const u8 };
/// Returns candidate directories and their strings in the caller's arena.
pub fn harnessCandidateDirs(allocator: Allocator, io: Io, host: HarnessHost) Error![]const []const u8 {
    const platform = host.pathKind();
    const have_home = absolute(platform, host.home);
    var directories: std.ArrayList([]const u8) = .empty;
    if (have_home) {
        try directories.append(allocator, try path(allocator, platform, &.{ host.home, ".local", "bin" }));
        try directories.append(allocator, try path(allocator, platform, &.{ host.home, ".bun", "bin" }));
    }
    if (platform != .win32) try directories.appendSlice(allocator, &.{ "/opt/homebrew/bin", "/usr/local/bin" });
    if (have_home) {
        const nvm_root = try path(allocator, platform, &.{ host.home, ".nvm", "versions", "node" });
        const listed = host.list_dir(host.context, allocator, io, nvm_root) catch |err| switch (err) {
            error.HostUnavailable => &.{},
            error.OutOfMemory, error.Canceled => |host_error| return host_error,
        };
        var versions: std.ArrayList(VersionDir) = .empty;
        for (listed) |entry| {
            if (versionComponents(entry)) |parts| try versions.append(allocator, .{ .name = entry, .parts = parts });
        }
        std.mem.sort(VersionDir, versions.items, {}, newerVersion);
        for (versions.items) |entry| try directories.append(allocator, try path(allocator, platform, &.{ nvm_root, entry.name, "bin" }));
        try directories.append(allocator, try path(allocator, platform, &.{ host.home, ".cargo", "bin" }));
        try directories.append(allocator, try path(allocator, platform, &.{ host.home, ".opencode", "bin" }));
    }
    return directories.items;
}

fn material(allocator: Allocator, io: Io, host: HarnessHost) Error!Search {
    const platform = host.pathKind();
    var directories: std.ArrayList([]const u8) = .empty;
    try directories.appendSlice(allocator, try harnessCandidateDirs(allocator, io, host));
    var from_path = std.mem.splitScalar(u8, lookup(host.env, "PATH", platform == .win32) orelse "", delimiter(platform));
    while (from_path.next()) |dir| if (absolute(platform, dir)) try directories.append(allocator, dir);
    if (platform != .win32) return .{ .directories = directories.items, .suffixes = &.{""} };

    var suffixes: std.ArrayList([]const u8) = .empty;
    var extensions = std.mem.splitScalar(u8, lookup(host.env, "PATHEXT", true) orelse ".COM;.EXE;.BAT;.CMD", ';');
    while (extensions.next()) |ext| {
        if (!leaf(ext)) continue;
        const lower = try std.ascii.allocLowerString(allocator, ext);
        try suffixes.append(allocator, lower);
    }
    return .{ .directories = directories.items, .suffixes = suffixes.items };
}

fn search(allocator: Allocator, io: Io, host: HarnessHost, inputs: Search, name: []const u8) Error!?[]const u8 {
    const platform = host.pathKind();
    for (inputs.directories) |dir| {
        for (inputs.suffixes) |ext| {
            const file = try std.mem.concat(allocator, u8, &.{ name, ext });
            defer allocator.free(file);
            const candidate = try path(allocator, platform, &.{ dir, file });
            const present = host.is_file(host.context, io, candidate) catch |err| switch (err) {
                error.HostUnavailable => false,
                error.OutOfMemory, error.Canceled => |host_error| return host_error,
            };
            if (present) return candidate;
            allocator.free(candidate);
        }
    }
    return null;
}

pub const probe_env_keys = [_][]const u8{
    "HOME", "PATH", "TMPDIR", "LANG", "LANGUAGE", "LC_ALL", "LC_CTYPE", "TZ", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME", "OPENCODE_CONFIG",
};

/// Supplies only the pinned probe keys and filters relative interpreter search paths.
/// Borrowed entries and owned PATH text live in the caller's scratch arena.
pub fn probeEnv(allocator: Allocator, source: []const Env, platform: Platform) Allocator.Error![]const Env {
    return probeEnvironment(allocator, source, platform, &.{});
}

fn probeEnvironment(allocator: Allocator, source: []const Env, platform: Platform, model_credentials: []const []const u8) Allocator.Error![]const Env {
    var output: std.ArrayList(Env) = .empty;
    try output.append(allocator, .{ .name = "NO_COLOR", .value = "1" });
    for (probe_env_keys) |name| {
        const is_path = std.mem.eql(u8, name, "PATH");
        const value = lookup(source, name, is_path and platform == .win32) orelse continue;
        if (value.len == 0) continue;
        if (!is_path) {
            try output.append(allocator, .{ .name = name, .value = value });
            continue;
        }
        var valid: std.ArrayList(u8) = .empty;
        var paths = std.mem.splitScalar(u8, value, delimiter(platform));
        while (paths.next()) |entry| {
            if (!absolute(platform, entry)) continue;
            if (valid.items.len != 0) try valid.append(allocator, delimiter(platform));
            try valid.appendSlice(allocator, entry);
        }
        if (valid.items.len != 0) try output.append(allocator, .{ .name = name, .value = valid.items });
    }
    for (model_credentials) |name| {
        const value = lookup(source, name, false) orelse continue;
        if (value.len != 0) try output.append(allocator, .{ .name = name, .value = value });
    }
    return output.items;
}

pub fn harnessModels(id: Id) ?Models {
    return detectors[@backingInt(id)].models;
}

pub const ModelSpec = struct { binary: []const u8, flag: []const []const u8 };
pub fn harnessModelSpec(id: Id) ?ModelSpec {
    const detector = detectors[@backingInt(id)];
    const models = detector.models orelse return null;
    return .{ .binary = detector.binary, .flag = models.flag };
}

pub fn modelProbeEnv(allocator: Allocator, source: []const Env, platform: Platform, id: Id) Allocator.Error![]const Env {
    const credentials = if (harnessModels(id)) |models| models.credentials else &.{};
    return probeEnvironment(allocator, source, platform, credentials);
}

pub fn lookup(env: []const Env, name: []const u8, windows: bool) ?[]const u8 {
    for (env) |entry| if (std.mem.eql(u8, name, entry.name)) return entry.value;
    if (windows) for (env) |entry| {
        if (std.ascii.eqlIgnoreCase(name, entry.name)) return entry.value;
    };
    return null;
}

pub fn path(allocator: Allocator, platform: Platform, parts: []const []const u8) Allocator.Error![]u8 {
    return if (platform == .win32) std.fs.path.resolveAllocWindows(allocator, parts) else std.fs.path.resolveAllocPosix(allocator, parts);
}

pub fn absolute(platform: Platform, value: []const u8) bool {
    if (std.mem.findScalar(u8, value, 0) != null) return false;
    if (platform != .win32) return std.fs.path.isAbsolutePosix(value);
    if (driveRoot(value)) return true;
    if (value.len < 5 or !separator(value[0]) or !separator(value[1]) or separator(value[2])) return false;
    const first = std.mem.findAny(u8, value[2..], "/\\") orelse return false;
    const rest = value[first + 3 ..];
    return rest.len > 0 and !separator(rest[0]);
}

fn driveRoot(path_text: []const u8) bool {
    return path_text.len >= 3 and std.ascii.isAlphabetic(path_text[0]) and path_text[1] == ':' and separator(path_text[2]);
}

fn separator(byte: u8) bool {
    return byte == '/' or byte == '\\';
}

fn delimiter(platform: Platform) u8 {
    return if (platform == .win32) ';' else ':';
}

fn leaf(name: []const u8) bool {
    return name.len != 0 and std.mem.findAny(u8, name, "/\\\x00:") == null and
        !std.mem.eql(u8, name, ".") and !std.mem.eql(u8, name, "..");
}

const VersionDir = struct { name: []const u8, parts: [3][]const u8 };
fn versionComponents(name: []const u8) ?[3][]const u8 {
    const core = if (std.mem.startsWith(u8, name, "v")) name[1..] else name;
    var fields = std.mem.splitScalar(u8, core, '.');
    var parts: [3][]const u8 = undefined;
    for (&parts) |*part| {
        const field = fields.next() orelse return null;
        if (field.len == 0) return null;
        for (field) |byte| if (!std.ascii.isDigit(byte)) return null;
        part.* = std.mem.trimStart(u8, field, "0");
    }
    if (fields.next() != null) return null;
    return parts;
}

fn newerVersion(_: void, left: VersionDir, right: VersionDir) bool {
    for (left.parts, right.parts) |one, two| {
        if (one.len != two.len) return one.len > two.len;
        const priority = std.mem.order(u8, one, two);
        if (priority != .eq) return priority == .gt;
    }
    return false;
}

test {
    _ = jwt_claims;
    _ = @import("harness_detect/conformance.zig");
    _ = @import("harness_detect/native_conformance.zig");
}
