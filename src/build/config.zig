//! Credential-free install input validation before computing keys.
const std = @import("std");
const json = @import("../rpc/json.zig");
const model = @import("model.zig");
const Json = std.json.Value;
const Allocator = std.mem.Allocator;
const Error = model.PackageManagerError;

pub const Toml = struct {
    context: ?*anyopaque,
    /// Decodes TOML as inert JSON-shaped data without invoking workspace code.
    /// The adapter must enforce the supplied nesting limit across the document.
    /// Arrays and inline tables consume depth. Their scalar values do not.
    parse: *const fn (?*anyopaque, Allocator, std.Io, []const u8, usize) Error!Json,
};

pub fn npmrc(allocator: Allocator, text: []const u8) Error!void {
    if (!std.unicode.utf8ValidateSlice(text)) return error.ManifestUnreadable;
    var lines = std.mem.tokenizeAny(u8, text, "\r\n");
    while (lines.next()) |line| {
        var memory: std.heap.ArenaAllocator = .init(allocator);
        defer memory.deinit();
        const arena = memory.allocator();
        const trimmed = trim(line);
        if (trimmed.len == 0 or trimmed[0] == '#' or trimmed[0] == ';') continue;
        if (line[0] == '[' and line[line.len - 1] == ']' and std.mem.indexOfScalar(u8, line[1 .. line.len - 1], ']') == null) continue;
        const equals = std.mem.indexOfScalar(u8, line, '=') orelse line.len;
        if (equals == 0) continue;
        const name = try iniValue(arena, line[0..equals]);
        const value = if (equals == line.len) "true" else try iniValue(arena, line[equals + 1 ..]);
        const substitution = placeholder(value);
        const suffix = credentialName(name);
        if (hasUserInfo(value) or (oneOf(suffix, &credentials) and !substitution)) return error.UnsafeConfiguration;
        if (std.mem.find(u8, name, "${") != null) return error.UnsafeConfiguration;
        if (std.mem.find(u8, value, "${") != null and
            (!substitution or !registryScoped(name) or !oneOf(suffix, &registry_credentials))) return error.UnsafeConfiguration;
    }
}

const credentials = [_][]const u8{ "_auth", "_authtoken", "_password", "token", "key", "keyfile", "certfile", "otp" };
const registry_credentials = [_][]const u8{ "_authtoken", "_auth", "_password", "username" };

fn oneOf(value: []const u8, choices: []const []const u8) bool {
    for (choices) |name| if (std.ascii.eqlIgnoreCase(value, name)) return true;
    return false;
}

fn credentialName(name: []const u8) []const u8 {
    return if (std.mem.lastIndexOfScalar(u8, name, ':')) |colon| name[colon + 1 ..] else name;
}

fn registryScoped(name: []const u8) bool {
    if (!std.mem.startsWith(u8, name, "//")) return false;
    const end = std.mem.lastIndexOfScalar(u8, name, ':') orelse return false;
    if (end <= 2) return false;
    var cursor = std.unicode.Utf8View.initUnchecked(name[2..end]).iterator();
    while (cursor.nextCodepoint()) |point| if (isSpace(point)) return false;
    return true;
}

fn placeholder(value: []const u8) bool {
    if (value.len < 4 or !std.mem.startsWith(u8, value, "${") or value[value.len - 1] != '}') return false;
    const name = value[2 .. value.len - 1];
    if (!std.ascii.isAlphabetic(name[0]) and name[0] != '_') return false;
    for (name[1..]) |byte| if (!std.ascii.isAlphanumeric(byte) and byte != '_') return false;
    return true;
}

fn hasUserInfo(value: []const u8) bool {
    const colon = std.mem.find(u8, value, "://") orelse return false;
    if (colon == 0 or !std.ascii.isAlphabetic(value[0])) return false;
    for (value[1..colon]) |byte| if (!std.ascii.isAlphanumeric(byte) and byte != '+' and byte != '.' and byte != '-') return false;
    const rest = value[colon + 3 ..];
    var cursor = std.unicode.Utf8View.initUnchecked(rest).iterator();
    var nonempty = false;
    while (cursor.nextCodepoint()) |point| {
        if (point == '@') return nonempty;
        if (point == '/' or isSpace(point)) return false;
        nonempty = true;
    }
    return false;
}

fn iniValue(arena: Allocator, raw: []const u8) Error![]const u8 {
    const value = trim(raw);
    if (value.len < 2) return value;
    const first = value[0];
    if ((first == '\'' or first == '"') and first == value[value.len - 1]) {
        const quoted = if (first == '\'') value[1 .. value.len - 1] else value;
        json.preflight(arena, quoted, .{ .max_frame = model.maximum_npmrc_bytes }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.ResourceLimit => return error.UnsafeConfiguration,
            else => return quoted,
        };
        const parsed = std.json.parseFromSliceLeaky(Json, arena, quoted, .{}) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return quoted,
        };
        return if (parsed == .string) parsed.string else try std.json.Stringify.valueAlloc(arena, parsed, .{});
    }
    var output: std.ArrayList(u8) = .empty;
    var escaped = false;
    for (value) |byte| {
        if (escaped) {
            if (byte != '\\' and byte != ';' and byte != '#') try output.append(arena, '\\');
            try output.append(arena, byte);
            escaped = false;
            continue;
        }
        if (byte == '#' or byte == ';') break;
        if (byte == '\\') {
            escaped = true;
            continue;
        }
        try output.append(arena, byte);
    }
    if (escaped) try output.append(arena, '\\');
    return trim(output.items);
}

pub fn trim(value: []const u8) []const u8 {
    const view = std.unicode.Utf8View.init(value) catch return value;
    var cursor = view.iterator();
    var start: usize = 0;
    var end: usize = 0;
    while (true) {
        const offset = cursor.i;
        const point = cursor.nextCodepoint() orelse break;
        if (isSpace(point)) continue;
        if (end == 0) start = offset;
        end = cursor.i;
    }
    return value[start..end];
}

pub fn isSpace(point: u21) bool {
    return switch (point) {
        0x9...0xd, 0x20, 0xa0, 0x1680, 0x2000...0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff => true,
        else => false,
    };
}

const max_bunfig_depth = 32;

const install_settings = [_][]const u8{
    "auto",                      "ca",          "cache",    "cafile",       "concurrentScripts", "dev",                   "dryRun",             "exact",    "frozenLockfile",   "globalBinDir",
    "globalDir",                 "globalStore", "hoist",    "hoistPattern", "ignoreScripts",     "linkWorkspacePackages", "linker",             "lockfile", "logLevel",         "minimumReleaseAge",
    "minimumReleaseAgeExcludes", "offline",     "optional", "peer",         "prefer",            "production",            "publicHoistPattern", "registry", "saveTextLockfile", "scopes",
    "security",
};

pub fn bunfig(allocator: Allocator, io: std.Io, parser: ?Toml, source: []const u8) Error!void {
    if (!std.unicode.utf8ValidateSlice(source)) return error.ManifestUnreadable;
    const adapter = parser orelse return error.Unsupported;
    var memory: std.heap.ArenaAllocator = .init(allocator);
    defer memory.deinit();
    const value = adapter.parse(adapter.context, memory.allocator(), io, source, max_bunfig_depth) catch |err| switch (err) {
        error.OutOfMemory, error.Canceled => |other| return other,
        else => return error.UnsafeConfiguration,
    };
    if (value != .object) return error.UnsafeConfiguration;
    const install = value.object.get("install") orelse return;
    if (install != .object or unsafeValue(install, 0)) return error.UnsafeConfiguration;
    for (install.object.keys(), install.object.values()) |key, setting| {
        if (!known(key, &install_settings)) return error.UnsafeConfiguration;
        if (std.mem.eql(u8, key, "dryRun") or std.mem.eql(u8, key, "offline")) {
            if (setting != .bool or setting.bool) return error.UnsafeConfiguration;
        } else if (std.mem.eql(u8, key, "cache")) {
            if (setting == .bool and setting.bool) continue;
            if (!knownTable(setting, &.{ "dir", "disable", "disableManifest" })) return error.UnsafeConfiguration;
            if (setting.object.get("disable")) |disabled| if (disabled == .bool and disabled.bool) return error.UnsafeConfiguration;
        } else if (std.mem.eql(u8, key, "lockfile")) {
            if (!knownTable(setting, &.{ "save", "print" }) or setting.object.contains("print")) return error.UnsafeConfiguration;
        } else if (std.mem.eql(u8, key, "security")) {
            return error.UnsafeConfiguration;
        } else if (std.mem.eql(u8, key, "registry")) {
            if (!registryUrl(setting)) return error.UnsafeConfiguration;
        } else if (std.mem.eql(u8, key, "scopes")) {
            if (setting != .object) return error.UnsafeConfiguration;
            for (setting.object.values()) |registry| if (!registryUrl(registry)) return error.UnsafeConfiguration;
        }
    }
}

fn unsafeValue(value: Json, depth: usize) bool {
    // A scalar inside the last permitted container still needs validation.
    if (depth > max_bunfig_depth and (value == .array or value == .object)) return true;
    switch (value) {
        .string => |text| return !std.unicode.utf8ValidateSlice(text) or std.mem.indexOfScalar(u8, text, '$') != null or hasUserInfo(text),
        .object => |object| {
            for (object.keys(), object.values()) |key, child| {
                if (std.mem.indexOfScalar(u8, key, '$') != null or oneOf(key, &.{ "token", "username", "password", "_auth", "_authtoken", "_password" }) or unsafeValue(child, depth + 1)) return true;
            }
        },
        .array => |array| for (array.items) |item| {
            if (unsafeValue(item, depth + 1)) return true;
        },
        else => {},
    }
    return false;
}

fn known(key: []const u8, choices: []const []const u8) bool {
    for (choices) |choice| if (std.mem.eql(u8, key, choice)) return true;
    return false;
}

fn knownTable(value: Json, choices: []const []const u8) bool {
    if (value != .object) return false;
    for (value.object.keys()) |key| if (!known(key, choices)) return false;
    return true;
}

fn registryUrl(value: Json) bool {
    if (value == .string) return true;
    if (value != .object or value.object.count() != 1) return false;
    const url = value.object.get("url") orelse return false;
    return url == .string;
}
