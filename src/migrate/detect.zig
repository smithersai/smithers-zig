//! Manifest evidence for Smithers 0.x packages and shared import specifiers.
const std = @import("std");
const model = @import("model.zig");

const Allocator = model.Allocator;
const Error = model.Error;
const Json = std.json.Value;
const OldReason = @FieldType(model.OldPackage, "reason");
const old_names = [_][]const u8{ "smthrs", "smithers-orchestrator" };
const old_scopes = [_][]const u8{ "@smithers/", "@smithers-orchestrator/" };
const current_scope = "@smthrs/";
const local_name = "smithers";
const deleted = std.StaticStringMap(void).initComptime(.{
    .{"accounts"}, .{"agents"},           .{"aws"},    .{"cloudflare"},   .{"components"},     .{"control-plane"}, .{"daytona"},
    .{"db"},       .{"devtools"},         .{"driver"}, .{"errors"},       .{"gateway-client"}, .{"gateway-react"}, .{"gateway-ui"},
    .{"gcp"},      .{"graph"},            .{"herdr"},  .{"integrations"}, .{"microsandbox"},   .{"openapi"},       .{"pi-plugin"},
    .{"protocol"}, .{"react-reconciler"}, .{"review"}, .{"scheduler"},    .{"server"},         .{"telegram"},      .{"tool-context"},
    .{"tui"},      .{"usage"},            .{"vcs"},    .{"vercel"},       .{"xstate"},
});
const companion = [_][]const u8{
    "@ai-sdk/", "@mdx-js/", "@types/mdx", "@types/react", "@types/react-dom",
    "ai",       "effect",   "react",      "react-dom",    "xstate",
    "zod",
};

pub const maximum_manifest_bytes = 8 * 1024 * 1024;

pub const ManifestReader = struct {
    context: ?*anyopaque,
    /// Return bounded file bytes or absence. Hosts refuse symlink traversal.
    read: *const fn (?*anyopaque, Allocator, std.Io, []const u8, usize) Error!?[]const u8,
};

pub const OwnedManifest = struct {
    arena: *std.heap.ArenaAllocator,
    manifest: model.Manifest,

    pub fn deinit(result: *OwnedManifest) void {
        model.release(result.arena);
        result.* = undefined;
    }
};

pub fn readManifest(allocator: Allocator, io: std.Io, reader: ManifestReader, path: []const u8) Error!?OwnedManifest {
    try checkManifestPath(path);
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const bytes = try reader.read(reader.context, arena.allocator(), io, path, maximum_manifest_bytes) orelse return null;
    return try parseManifest(allocator, path, bytes);
}

pub fn parseManifest(allocator: Allocator, path: []const u8, bytes: []const u8) Error!OwnedManifest {
    try checkManifestPath(path);
    const arena = try model.own(allocator);
    errdefer model.release(arena);
    if (bytes.len > maximum_manifest_bytes or !std.unicode.utf8ValidateSlice(bytes)) return error.UnsupportedProject;
    const gpa = arena.allocator();
    const root = std.json.parseFromSliceLeaky(Json, gpa, bytes, .{
        .allocate = .alloc_always,
        .duplicate_field_behavior = .use_last,
        .max_value_len = maximum_manifest_bytes,
    }) catch |failure| switch (failure) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.UnsupportedProject,
    };
    if (root != .object) return error.UnsupportedProject;
    var old: std.ArrayList(model.OldPackage) = .empty;
    var companions: std.ArrayList(model.CompanionPackage) = .empty;
    for (std.enums.values(model.ManifestField)) |field| {
        const members = root.object.get(@tagName(field)) orelse continue;
        if (members != .object) continue;
        var it = members.object.iterator();
        while (it.next()) |entry| {
            const version = stringValue(entry.value_ptr.*) orelse continue;
            const name = entry.key_ptr.*;
            if (classifyPackage(name, version)) |reason| {
                try old.append(gpa, .{ .name = name, .version = version, .field = field, .reason = reason });
            }
            if (hasPrefix(&companion, name)) try companions.append(gpa, .{ .name = name, .version = version, .field = field });
        }
    }

    var scripts: std.ArrayList(model.Script) = .empty;
    if (root.object.get("scripts")) |values| {
        if (values == .object) {
            var it = values.object.iterator();
            while (it.next()) |entry| {
                const command = stringValue(entry.value_ptr.*) orelse continue;
                try scripts.append(gpa, .{ .name = entry.key_ptr.*, .command = command });
            }
        }
    }
    const workspaces = root.object.get("workspaces") orelse .null;
    const patterns = if (workspaces == .object) workspaces.object.get("packages") orelse .null else workspaces;
    var resolved: std.ArrayList([]const u8) = .empty;
    if (patterns == .array) {
        for (patterns.array.items) |item| {
            if (stringValue(item)) |pattern| try resolved.append(gpa, pattern);
        }
    }
    const manifest: model.Manifest = .{
        .path = try gpa.dupe(u8, path),
        .kind = if (model.equal(path, "package.json")) .root else if (model.equal(path, ".smithers/package.json"))
            .smithers
        else
            .@"workspace-member",
        .name = stringValue(root.object.get("name") orelse .null),
        .package_manager = stringValue(root.object.get("packageManager") orelse .null),
        .workspaces = try resolved.toOwnedSlice(gpa),
        .old_packages = try old.toOwnedSlice(gpa),
        .companions = try companions.toOwnedSlice(gpa),
        .scripts = try scripts.toOwnedSlice(gpa),
    };
    return .{ .arena = arena, .manifest = manifest };
}

fn checkManifestPath(path: []const u8) Error!void {
    try model.validatePath(path);
    if (!model.equal(std.fs.path.basenamePosix(path), "package.json")) return error.InvalidLayout;
}

fn stringValue(value: Json) ?[]const u8 {
    return if (value == .string) value.string else null;
}

fn includes(values: []const []const u8, value: []const u8) bool {
    for (values) |item| if (model.equal(item, value)) return true;
    return false;
}

fn hasPrefix(prefixes: []const []const u8, value: []const u8) bool {
    for (prefixes) |prefix| if (std.mem.startsWith(u8, value, prefix)) return true;
    return false;
}

fn packagePrefix(name: []const u8, specifier: []const u8) bool {
    if (!std.mem.startsWith(u8, specifier, name)) return false;
    return specifier.len == name.len or specifier[name.len] == '/';
}

pub fn isOldSpecifier(specifier: []const u8, context: model.SpecifierContext) bool {
    for (old_names) |name| if (packagePrefix(name, specifier)) return true;
    if (context.local_facade and packagePrefix(local_name, specifier)) return true;
    if (hasPrefix(&old_scopes, specifier)) return true;
    if (!std.mem.startsWith(u8, specifier, current_scope)) return false;
    const rest = specifier[current_scope.len..];
    const bare = rest[0 .. std.mem.findScalar(u8, rest, '/') orelse rest.len];
    return deleted.has(bare) or includes(context.old_scoped, bare);
}

pub fn classifyPackage(name: []const u8, specifier: []const u8) ?OldReason {
    if (includes(&old_names, name)) return .@"old-name";
    const local = model.equal(name, local_name);
    const scoped = std.mem.startsWith(u8, name, current_scope);
    if (scoped and deleted.has(name[current_scope.len..])) return .@"deleted-package";

    // A nested npm alias always consumes a prefix. Resolve it iteratively.
    var target = name;
    var version = specifier;
    while (isAliasable(target)) {
        const alias = parseAlias(version) orelse break;
        target = alias.name;
        version = alias.specifier;
    }
    if (!model.equal(target, name) or !model.equal(version, specifier)) return classifyPackage(target, version);

    if (local) {
        if (hasPrefix(&.{ "file:", "link:", "workspace:" }, specifier)) return .@"old-name";
        return if (beforeOne(specifier) orelse false) .@"old-version" else null;
    }
    if (hasPrefix(&old_scopes, name)) return .@"old-scope";
    if (!scoped) return null;
    return if (beforeOne(specifier) orelse hasPrefix(&.{ "file:", "link:" }, specifier)) .@"old-version" else null;
}

fn isAliasable(name: []const u8) bool {
    return model.equal(name, local_name) or
        (std.mem.startsWith(u8, name, current_scope) and !deleted.has(name[current_scope.len..]));
}

const Alias = struct { name: []const u8, specifier: []const u8 };

fn parseAlias(text: []const u8) ?Alias {
    if (!std.mem.startsWith(u8, text, "npm:")) return null;
    const rest = text["npm:".len..];
    var start: usize = 0;
    if (std.mem.startsWith(u8, rest, "@")) {
        const slash = std.mem.findScalar(u8, rest, '/') orelse return null;
        if (slash < 2 or std.mem.findScalar(u8, rest[1..slash], '@') != null) return null;
        start = slash + 1;
    }
    const end = std.mem.findScalarPos(u8, rest, start, '@') orelse rest.len;
    if (end == start or std.mem.findScalar(u8, rest[start..end], '/') != null) return null;
    const version = if (end < rest.len) rest[end + 1 ..] else "";
    if (std.mem.findAny(u8, version, "\r\n") != null) return null;
    return .{ .name = rest[0..end], .specifier = version };
}

const Core = struct {
    parts: [3][]const u8,
};

fn beforeOne(text: []const u8) ?bool {
    const core = partial(text) orelse complete(text) orelse return null;
    var parts: [3]u64 = undefined;
    for (core.parts, &parts) |digits, *part| {
        part.* = if (digits.len == 0) 0 else std.fmt.parseInt(u64, digits, 10) catch return null;
        if (part.* > 9_007_199_254_740_991) return null;
    }
    if (parts[0] == 0) return true;
    if (parts[0] != 1 or parts[1] != 0 or parts[2] != 0) return false;
    const start = std.mem.trimStart(u8, text, " \t\r\n\x0b\x0c");
    return std.mem.startsWith(u8, start, "<") and !std.mem.startsWith(u8, start, "<=");
}

fn partial(text: []const u8) ?Core {
    var rest = std.mem.trimStart(u8, text, " \t\r\n\x0b\x0c");
    if (rest.len == 0) return null;
    const unary = std.mem.findScalar(u8, "~^=<>", rest[0]) != null;
    if (unary) {
        const count: usize = if ((rest[0] == '<' or rest[0] == '>') and rest.len > 1 and rest[1] == '=') 2 else 1;
        rest = std.mem.trimStart(u8, rest[count..], " \t\r\n\x0b\x0c");
    }
    if (std.mem.startsWith(u8, rest, "v")) rest = rest[1..];
    var seq: Core = .{ .parts = .{ "", "", "" } };
    for (&seq.parts, 0..) |*part, index| {
        const end = digitEnd(rest);
        if (end > 0) {
            part.* = rest[0..end];
            rest = rest[end..];
        } else if (index > 0 and rest.len > 0 and std.mem.findScalar(u8, "xX*", rest[0]) != null) {
            rest = rest[1..];
        } else return null;
        if (!std.mem.startsWith(u8, rest, ".")) break;
        if (index == 2) return null;
        rest = rest[1..];
    }
    if (rest.len > 0 and !std.ascii.isWhitespace(rest[0]) and rest[0] != '|') return null;
    return seq;
}

fn complete(text: []const u8) ?Core {
    var start: usize = 0;
    while (start < text.len) {
        if (!std.ascii.isDigit(text[start])) {
            start += 1;
            continue;
        }
        const first = start + digitEnd(text[start..]);
        if (first == text.len) return null;
        if (text[first] != '.') {
            start = first + 1;
            continue;
        }
        const middle = first + 1 + digitEnd(text[first + 1 ..]);
        if (middle > first + 1 and middle < text.len and text[middle] == '.') {
            const last = middle + 1 + digitEnd(text[middle + 1 ..]);
            if (last > middle + 1) return .{
                .parts = .{ text[start..first], text[first + 1 .. middle], text[middle + 1 .. last] },
            };
        }
        start = first + 1;
    }
    return null;
}

fn digitEnd(text: []const u8) usize {
    var end: usize = 0;
    while (end < text.len and std.ascii.isDigit(text[end])) : (end += 1) {}
    return end;
}
