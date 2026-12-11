//! Resolve AST-discovered workspace imports against an injected package snapshot.
const std = @import("std");
const validator = @import("validator.zig");
const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Text = []const u8;

pub const Specifier = struct {
    text: Text,
    require: bool = false,
    type_only: bool = false,
};

pub const Scanner = struct {
    context: ?*anyopaque,
    /// Walk TypeScript syntax for literal imports, reexports, import types,
    /// and require calls. The result borrows the supplied allocator or source.
    scan: *const fn (?*anyopaque, Allocator, std.Io, Text, usize) validator.ImportError![]const Specifier,
};

pub const Package = struct {
    /// Null here means there is no exports field. JSON null blocks access.
    exports: ?Json = null,
};

pub const Catalog = struct {
    context: ?*anyopaque,
    /// The manifest object is in insertion order, from a coherent snapshot.
    lookup: *const fn (?*anyopaque, Allocator, std.Io, Text) validator.ImportError!?Package,
    /// Confirm an exact regular file within the package, with link confinement.
    is_file: *const fn (?*anyopaque, std.Io, Text, Text) validator.ImportError!bool,
    /// Resolve an ordinary legacy main/index or subpath without evaluating it.
    legacy: *const fn (?*anyopaque, std.Io, Text, ?Text) validator.ImportError!bool,
};

pub const Limits = struct {
    specifier_bytes: usize = 4096,
    target_bytes: usize = 4096,
    entries: usize = 10_000,
    depth: usize = 64,
};

pub const Checker = struct {
    scanner: Scanner,
    catalog: Catalog,
    limits: Limits = .{},

    pub fn service(checker: *Checker) validator.ImportCheck {
        return .{ .context = checker, .check = check };
    }

    fn check(context: ?*anyopaque, allocator: Allocator, io: std.Io, source: Text, limit: usize) validator.ImportError![]const validator.ImportProblem {
        const checker: *const Checker = @ptrCast(@alignCast(context.?));
        const imports = try checker.scanner.scan(checker.scanner.context, allocator, io, source, limit);
        if (imports.len > limit) return error.ImportLimit;
        var problems: std.ArrayList(validator.ImportProblem) = .empty;
        errdefer problems.deinit(allocator);
        for (imports) |specifier| {
            try io.checkCancel();
            if (try resolve(allocator, io, checker.catalog, specifier, checker.limits)) |problem| {
                try problems.append(allocator, problem);
            }
        }
        return problems.toOwnedSlice(allocator);
    }
};

pub fn resolve(allocator: Allocator, io: std.Io, catalog: Catalog, specifier: Specifier, limits: Limits) validator.ImportError!?validator.ImportProblem {
    const scope = "@smthrs/";
    if (!std.mem.startsWith(u8, specifier.text, scope)) return null;
    if (specifier.text.len > limits.specifier_bytes) return error.ImportLimit;
    const name_end = std.mem.findScalarPos(u8, specifier.text, scope.len, '/') orelse specifier.text.len;
    if (!validPath(specifier.text[scope.len..name_end])) return .missing_workspace_package;
    const name = specifier.text[0..name_end];
    const entry = (try catalog.lookup(catalog.context, allocator, io, name)) orelse return .missing_workspace_package;
    const subpath: ?Text = if (name_end == specifier.text.len) null else specifier.text[name_end + 1 ..];
    if (subpath) |path| {
        if (!validPath(path)) return .unpublished_path;
    }
    const exports = entry.exports orelse {
        return if (try catalog.legacy(catalog.context, io, name, subpath)) null else .unpublished_path;
    };
    const key = if (subpath) |path| try std.mem.concat(allocator, u8, &.{ "./", path }) else ".";
    defer if (subpath != null) allocator.free(key);
    const match = (try findExport(exports, key, limits.entries)) orelse return .unpublished_path;
    var nodes = limits.entries;
    const selected = try selectTarget(match.target, specifier, limits, &nodes, 0);
    if (selected != .file) return .unpublished_path;
    const template = selected.file[2..];
    const actual = if (match.capture) |capture| try expand(allocator, template, capture, limits.target_bytes) else template;
    defer if (match.capture != null) allocator.free(actual);
    if (!validPath(actual)) return .unpublished_path;
    return if (try catalog.is_file(catalog.context, io, name, actual)) null else .unpublished_path;
}

const Export = struct { target: Json, capture: ?Text = null };

fn findExport(exports: Json, key: Text, limit: usize) validator.ImportError!?Export {
    if (exports == .object) {
        const keys = exports.object.keys();
        if (keys.len > limit) return error.ImportLimit;
        for (keys) |name| {
            if (std.mem.startsWith(u8, name, ".")) return matchSubpath(exports, key);
        }
    }
    return if (equal(key, ".")) .{ .target = exports } else null;
}

fn matchSubpath(exports: Json, key: Text) ?Export {
    if (exports.object.get(key)) |target| return .{ .target = target };
    var best: ?struct { prefix: usize, length: usize, result: Export } = null;
    for (exports.object.keys(), exports.object.values()) |pattern, target| {
        if (!std.mem.startsWith(u8, pattern, "./") or key.len < pattern.len) continue;
        const star = std.mem.findScalar(u8, pattern, '*') orelse continue;
        if (std.mem.findScalarPos(u8, pattern, star + 1, '*') != null) continue;
        const suffix = pattern[star + 1 ..];
        if (!std.mem.startsWith(u8, key, pattern[0..star]) or !std.mem.endsWith(u8, key, suffix)) continue;
        if (best) |known| {
            if (star < known.prefix or (star == known.prefix and pattern.len <= known.length)) continue;
        }
        best = .{
            .prefix = star,
            .length = pattern.len,
            .result = .{ .target = target, .capture = key[star .. key.len - suffix.len] },
        };
    }
    return if (best) |found| found.result else null;
}

const Selection = union(enum) { missing, blocked, file: Text };

fn selectTarget(value: Json, specifier: Specifier, limits: Limits, nodes: *usize, depth: usize) validator.ImportError!Selection {
    if (depth >= @min(limits.depth, 128) or nodes.* == 0) return error.ImportLimit;
    nodes.* -= 1;
    switch (value) {
        .string => |path| {
            if (path.len > limits.target_bytes) return error.ImportLimit;
            if (!std.mem.startsWith(u8, path, "./") or !validPath(path[2..])) return .blocked;
            return .{ .file = path };
        },
        .array => |array| {
            if (array.items.len > nodes.*) return error.ImportLimit;
            var fallback: Selection = if (array.items.len == 0) .blocked else .missing;
            for (array.items) |child| switch (try selectTarget(child, specifier, limits, nodes, depth + 1)) {
                .file => |path| return .{ .file = path },
                .blocked => fallback = .blocked,
                .missing => {},
            };
            return fallback;
        },
        .object => |object| {
            if (object.count() > nodes.*) return error.ImportLimit;
            for (object.keys(), object.values()) |condition, child| {
                if (!active(condition, specifier)) {
                    if (nodes.* == 0) return error.ImportLimit;
                    nodes.* -= 1;
                    continue;
                }
                const result = try selectTarget(child, specifier, limits, nodes, depth + 1);
                if (result != .missing) return result;
            }
            return .missing;
        },
        else => return .blocked,
    }
}

fn active(condition: Text, specifier: Specifier) bool {
    return equal(condition, "node") or equal(condition, "default") or
        equal(condition, if (specifier.require) "require" else "import") or
        (specifier.type_only and equal(condition, "types"));
}

fn expand(allocator: Allocator, template: Text, capture: Text, limit: usize) validator.ImportError![]u8 {
    const stars = std.mem.count(u8, template, "*");
    const added = std.math.mul(usize, stars, capture.len) catch return error.ImportLimit;
    const bytes = std.math.add(usize, template.len - stars, added) catch return error.ImportLimit;
    if (bytes > limit) return error.ImportLimit;
    return std.mem.replaceOwned(u8, allocator, template, "*", capture);
}

fn validPath(path: Text) bool {
    if (!std.unicode.utf8ValidateSlice(path)) return false;
    for (path) |byte| {
        if (byte < 0x20 or byte == 0x7f or byte == '\\' or byte == '%' or byte == '?' or byte == '#' or byte == ':') return false;
    }
    var segments = std.mem.splitScalar(u8, path, '/');
    while (segments.next()) |segment| {
        if (segment.len == 0 or equal(segment, ".") or equal(segment, "..") or std.ascii.eqlIgnoreCase(segment, "node_modules")) return false;
    }
    return true;
}

fn equal(left: Text, right: Text) bool {
    return std.mem.eql(u8, left, right);
}
