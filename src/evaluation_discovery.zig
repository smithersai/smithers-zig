//! Inspect authored eval modules without importing or executing them.
const std = @import("std");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const suffixes = [_][]const u8{ ".eval.zig", ".eval.ts", ".eval.mts", ".eval.js", ".eval.mjs" };
const max_depth = 64;
const max_entries = 100_000;

pub const Entry = struct { name: []const u8, file: []const u8 };
pub const Error = error{ EvalDirectoryUnreadable, EvalDiscoveryLimit };

/// Returns borrowed arena storage. Discovery never follows directory symlinks.
pub fn list(arena: Allocator, io: Io, root: Dir, root_path: []const u8) ![]const Entry {
    const dir = root.openDir(io, "evals", .{ .iterate = true, .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return &.{},
        error.NotDir, error.AccessDenied, error.SymLinkLoop => return error.EvalDirectoryUnreadable,
        else => return err,
    };
    defer dir.close(io);
    var scan: Discovery = .{ .arena = arena, .io = io, .root_path = root_path };
    try scan.visit(dir, "", 0);
    return scan.suites.toOwnedSlice(arena);
}

const Discovery = struct {
    arena: Allocator,
    io: Io,
    root_path: []const u8,
    suites: std.ArrayList(Entry) = .empty,
    visited: usize = 0,

    const Item = struct { name: []const u8, kind: Io.File.Kind };

    fn visit(scan: *Discovery, dir: Dir, prefix: []const u8, depth: usize) !void {
        if (depth == max_depth) return error.EvalDiscoveryLimit;
        try scan.io.checkCancel();
        var items: std.ArrayList(Item) = .empty;
        defer items.deinit(scan.arena);
        var entries = dir.iterate();
        while (try entries.next(scan.io)) |entry| {
            if (scan.visited == max_entries) return error.EvalDiscoveryLimit;
            scan.visited += 1;
            if (std.mem.startsWith(u8, entry.name, ".") or std.mem.eql(u8, entry.name, "node_modules")) continue;
            if (entry.kind != .directory and (entry.kind != .file or suffix(entry.name) == null)) continue;
            try items.append(scan.arena, .{ .name = try scan.arena.dupe(u8, entry.name), .kind = entry.kind });
        }
        std.mem.sortUnstable(Item, items.items, {}, less);
        for (items.items) |item| {
            const relative = if (prefix.len == 0) item.name else try std.fmt.allocPrint(scan.arena, "{s}/{s}", .{ prefix, item.name });
            if (item.kind == .directory) {
                const child = dir.openDir(scan.io, item.name, .{ .iterate = true, .follow_symlinks = false }) catch |err| switch (err) {
                    error.NotDir, error.AccessDenied, error.SymLinkLoop => return error.EvalDirectoryUnreadable,
                    else => return err,
                };
                defer child.close(scan.io);
                try scan.visit(child, relative, depth + 1);
            } else if (suffix(relative)) |ext| {
                try scan.suites.append(scan.arena, .{
                    .name = relative[0 .. relative.len - ext.len],
                    .file = try std.fs.path.join(scan.arena, &.{ scan.root_path, "evals", relative }),
                });
            }
        }
    }

    fn less(_: void, left: Item, right: Item) bool {
        const order = std.ascii.orderIgnoreCase(left.name, right.name);
        if (order != .eq) return order == .lt;
        return std.mem.lessThan(u8, right.name, left.name);
    }
};

pub fn suffix(name: []const u8) ?[]const u8 {
    for (suffixes) |ext| if (std.mem.endsWith(u8, name, ext)) return ext;
    return null;
}

test "evaluation discovery only inspects visible portable suite modules" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    var project = std.testing.tmpDir(.{});
    defer project.cleanup();
    try std.testing.expectEqual(@as(usize, 0), (try list(arena, io, project.dir, "/project")).len);
    for ([_][]const u8{ "evals/folder", "evals/.hidden", "evals/node_modules" }) |path|
        try project.dir.createDirPath(io, path);
    for ([_][]const u8{
        "evals/z.eval.zig",        "evals/a.eval.ts",          "evals/suite.ts",                        "evals/.secret.eval.zig",
        "evals/folder/b.eval.zig", "evals/.hidden/c.eval.zig", "evals/node_modules/dependency.eval.ts",
    }) |path| {
        const file = try project.dir.createFile(io, path, .{ .exclusive = true });
        file.close(io);
    }
    try project.dir.symLink(io, "folder", "evals/link", .{ .is_directory = true });
    const found = try list(arena, io, project.dir, "/project");
    try std.testing.expectEqual(@as(usize, 3), found.len);
    try std.testing.expectEqualStrings("a", found[0].name);
    try std.testing.expectEqualStrings("folder/b", found[1].name);
    try std.testing.expectEqualStrings("z", found[2].name);
    try std.testing.expectEqualStrings("/project/evals/folder/b.eval.zig", found[1].file);
}

/// Resolves a discovered suite or an explicit Zig module and opens every
/// directory beneath the project's evals root without following links.
pub fn readModule(allocator: Allocator, io: Io, root: Dir, root_path: []const u8, selector: []const u8) ![]u8 {
    const files = @import("evaluation_files.zig");
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const available = try list(arena, io, root, root_path);
    var selected: ?[]const u8 = null;
    for (available) |entry| {
        if (!std.mem.eql(u8, entry.name, selector)) continue;
        if (selected != null) return error.AmbiguousEvaluationSuite;
        selected = entry.file;
    }
    const file = selected orelse try std.fs.path.resolve(arena, &.{ root_path, selector });
    if (!std.mem.endsWith(u8, file, ".eval.zig")) return error.InvalidEvaluationModule;
    const prefix = try std.fs.path.join(arena, &.{ root_path, "evals" });
    if (!std.mem.startsWith(u8, file, prefix) or file.len <= prefix.len + 1 or !std.fs.path.isSep(file[prefix.len]))
        return error.InvalidEvaluationSelector;
    var path = std.mem.splitScalar(u8, file[prefix.len + 1 ..], std.fs.path.sep);
    var directory = try root.openDir(io, "evals", .{ .follow_symlinks = false });
    defer directory.close(io);
    while (path.next()) |part| {
        if (part.len == 0 or std.mem.eql(u8, part, ".") or std.mem.eql(u8, part, "..") or std.mem.indexOfScalar(u8, part, 0) != null)
            return error.InvalidEvaluationSelector;
        if (path.peek() == null) return files.readSource(allocator, io, directory, part, @import("codemode/wire.zig").max_frame);
        const nested = try directory.openDir(io, part, .{ .follow_symlinks = false });
        directory.close(io);
        directory = nested;
    }
    return error.InvalidEvaluationSelector;
}
