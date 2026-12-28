//! Checks which inline tests the compiler includes in the unit test binary.
const std = @import("std");
const builtin = @import("builtin");

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 2) return error.ExpectedSourceDirectory;
    const src = try std.Io.Dir.cwd().openDir(io, args[1], .{ .iterate = true });
    defer src.close(io);
    var walker = try src.walk(allocator);
    defer walker.deinit();
    var diagnostics = std.Io.File.stderr().writerStreaming(io, &.{});
    var files: usize = 0;
    var declared: usize = 0;
    var missing: usize = 0;
    while (try walker.next(io)) |entry| {
        if (entry.kind != .file or !std.mem.endsWith(u8, entry.basename, ".zig")) continue;
        const source = try entry.dir.readFileAllocOptions(io, entry.basename, allocator, .limited(8 * 1024 * 1024), .of(u8), 0);
        defer allocator.free(source);
        var tree = try std.zig.Ast.parse(allocator, source, .{});
        defer tree.deinit(allocator);
        if (tree.errors.len != 0) {
            try diagnostics.interface.print("{s} failed Zig AST parsing\n", .{entry.path});
            return error.InvalidZigSource;
        }

        const module = try allocator.dupe(u8, entry.path[0 .. entry.path.len - ".zig".len]);
        defer allocator.free(module);
        for (module) |*byte| {
            if (byte.* == std.fs.path.sep) byte.* = '.';
        }
        var anonymous: usize = 0;
        var in_file: usize = 0;
        for (tree.nodes.items(.tag), 0..) |tag, index| {
            if (tag != .test_decl) continue;
            in_file += 1;
            const node: std.zig.Ast.Node.Index = @fromBackingInt(@intCast(index));
            const token = tree.nodeData(node).opt_token_and_node[0].unwrap() orelse {
                anonymous += 1;
                continue;
            };
            const spelling = tree.tokenSlice(token);
            const name = if (tree.tokenTag(token) == .string_literal)
                try std.zig.string_literal.parseAlloc(allocator, spelling)
            else
                try allocator.dupe(u8, spelling);
            defer allocator.free(name);
            if (hasNamedTest(module, name)) continue;
            try diagnostics.interface.print("{s} has an unregistered test {s}\n", .{ entry.path, spelling });
            missing += 1;
        }
        if (in_file == 0) continue;
        files += 1;
        declared += in_file;
        const observed = countAnonymous(module);
        if (observed < anonymous) {
            try diagnostics.interface.print("{s} registers {d} of {d} unnamed tests\n", .{ entry.path, observed, anonymous });
            missing += anonymous - observed;
        }
    }
    try diagnostics.interface.print("{d} test declarations across {d} files, {d} compiled unit tests\n", .{ declared, files, builtin.test_functions.len });
    if (declared == 0) return error.EmptyUnitInventory;
    if (missing != 0) return error.UnregisteredUnitTests;
}

fn hasNamedTest(module: []const u8, name: []const u8) bool {
    for (builtin.test_functions) |entry| {
        const suffix = testSuffix(entry.name, module) orelse continue;
        if (std.mem.startsWith(u8, suffix, "test.") and std.mem.eql(u8, suffix["test.".len..], name)) return true;
    }
    return false;
}

fn countAnonymous(module: []const u8) usize {
    var count: usize = 0;
    for (builtin.test_functions) |entry| {
        const suffix = testSuffix(entry.name, module) orelse continue;
        if (std.mem.startsWith(u8, suffix, "test_")) count += 1;
    }
    return count;
}

fn testSuffix(name: []const u8, module: []const u8) ?[]const u8 {
    if (!std.mem.startsWith(u8, name, module) or name.len <= module.len or name[module.len] != '.') return null;
    return name[module.len + 1 ..];
}
