//! The declaration snapshot shared by model-visible discovery and tool dispatch.
const std = @import("std");
const crypto = @import("../crypto.zig");
const runner = @import("runner.zig");
pub const max_tool_schema_bytes = 64 * 1024;

pub const CallKey = struct {
    link: u32,
    scriptDigest: []const u8,
    ordinal: u32,
    entryDigest: []const u8,
};

pub const CallSlot = struct { chain: []const u8, key: CallKey };

pub const CallError = struct {
    message: []const u8,
    cause: ?[]const u8 = null,
};

pub const Result = union(enum) { value: std.json.Value, failure: CallError };

pub const Entry = struct {
    name: []const u8,
    description: []const u8,
    capabilities: ?[]const []const u8 = null,
    input_schema_json: ?[]const u8 = null,
    digest: ?[]const u8 = null,
    context: ?*anyopaque = null,
    invoke: *const fn (?*anyopaque, std.mem.Allocator, std.Io, std.json.Value, CallSlot) runner.ScriptFailure!Result,
};

pub const Catalog = struct {
    entries: []const Entry,
    storage: std.heap.ArenaAllocator,
    index: std.StringHashMapUnmanaged(usize),

    pub const Error = std.mem.Allocator.Error || error{ InvalidEntry, DuplicateEntry, DigestFailed };

    pub fn make(allocator: std.mem.Allocator, digest: crypto.Digest, entries: []const Entry) Error!Catalog {
        var storage = std.heap.ArenaAllocator.init(allocator);
        errdefer storage.deinit();
        const arena = storage.allocator();
        var index: std.StringHashMapUnmanaged(usize) = .empty;
        const snapshot = try arena.alloc(Entry, entries.len);
        for (entries, snapshot, 0..) |source, *entry, i| {
            entry.* = source;
            if (source.name.len == 0 or source.name.len > 256) return error.InvalidEntry;
            entry.name = try text(arena, source.name);
            entry.description = try text(arena, source.description);
            if (source.input_schema_json) |schema| {
                if (schema.len == 0 or schema.len > max_tool_schema_bytes or std.mem.findScalar(u8, schema, '\n') != null)
                    return error.InvalidEntry;
                entry.input_schema_json = try text(arena, schema);
            }
            if (source.capabilities) |claims| {
                const copy = try arena.alloc([]const u8, claims.len);
                for (claims, copy) |claim, *value| value.* = try text(arena, claim);
                entry.capabilities = copy;
            }
            const declared = source.digest orelse "";
            entry.digest = if (declared.len > 0)
                try text(arena, declared)
            else
                try arena.dupe(u8, &(try declarationDigest(allocator, digest, entry.*)));
            const slot = try index.getOrPut(arena, entry.name);
            if (slot.found_existing) return error.DuplicateEntry;
            slot.value_ptr.* = i;
        }
        return .{ .entries = snapshot, .storage = storage, .index = index };
    }

    pub fn lookup(catalog: *const Catalog, name: []const u8) ?*const Entry {
        const index = catalog.index.get(name) orelse return null;
        return &catalog.entries[index];
    }

    pub fn deinit(catalog: *Catalog) void {
        catalog.storage.deinit();
        catalog.* = undefined;
    }
};

fn text(arena: std.mem.Allocator, value: []const u8) Catalog.Error![]const u8 {
    if (!std.unicode.utf8ValidateSlice(value)) return error.InvalidEntry;
    return arena.dupe(u8, value);
}

fn declarationDigest(allocator: std.mem.Allocator, digest: crypto.Digest, entry: Entry) Catalog.Error![64]u8 {
    // Field order is the RFC 8785 order for this three-field declaration.
    const bytes = if (entry.input_schema_json) |schema|
        try std.json.Stringify.valueAlloc(allocator, .{
            .capabilities = entry.capabilities,
            .description = entry.description,
            .inputSchema = schema,
            .name = entry.name,
        }, .{})
    else
        try std.json.Stringify.valueAlloc(allocator, .{
            .capabilities = entry.capabilities,
            .description = entry.description,
            .name = entry.name,
        }, .{});
    defer allocator.free(bytes);
    return digest.digest(bytes);
}

test "catalog uses one immutable copy for both listing and lookup" {
    const Harness = struct {
        fn tool(_: ?*anyopaque, _: std.mem.Allocator, _: std.Io, value: std.json.Value, _: CallSlot) runner.ScriptFailure!Result {
            return .{ .value = value };
        }
    };
    var name = "tool".*;
    var claims = [_][]const u8{"fs:read:test"};
    const source: Entry = .{ .name = &name, .description = "Read a test", .capabilities = &claims, .invoke = Harness.tool };
    var catalog = try Catalog.make(std.testing.allocator, .standard, &.{source});
    defer catalog.deinit();
    name[0] = 'f';
    claims[0] = "net:get:*";
    const entry = catalog.lookup("tool").?;
    try std.testing.expectEqualStrings("fs:read:test", entry.capabilities.?[0]);
    const expected = try crypto.Digest.standard.digestText(
        "{\"capabilities\":[\"fs:read:test\"],\"description\":\"Read a test\",\"name\":\"tool\"}",
    );
    try std.testing.expectEqualStrings(&expected, entry.digest.?);
    try std.testing.expectError(error.DuplicateEntry, Catalog.make(std.testing.allocator, .standard, &.{ source, source }));
}
