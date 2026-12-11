// SPDX-License-Identifier: Apache-2.0
// Jujutsu SimpleBackend wire and content identities, pinned at 1d7ce38.
const std = @import("std");
const proto = @import("proto.zig");
const Allocator = std.mem.Allocator;
const Blake2b512 = std.crypto.hash.blake2.Blake2b512;

pub const Error = Allocator.Error || error{ InvalidObject, ObjectTooLarge, ObjectIdentityMismatch };
pub const Id = [64]u8;
pub const ChangeId = [16]u8;
pub const Kind = enum { commit, tree, file, symlink, operation, view };
pub const root_commit: Id = @splat(0);
pub const max_object_bytes = 8 * 1024 * 1024;
const max_entries = 100_000;
const max_name_bytes = 65_536;
const max_copy_id_bytes = 64;

pub const empty_tree: Id = .{
    0x48, 0x2a, 0xe5, 0xa2, 0x9f, 0xbe, 0x85, 0x6c, 0x72, 0x72, 0xf2, 0x07, 0x1b, 0x8b, 0x0f, 0x03,
    0x59, 0xee, 0x2d, 0x89, 0xff, 0x39, 0x2b, 0x8a, 0x90, 0x06, 0x43, 0xfb, 0xd0, 0x83, 0x6e, 0xcc,
    0xd0, 0x67, 0xb8, 0xbf, 0x41, 0x90, 0x9e, 0x20, 0x6c, 0x90, 0xd4, 0x5d, 0x6e, 0x7d, 0x8b, 0x66,
    0x86, 0xb9, 0x3e, 0xca, 0xee, 0x5f, 0xe1, 0xa9, 0x06, 0x0d, 0x87, 0xb6, 0x72, 0x10, 0x13, 0x10,
};

pub fn parseId(text: []const u8) Error!Id {
    if (text.len != 128) return error.InvalidObject;
    var id: Id = undefined;
    _ = std.fmt.hexToBytes(&id, text) catch return error.InvalidObject;
    return id;
}

pub fn hex(id: Id) [128]u8 {
    return std.fmt.bytesToHex(id, .lower);
}

/// SimpleBackend stores files and symlink targets as raw BLAKE2b objects.
pub fn blobId(bytes: []const u8) Id {
    var id: Id = undefined;
    Blake2b512.hash(bytes, &id, .{});
    return id;
}

pub const File = struct { id: Id, executable: bool = false, copy_id: []const u8 = &.{} };
pub const TreeValue = union(enum) { file: File, symlink: Id, tree: Id };
pub const Entry = struct { name: []const u8, value: TreeValue };

pub const Tree = struct {
    entries: []const Entry,

    pub fn contentHash(tree: Tree) Error!Id {
        try validateTree(tree);
        var digest = Blake2b512.init(.{});
        updateInt(&digest, u64, tree.entries.len);
        for (tree.entries) |entry| {
            updateBytes(&digest, entry.name);
            switch (entry.value) {
                .file => |file| {
                    updateInt(&digest, u32, 0);
                    updateBytes(&digest, &file.id);
                    digest.update(&.{@intFromBool(file.executable)});
                    updateBytes(&digest, file.copy_id);
                },
                .symlink => |id| {
                    updateInt(&digest, u32, 1);
                    updateBytes(&digest, &id);
                },
                .tree => |id| {
                    updateInt(&digest, u32, 2);
                    updateBytes(&digest, &id);
                },
            }
        }
        var id: Id = undefined;
        digest.final(&id);
        return id;
    }
};

pub const OwnedTree = struct {
    arena: std.heap.ArenaAllocator,
    value: Tree,

    pub fn deinit(tree: *OwnedTree) void {
        tree.arena.deinit();
        tree.* = undefined;
    }
};

pub fn decodeTree(allocator: Allocator, bytes: []const u8) Error!OwnedTree {
    if (bytes.len > max_object_bytes) return error.ObjectTooLarge;
    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    const owner = arena.allocator();
    var reader: proto.Decoder = .{ .bytes = bytes };
    var entries: std.ArrayList(Entry) = .empty;
    while (try next(&reader)) |field| {
        if (field.tag != 1) continue;
        if (entries.items.len == max_entries) return error.ObjectTooLarge;
        const entry = try decodeEntry(owner, try asBytes(field));
        if (entries.items.len > 0 and std.mem.order(u8, entries.items[entries.items.len - 1].name, entry.name) != .lt)
            return error.InvalidObject;
        try entries.append(owner, entry);
    }
    return .{ .arena = arena, .value = .{ .entries = entries.items } };
}

pub fn encodeTree(allocator: Allocator, tree: Tree) Error![]u8 {
    try validateTree(tree);
    var output = proto.Encoder.init(allocator);
    defer output.deinit();
    for (tree.entries) |entry| {
        var nested = proto.Encoder.init(allocator);
        defer nested.deinit();
        try encodeBytes(&nested, 1, entry.name);
        const value = try encodeValue(allocator, entry.value);
        defer allocator.free(value);
        try encodeBytes(&nested, 2, value);
        const row = nested.finish() catch |err| return encodeError(err);
        defer allocator.free(row);
        try encodeBytes(&output, 1, row);
    }
    return output.finish() catch |err| encodeError(err);
}

fn decodeEntry(allocator: Allocator, bytes: []const u8) Error!Entry {
    var reader: proto.Decoder = .{ .bytes = bytes };
    var name: ?[]const u8 = null;
    var value: ?TreeValue = null;
    while (try next(&reader)) |field| switch (field.tag) {
        1 => {
            if (name != null) return error.InvalidObject;
            const piece = try asBytes(field);
            if (!validName(piece)) return error.InvalidObject;
            name = try allocator.dupe(u8, piece);
        },
        2 => {
            if (value != null) return error.InvalidObject;
            value = try decodeValue(allocator, try asBytes(field));
        },
        else => {},
    };
    return .{ .name = name orelse return error.InvalidObject, .value = value orelse return error.InvalidObject };
}

fn decodeValue(allocator: Allocator, bytes: []const u8) Error!TreeValue {
    var reader: proto.Decoder = .{ .bytes = bytes };
    var value: ?TreeValue = null;
    while (try next(&reader)) |field| {
        if (field.tag < 2 or field.tag > 4) continue;
        if (value != null) return error.InvalidObject;
        const inner = try asBytes(field);
        value = switch (field.tag) {
            2 => .{ .file = try decodeFile(allocator, inner) },
            3 => .{ .symlink = try exact(Id, inner) },
            4 => .{ .tree = try exact(Id, inner) },
            else => return error.InvalidObject,
        };
    }
    return value orelse error.InvalidObject;
}

fn decodeFile(allocator: Allocator, bytes: []const u8) Error!File {
    var reader: proto.Decoder = .{ .bytes = bytes };
    var id: ?Id = null;
    var executable: ?bool = null;
    var copy: ?[]const u8 = null;
    while (try next(&reader)) |field| switch (field.tag) {
        1 => {
            if (id != null) return error.InvalidObject;
            id = try exact(Id, try asBytes(field));
        },
        2 => {
            if (executable != null) return error.InvalidObject;
            executable = (try asInteger(field)) != 0;
        },
        3 => {
            if (copy != null) return error.InvalidObject;
            const data = try asBytes(field);
            if (data.len > max_copy_id_bytes) return error.InvalidObject;
            copy = try allocator.dupe(u8, data);
        },
        else => {},
    };
    return .{ .id = id orelse return error.InvalidObject, .executable = executable orelse false, .copy_id = copy orelse &.{} };
}

fn encodeValue(allocator: Allocator, entry: TreeValue) Error![]u8 {
    var value = proto.Encoder.init(allocator);
    defer value.deinit();
    switch (entry) {
        .symlink => |id| try encodeBytes(&value, 3, &id),
        .tree => |id| try encodeBytes(&value, 4, &id),
        .file => |file| {
            var detail = proto.Encoder.init(allocator);
            defer detail.deinit();
            try encodeBytes(&detail, 1, &file.id);
            if (file.executable) detail.varint(2, 1) catch |err| return encodeError(err);
            if (file.copy_id.len > 0) try encodeBytes(&detail, 3, file.copy_id);
            const row = detail.finish() catch |err| return encodeError(err);
            defer allocator.free(row);
            try encodeBytes(&value, 2, row);
        },
    }
    return value.finish() catch |err| encodeError(err);
}

pub fn readTree(allocator: Allocator, expected: Id, bytes: []const u8) Error!OwnedTree {
    var tree = try decodeTree(allocator, bytes);
    errdefer tree.deinit();
    const actual = try tree.value.contentHash();
    if (!std.mem.eql(u8, &actual, &expected)) return error.ObjectIdentityMismatch;
    return tree;
}

fn validateTree(tree: Tree) Error!void {
    if (tree.entries.len > max_entries) return error.ObjectTooLarge;
    var previous: ?[]const u8 = null;
    for (tree.entries) |entry| {
        if (!validName(entry.name)) return error.InvalidObject;
        if (previous) |name| {
            if (std.mem.order(u8, name, entry.name) != .lt) return error.InvalidObject;
        }
        previous = entry.name;
        if (entry.value == .file and entry.value.file.copy_id.len > max_copy_id_bytes)
            return error.InvalidObject;
    }
}

fn validName(name: []const u8) bool {
    return name.len <= max_name_bytes and @import("repo_path.zig").isCanonicalComponent(name);
}

pub fn next(reader: *proto.Decoder) Error!?proto.Field {
    return reader.next() catch |err| switch (err) {
        error.MessageTooLarge => error.ObjectTooLarge,
        else => error.InvalidObject,
    };
}

pub fn asBytes(field: proto.Field) Error![]const u8 {
    return if (field.value == .bytes) field.value.bytes else error.InvalidObject;
}

pub fn asInteger(field: proto.Field) Error!u64 {
    return if (field.value == .varint) field.value.varint else error.InvalidObject;
}

pub fn exact(comptime T: type, bytes: []const u8) Error!T {
    if (bytes.len != @sizeOf(T)) return error.InvalidObject;
    return bytes[0..@sizeOf(T)].*;
}

pub fn encodeBytes(encoder: *proto.Encoder, tag: u29, bytes: []const u8) Error!void {
    encoder.bytes(tag, bytes) catch |err| return encodeError(err);
}

pub fn encodeError(err: proto.Error) Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.MessageTooLarge => error.ObjectTooLarge,
        else => error.InvalidObject,
    };
}

pub fn updateInt(digest: *Blake2b512, comptime T: type, value: T) void {
    var bytes: [@sizeOf(T)]u8 = undefined;
    std.mem.writeInt(T, &bytes, value, .little);
    digest.update(&bytes);
}

pub fn updateBytes(digest: *Blake2b512, bytes: []const u8) void {
    updateInt(digest, u64, bytes.len);
    digest.update(bytes);
}
