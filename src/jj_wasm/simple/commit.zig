// SPDX-License-Identifier: Apache-2.0
//! Proto3 commit projection and SimpleBackend structural BLAKE2b identity.
const std = @import("std");
const proto = @import("proto.zig");
const object = @import("object.zig");
const Allocator = std.mem.Allocator;
const Blake2b512 = std.crypto.hash.blake2.Blake2b512;
const Error = object.Error;
const Id = object.Id;
const max_references = 10_000;
const max_text_bytes = 64 * 1024;
const max_description_bytes = 1024 * 1024;

pub const Timestamp = struct { millis: i64 = 0, offset_minutes: i32 = 0 };
pub const Signature = struct { name: []const u8 = "", email: []const u8 = "", timestamp: Timestamp = .{} };
pub const Commit = struct {
    parents: []const Id,
    predecessors: []const Id = &.{},
    root_trees: []const Id,
    conflict_labels: []const []const u8 = &.{},
    change_id: object.ChangeId,
    description: []const u8 = "",
    author: Signature = .{},
    committer: Signature = .{},
    secure_signature: ?[]const u8 = null,

    pub const root: Commit = .{ .parents = &.{}, .root_trees = &.{object.empty_tree}, .change_id = @splat(0) };

    pub fn contentHash(commit: Commit, allocator: Allocator) Error!Id {
        try validate(commit, false);
        var digest = Blake2b512.init(.{});
        updateIds(&digest, commit.parents);
        updateIds(&digest, commit.predecessors);
        updateIds(&digest, commit.root_trees);
        const labels = normalizedLabels(commit.conflict_labels);
        if (labels.len == 0) {
            object.updateInt(&digest, u64, 1);
            object.updateBytes(&digest, "");
        } else {
            object.updateInt(&digest, u64, labels.len);
            for (labels) |label| object.updateBytes(&digest, label);
        }
        object.updateBytes(&digest, &commit.change_id);
        object.updateBytes(&digest, commit.description);
        updateSignature(&digest, commit.author);
        updateSignature(&digest, commit.committer);
        object.updateInt(&digest, u32, @intFromBool(commit.secure_signature != null));
        if (commit.secure_signature) |signature| {
            const unsigned = try encode(allocator, commit, false);
            defer allocator.free(unsigned);
            object.updateBytes(&digest, unsigned);
            object.updateBytes(&digest, signature);
        }
        var id: Id = undefined;
        digest.final(&id);
        return id;
    }

    pub fn shortChangeId(commit: Commit) [12]u8 {
        const reverse = "zyxwvutsrqponmlk";
        var text: [12]u8 = undefined;
        for (commit.change_id[0..6], 0..) |byte, index| {
            text[index * 2] = reverse[byte >> 4];
            text[index * 2 + 1] = reverse[byte & 15];
        }
        return text;
    }
};

pub const OwnedCommit = struct {
    arena: std.heap.ArenaAllocator,
    value: Commit,

    pub fn deinit(commit: *OwnedCommit) void {
        commit.arena.deinit();
        commit.* = undefined;
    }
};

pub fn decode(allocator: Allocator, bytes: []const u8) Error!OwnedCommit {
    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    const scratch = arena.allocator();
    var parents: std.ArrayList(Id) = .empty;
    var predecessors: std.ArrayList(Id) = .empty;
    var roots: std.ArrayList(Id) = .empty;
    var labels: std.ArrayList([]const u8) = .empty;
    var value: Commit = .{ .parents = &.{}, .root_trees = &.{}, .change_id = undefined };
    var reader: proto.Decoder = .{ .bytes = bytes };
    var seen: u16 = 0;
    while (try object.next(&reader)) |field| {
        switch (field.tag) {
            1 => try appendId(scratch, &parents, field),
            2 => try appendId(scratch, &predecessors, field),
            3 => try appendId(scratch, &roots, field),
            4, 5, 6, 7, 9 => {
                try see(&seen, @intCast(field.tag));
                const data = try object.asBytes(field);
                switch (field.tag) {
                    4 => value.change_id = try object.exact(object.ChangeId, data),
                    5 => value.description = try copyText(scratch, data, max_description_bytes),
                    6 => value.author = try decodeSignature(scratch, data),
                    7 => value.committer = try decodeSignature(scratch, data),
                    9 => {
                        if (data.len > max_description_bytes) return error.ObjectTooLarge;
                        value.secure_signature = try scratch.dupe(u8, data);
                    },
                    else => unreachable,
                }
            },
            10 => {
                if (labels.items.len >= max_references) return error.ObjectTooLarge;
                try labels.append(scratch, try copyText(scratch, try object.asBytes(field), max_text_bytes));
            },
            else => {},
        }
    }
    if (seen & (1 << 4) == 0) return error.InvalidObject;
    value.parents = parents.items;
    value.predecessors = predecessors.items;
    value.root_trees = roots.items;
    value.conflict_labels = labels.items;
    try validate(value, true);
    value.conflict_labels = normalizedLabels(labels.items);
    return .{ .arena = arena, .value = value };
}

pub fn readCommit(allocator: Allocator, expected: Id, bytes: []const u8) Error!OwnedCommit {
    var commit = try decode(allocator, bytes);
    errdefer commit.deinit();
    const actual = try commit.value.contentHash(allocator);
    if (!std.mem.eql(u8, &actual, &expected)) return error.ObjectIdentityMismatch;
    return commit;
}

fn appendId(allocator: Allocator, list: *std.ArrayList(Id), field: proto.Field) Error!void {
    if (list.items.len >= max_references) return error.ObjectTooLarge;
    try list.append(allocator, try object.exact(Id, try object.asBytes(field)));
}

fn see(seen: *u16, bit: u4) Error!void {
    const mask = @as(u16, 1) << bit;
    if (seen.* & mask != 0) return error.InvalidObject;
    seen.* |= mask;
}

fn validText(text: []const u8, max: usize) Error!void {
    if (text.len > max) return error.ObjectTooLarge;
    if (!std.unicode.utf8ValidateSlice(text)) return error.InvalidObject;
}

fn copyText(allocator: Allocator, text: []const u8, max: usize) Error![]const u8 {
    try validText(text, max);
    return allocator.dupe(u8, text);
}

fn decodeSignature(allocator: Allocator, bytes: []const u8) Error!Signature {
    var signature: Signature = .{};
    var reader: proto.Decoder = .{ .bytes = bytes };
    var seen: u16 = 0;
    while (try object.next(&reader)) |field| switch (field.tag) {
        1, 2, 3 => {
            try see(&seen, @intCast(field.tag));
            const data = try object.asBytes(field);
            switch (field.tag) {
                1 => signature.name = try copyText(allocator, data, max_text_bytes),
                2 => signature.email = try copyText(allocator, data, max_text_bytes),
                3 => signature.timestamp = try decodeTimestamp(data),
                else => unreachable,
            }
        },
        else => {},
    };
    return signature;
}

fn decodeTimestamp(bytes: []const u8) Error!Timestamp {
    var timestamp: Timestamp = .{};
    var reader: proto.Decoder = .{ .bytes = bytes };
    var seen: u16 = 0;
    while (try object.next(&reader)) |field| switch (field.tag) {
        1, 2 => {
            try see(&seen, @intCast(field.tag));
            const integer = try object.asInteger(field);
            switch (field.tag) {
                1 => timestamp.millis = @bitCast(integer),
                2 => timestamp.offset_minutes = @bitCast(@as(u32, @truncate(integer))),
                else => unreachable,
            }
        },
        else => {},
    };
    return timestamp;
}

/// Emit the canonical SimpleBackend wire. For signing, exclude the signature
/// while preserving the fields covered by it.
pub fn encode(allocator: Allocator, commit: Commit, include_signature: bool) Error![]u8 {
    try validate(commit, true);
    var writer = proto.Encoder.init(allocator);
    defer writer.deinit();
    for (commit.parents) |id| try object.encodeBytes(&writer, 1, &id);
    for (commit.predecessors) |id| try object.encodeBytes(&writer, 2, &id);
    for (commit.root_trees) |id| try object.encodeBytes(&writer, 3, &id);
    try object.encodeBytes(&writer, 4, &commit.change_id);
    if (commit.description.len != 0) try object.encodeBytes(&writer, 5, commit.description);
    try encodeSignature(allocator, &writer, 6, commit.author);
    try encodeSignature(allocator, &writer, 7, commit.committer);
    if (include_signature) {
        if (commit.secure_signature) |signature| try object.encodeBytes(&writer, 9, signature);
    }
    for (normalizedLabels(commit.conflict_labels)) |label| try object.encodeBytes(&writer, 10, label);
    return writer.finish() catch |err| object.encodeError(err);
}

fn encodeSignature(allocator: Allocator, writer: *proto.Encoder, tag: u29, signature: Signature) Error!void {
    var time = proto.Encoder.init(allocator);
    defer time.deinit();
    if (signature.timestamp.millis != 0)
        time.varint(1, @bitCast(signature.timestamp.millis)) catch |err| return object.encodeError(err);
    if (signature.timestamp.offset_minutes != 0)
        time.varint(2, @bitCast(@as(i64, signature.timestamp.offset_minutes))) catch |err| return object.encodeError(err);
    const time_bytes = time.finish() catch |err| return object.encodeError(err);
    defer allocator.free(time_bytes);

    var fields = proto.Encoder.init(allocator);
    defer fields.deinit();
    if (signature.name.len != 0) try object.encodeBytes(&fields, 1, signature.name);
    if (signature.email.len != 0) try object.encodeBytes(&fields, 2, signature.email);
    try object.encodeBytes(&fields, 3, time_bytes);
    const field_bytes = fields.finish() catch |err| return object.encodeError(err);
    defer allocator.free(field_bytes);
    try object.encodeBytes(writer, tag, field_bytes);
}

fn validate(commit: Commit, require_parent: bool) Error!void {
    if (commit.parents.len > max_references or commit.predecessors.len > max_references or
        commit.root_trees.len > max_references or commit.conflict_labels.len > max_references)
        return error.ObjectTooLarge;
    if ((require_parent and commit.parents.len == 0) or commit.root_trees.len % 2 == 0 or
        (commit.conflict_labels.len > 1 and commit.conflict_labels.len % 2 == 0))
        return error.InvalidObject;
    const labels = normalizedLabels(commit.conflict_labels);
    if (labels.len != 0 and labels.len != commit.root_trees.len) return error.InvalidObject;
    for (commit.conflict_labels) |label| try validText(label, max_text_bytes);
    try validText(commit.description, max_description_bytes);
    for ([_]Signature{ commit.author, commit.committer }) |signature| {
        try validText(signature.name, max_text_bytes);
        try validText(signature.email, max_text_bytes);
    }
    if (commit.secure_signature) |signature| if (signature.len > max_description_bytes) return error.ObjectTooLarge;
}

fn normalizedLabels(labels: []const []const u8) []const []const u8 {
    if (labels.len <= 1) return &.{};
    for (labels) |label| if (label.len != 0) return labels;
    return &.{};
}

fn updateIds(digest: *Blake2b512, ids: []const Id) void {
    object.updateInt(digest, u64, ids.len);
    for (ids) |id| object.updateBytes(digest, &id);
}

fn updateSignature(digest: *Blake2b512, signature: Signature) void {
    object.updateBytes(digest, signature.name);
    object.updateBytes(digest, signature.email);
    object.updateInt(digest, i64, signature.timestamp.millis);
    object.updateInt(digest, i32, signature.timestamp.offset_minutes);
}
