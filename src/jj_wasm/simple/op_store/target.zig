// SPDX-License-Identifier: Apache-2.0
//! Current and legacy encodings of jj-core Merge<Option<CommitId>>.
const std = @import("std");
const model = @import("model.zig");
const wire = @import("wire.zig");
const Allocator = std.mem.Allocator;

const Conflict = struct {
    removes: std.ArrayList(?[]const u8) = .empty,
    adds: std.ArrayList(?[]const u8) = .empty,

    fn finish(conflict: Conflict, allocator: Allocator, legacy: bool) wire.Error!model.RefTarget {
        const removes = conflict.removes.items;
        const adds = conflict.adds.items;
        if (!legacy and adds.len != removes.len + 1) return error.InvalidRefTarget;
        const pairs = @max(removes.len, adds.len -| 1);
        const length = 1 + pairs * 2;
        if (length > wire.max_entries) return error.OpStoreTooManyEntries;
        const terms = try allocator.alloc(?[]const u8, length);
        terms[0] = if (adds.len == 0) null else adds[0];
        for (0..pairs) |i| {
            terms[2 * i + 1] = if (i < removes.len) removes[i] else null;
            terms[2 * i + 2] = if (i + 1 < adds.len) adds[i + 1] else null;
        }
        return .{ .terms = terms };
    }
};

pub const Target = union(enum) {
    missing,
    unset,
    normal: []const u8,
    legacy: Conflict,
    conflict: Conflict,

    pub fn merge(target: *Target, allocator: Allocator, bytes: []const u8) wire.Error!void {
        if (target.* == .missing) target.* = .unset;
        var input: wire.Decoder = .{ .bytes = bytes };
        while (try input.next()) |field| {
            switch (field.tag) {
                1 => target.* = .{ .normal = try wire.bytes(field) },
                2 => {
                    if (target.* != .legacy) target.* = .{ .legacy = .{} };
                    try mergeConflict(allocator, &target.legacy, try wire.bytes(field), true);
                },
                3 => {
                    if (target.* != .conflict) target.* = .{ .conflict = .{} };
                    try mergeConflict(allocator, &target.conflict, try wire.bytes(field), false);
                },
                else => {},
            }
        }
    }

    pub fn finish(target: Target, allocator: Allocator) wire.Error!model.RefTarget {
        return switch (target) {
            .missing => .{},
            .unset => error.InvalidRefTarget,
            .normal => |id| normal(allocator, id),
            .legacy => |conflict| conflict.finish(allocator, true),
            .conflict => |conflict| conflict.finish(allocator, false),
        };
    }
};

pub fn normal(allocator: Allocator, id: []const u8) std.mem.Allocator.Error!model.RefTarget {
    return .{ .terms = try allocator.dupe(?[]const u8, &.{id}) };
}

fn mergeConflict(allocator: Allocator, conflict: *Conflict, bytes: []const u8, legacy: bool) wire.Error!void {
    var input: wire.Decoder = .{ .bytes = bytes };
    while (try input.next()) |field| {
        const terms = switch (field.tag) {
            1 => &conflict.removes,
            2 => &conflict.adds,
            else => continue,
        };
        const value = try wire.bytes(field);
        try wire.append(?[]const u8, allocator, terms, if (legacy) value else try term(value));
    }
}

pub fn term(bytes: []const u8) wire.Error!?[]const u8 {
    var value: ?[]const u8 = null;
    var input: wire.Decoder = .{ .bytes = bytes };
    while (try input.next()) |field| {
        if (field.tag == 1) value = try wire.bytes(field);
    }
    return value;
}

pub fn remoteState(value: i32) error{InvalidRemoteRefStateValue}!model.RemoteRefState {
    return switch (value) {
        0 => .new,
        1 => .tracked,
        else => error.InvalidRemoteRefStateValue,
    };
}
