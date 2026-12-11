// SPDX-License-Identifier: Apache-2.0
//! Open a pinned DefaultIndexStore chain and resolve stored revisions.
const std = @import("std");
const directory = @import("directory.zig");
const index = @import("commit_index.zig");
const object = @import("object.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const Error = directory.Error || index.ReadonlyIndexLoadError || index.AssociationError;
pub const Revision = union(enum) {
    found: object.Id,
    no_match,
    ambiguous_commit,
    ambiguous_change,
    hidden,
    divergent,
};

pub const Index = struct {
    arena: std.heap.ArenaAllocator,
    segment: *const index.Segment,
    has_changed_path_index: bool,

    /// Reads only the association for the selected operation. Each referenced
    /// segment is authenticated before its graph positions enter the index.
    pub fn open(allocator: Allocator, reader: *const directory.Reader, operation: object.Id) Error!Index {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const owner = arena.allocator();
        const link = try reader.readIndexLink(allocator, operation);
        defer allocator.free(link);
        var association = try index.decodeAssociation(allocator, link);
        defer association.deinit(allocator);

        const Part = struct { id: object.Id, bytes: []const u8 };
        var parts: [index.max_chain_depth]Part = undefined;
        var num: usize = 0;
        var remaining: usize = index.max_segment_bytes;
        var next: ?object.Id = association.commit_segment_id;
        while (next) |id| {
            if (num >= parts.len) return error.IndexLimit;
            for (parts[0..num]) |part| {
                if (std.mem.eql(u8, &part.id, &id)) return error.IndexParentMismatch;
            }
            var scoped = reader.*;
            scoped.options.max_segment_bytes = @min(scoped.options.max_segment_bytes, remaining);
            const bytes = scoped.readIndexSegment(owner, id) catch |err| switch (err) {
                error.ObjectTooLarge => return error.IndexLimit,
                else => return err,
            };
            remaining -= bytes.len;
            parts[num] = .{ .id = id, .bytes = bytes };
            num += 1;
            next = try index.readParentId(bytes);
        }

        const segments = try owner.alloc(index.Segment, num);
        var parent: ?*const index.Segment = null;
        for (segments, 0..) |*segment, offset| {
            try reader.io.checkCancel();
            const part = parts[num - offset - 1];
            segment.* = try index.decode(part.bytes, parent, part.id);
            parent = segment;
        }
        return .{
            .arena = arena,
            .segment = parent orelse return error.InvalidIndex,
            .has_changed_path_index = association.changed_path_start_commit_pos != null,
        };
    }

    pub fn deinit(indexed: *Index) void {
        indexed.arena.deinit();
        indexed.* = undefined;
    }

    pub fn resolve(indexed: Index, allocator: Allocator, io: Io, reference: []const u8, working: object.Id, heads: []const []const u8) Error!Revision {
        try io.checkCancel();
        if (std.mem.eql(u8, reference, "@")) return .{ .found = working };
        if (reference.len == 0) return .no_match;
        const changes = indexed.segment.resolveChangePrefix(reference, .reverse_hex) catch index.ChangeResolution.no_match;
        switch (changes) {
            .single_match => |match| return indexed.visibleChange(allocator, io, match, heads),
            .ambiguous_match => return .ambiguous_change,
            .no_match => {},
        }
        const commits = indexed.segment.resolveCommitPrefix(reference) catch index.CommitResolution.no_match;
        return switch (commits) {
            .single_match => |entry| .{ .found = entry.commit_id },
            .ambiguous_match => .ambiguous_commit,
            .no_match => .no_match,
        };
    }

    fn visibleChange(indexed: Index, allocator: Allocator, io: Io, change: index.ChangeMatch, heads: []const []const u8) Error!Revision {
        const count = indexed.segment.numCommits();
        var visible = try std.DynamicBitSetUnmanaged.initEmpty(allocator, count);
        defer visible.deinit(allocator);
        for (heads) |raw| {
            const id = object.exact(object.Id, raw) catch return error.InvalidIndex;
            const entry = indexed.segment.entryById(id) orelse return error.InvalidIndex;
            visible.set(entry.position);
        }

        var pos = count;
        while (pos > 0) {
            pos -= 1;
            if (pos % 4096 == 0) try io.checkCancel();
            if (!visible.isSet(pos)) continue;
            const entry = indexed.segment.entryByPosition(pos) orelse return error.InvalidIndex;
            for (0..entry.parents.count()) |offset| {
                const parent = entry.parents.at(@intCast(offset)) orelse return error.InvalidIndex;
                visible.set(parent);
            }
        }
        var matches = change.positions();
        var result: ?object.Id = null;
        while (matches.next()) |match| {
            if (!visible.isSet(match)) continue;
            if (result != null) return .divergent;
            const entry = indexed.segment.entryByPosition(match) orelse return error.InvalidIndex;
            result = entry.commit_id;
        }
        return if (result) |id| .{ .found = id } else .hidden;
    }
};

test {
    _ = @import("reader_index_conformance.zig");
}
