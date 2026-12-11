// SPDX-License-Identifier: Apache-2.0
//! View projection preserving the historical Jujutsu protobuf read rules.
const std = @import("std");
const model = @import("model.zig");
const target = @import("target.zig");
const wire = @import("wire.zig");
const Allocator = std.mem.Allocator;

pub const Options = struct {
    /// Match the pinned Git-feature migration of legacy tracking tags.
    migrate_git_tags: bool = false,
};

const RemoteBuilder = struct {
    bookmarks: wire.Map(model.RemoteRef) = .{},
    tags: wire.Map(model.RemoteRef) = .{},
};

pub fn decode(allocator: Allocator, bytes: []const u8, options: Options) wire.Error!model.View {
    var input: wire.Decoder = .{ .bytes = bytes };
    var heads: std.ArrayList([]const u8) = .empty;
    var local_bookmarks: wire.Map(model.RefTarget) = .{};
    var local_tags: wire.Map(model.RefTarget) = .{};
    var legacy_remotes: wire.Map(RemoteBuilder) = .{};
    var modern_remotes: wire.Map(RemoteBuilder) = .{};
    var git_refs: wire.Map(model.RefTarget) = .{};
    var git_heads: wire.Map(model.RefTarget) = .{};
    var workspace_commits: wire.Map([]const u8) = .{};
    var legacy_workspace: []const u8 = "";
    var legacy_git_head: []const u8 = "";
    var git_head: target.Target = .missing;
    var migrated = false;
    var fields: usize = 0;
    while (try input.next()) |field| {
        fields += 1;
        if (fields > wire.max_entries) return error.OpStoreTooManyEntries;
        switch (field.tag) {
            1 => try wire.append([]const u8, allocator, &heads, try wire.bytes(field)),
            2 => legacy_workspace = try wire.bytes(field),
            3 => {
                const item = try namedTarget(allocator, try wire.bytes(field), true);
                try git_refs.put(allocator, item.name, item.value);
            },
            5 => try bookmark(allocator, try wire.bytes(field), &local_bookmarks, &legacy_remotes),
            6 => {
                const item = try namedTarget(allocator, try wire.bytes(field), false);
                try local_tags.put(allocator, item.name, item.value);
            },
            7 => legacy_git_head = try wire.bytes(field),
            8 => {
                const item = try workspace(try wire.bytes(field));
                try workspace_commits.put(allocator, item.name, item.value);
            },
            9 => try git_head.merge(allocator, try wire.bytes(field)),
            11 => {
                const item = try remoteView(allocator, try wire.bytes(field));
                try modern_remotes.put(allocator, item.name, item.value);
            },
            12 => migrated = try wire.number(field) != 0,
            13 => {
                const item = try namedTarget(allocator, try wire.bytes(field), false);
                try git_heads.put(allocator, item.name, item.value);
            },
            else => {},
        }
    }
    if (legacy_workspace.len > 0 and !workspace_commits.values.contains(model.default_workspace))
        try workspace_commits.put(allocator, model.default_workspace, legacy_workspace);
    if (git_heads.values.count() == 0) {
        const resolved = if (git_head != .missing)
            try git_head.finish(allocator)
        else if (legacy_git_head.len > 0)
            try target.normal(allocator, legacy_git_head)
        else
            model.RefTarget{};
        if (!resolved.isAbsent()) try git_heads.put(allocator, model.default_workspace, resolved);
    }
    const remotes = if (modern_remotes.values.count() == 0) &legacy_remotes else &modern_remotes;
    const sorted_git_refs = try git_refs.sorted(allocator);
    if (options.migrate_git_tags and !migrated) try migrateGitTags(allocator, remotes, sorted_git_refs);
    return .{
        .head_ids = sortHeads(heads.items),
        .local_bookmarks = try local_bookmarks.sorted(allocator),
        .local_tags = try local_tags.sorted(allocator),
        .remote_views = try sortedRemotes(allocator, remotes),
        .git_refs = sorted_git_refs,
        .git_heads = try git_heads.sorted(allocator),
        .wc_commit_ids = try workspace_commits.sorted(allocator),
    };
}

fn sortHeads(heads: [][]const u8) []const []const u8 {
    std.mem.sortUnstable([]const u8, heads, {}, lessThan);
    var length: usize = 0;
    for (heads) |head| {
        if (length != 0 and std.mem.eql(u8, head, heads[length - 1])) continue;
        heads[length] = head;
        length += 1;
    }
    return heads[0..length];
}

fn lessThan(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.lessThan(u8, a, b);
}

fn workspace(bytes: []const u8) wire.Error!model.Entry([]const u8) {
    var result: model.Entry([]const u8) = .{ .name = "", .value = "" };
    var input: wire.Decoder = .{ .bytes = bytes };
    while (try input.next()) |field| {
        switch (field.tag) {
            1 => result.name = try wire.text(field),
            2 => result.value = try wire.bytes(field),
            else => {},
        }
    }
    return result;
}

fn namedTarget(allocator: Allocator, bytes: []const u8, git_ref: bool) wire.Error!model.Entry(model.RefTarget) {
    var name: []const u8 = "";
    var legacy_id: []const u8 = "";
    var value: target.Target = .missing;
    var input: wire.Decoder = .{ .bytes = bytes };
    while (try input.next()) |field| {
        switch (field.tag) {
            1 => name = try wire.text(field),
            2 => if (git_ref) {
                legacy_id = try wire.bytes(field);
            } else {
                try value.merge(allocator, try wire.bytes(field));
            },
            3 => if (git_ref) try value.merge(allocator, try wire.bytes(field)),
            else => {},
        }
    }
    const resolved = if (git_ref and value == .missing)
        try target.normal(allocator, legacy_id)
    else
        try value.finish(allocator);
    return .{ .name = name, .value = resolved };
}

fn bookmark(
    allocator: Allocator,
    bytes: []const u8,
    local: *wire.Map(model.RefTarget),
    remote: *wire.Map(RemoteBuilder),
) wire.Error!void {
    var name: []const u8 = "";
    var value: target.Target = .missing;
    var tracking: std.ArrayList(model.Entry(model.RemoteRef)) = .empty;
    var input: wire.Decoder = .{ .bytes = bytes };
    while (try input.next()) |field| {
        switch (field.tag) {
            1 => name = try wire.text(field),
            2 => try value.merge(allocator, try wire.bytes(field)),
            3 => try wire.append(model.Entry(model.RemoteRef), allocator, &tracking, try legacyRemote(allocator, try wire.bytes(field))),
            else => {},
        }
    }
    const local_target = try value.finish(allocator);
    for (tracking.items) |entry| {
        const tracked = try remote.getOrPut(allocator, entry.name, .{});
        try tracked.bookmarks.put(allocator, name, entry.value);
    }
    if (!local_target.isAbsent()) try local.put(allocator, name, local_target);
}

fn legacyRemote(allocator: Allocator, bytes: []const u8) wire.Error!model.Entry(model.RemoteRef) {
    var name: []const u8 = "";
    var value: target.Target = .missing;
    var state: i32 = 0;
    var input: wire.Decoder = .{ .bytes = bytes };
    while (try input.next()) |field| {
        switch (field.tag) {
            1 => name = try wire.text(field),
            2 => try value.merge(allocator, try wire.bytes(field)),
            3 => state = try wire.signed32(field),
            else => {},
        }
    }
    return .{ .name = name, .value = .{
        .target = try value.finish(allocator),
        .state = try target.remoteState(state),
    } };
}

fn remoteView(allocator: Allocator, bytes: []const u8) wire.Error!model.Entry(RemoteBuilder) {
    var entry: model.Entry(RemoteBuilder) = .{ .name = "", .value = .{} };
    var input: wire.Decoder = .{ .bytes = bytes };
    while (try input.next()) |field| {
        switch (field.tag) {
            1 => entry.name = try wire.text(field),
            2, 3 => {
                const item = try remoteRef(allocator, try wire.bytes(field));
                const refs = if (field.tag == 2) &entry.value.bookmarks else &entry.value.tags;
                try refs.put(allocator, item.name, item.value);
            },
            else => {},
        }
    }
    return entry;
}

fn remoteRef(allocator: Allocator, bytes: []const u8) wire.Error!model.Entry(model.RemoteRef) {
    var name: []const u8 = "";
    var terms: std.ArrayList(?[]const u8) = .empty;
    var state: i32 = 0;
    var input: wire.Decoder = .{ .bytes = bytes };
    while (try input.next()) |field| {
        switch (field.tag) {
            1 => name = try wire.text(field),
            2 => try wire.append(?[]const u8, allocator, &terms, try target.term(try wire.bytes(field))),
            3 => state = try wire.signed32(field),
            else => {},
        }
    }
    if (terms.items.len % 2 == 0) return error.EvenNumberOfRefTargetTerms;
    return .{ .name = name, .value = .{
        .target = .{ .terms = terms.items },
        .state = try target.remoteState(state),
    } };
}

fn migrateGitTags(allocator: Allocator, remotes: *wire.Map(RemoteBuilder), git_refs: []const model.Entry(model.RefTarget)) wire.Error!void {
    const prefix = "refs/tags/";
    var tags: wire.Map(model.RemoteRef) = .{};
    for (git_refs) |entry| {
        if (!std.mem.startsWith(u8, entry.name, prefix)) continue;
        const name = entry.name[prefix.len..];
        if (name.len == 0) return error.InvalidOpStoreWire;
        try tags.put(allocator, name, .{ .target = entry.value, .state = .tracked });
    }
    if (tags.values.count() != 0) {
        const git = try remotes.getOrPut(allocator, "git", .{});
        if (git.tags.values.count() != 0) return error.InvalidOpStoreWire;
        git.tags = tags;
    }
}

fn sortedRemotes(allocator: Allocator, remotes: *const wire.Map(RemoteBuilder)) std.mem.Allocator.Error![]const model.Entry(model.RemoteView) {
    const entries = try remotes.sorted(allocator);
    const result = try allocator.alloc(model.Entry(model.RemoteView), entries.len);
    for (entries, result) |entry, *item| {
        item.* = .{ .name = entry.name, .value = .{
            .bookmarks = try entry.value.bookmarks.sorted(allocator),
            .tags = try entry.value.tags.sorted(allocator),
        } };
    }
    return result;
}
