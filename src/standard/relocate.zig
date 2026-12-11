//! The closed set of standard tools whose inputs can name a checkpoint.
const std = @import("std");
const checkpoints = @import("checkpoints.zig");
const paths = @import("paths.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;

pub const Refusal = union(enum) {
    unsupported_flow,
    absolute_path: []const u8,
    outside_tree: []const u8,
};

pub const Relocation = union(enum) {
    relocated: Rewritten,
    refused: Refusal,

    pub fn deinit(relocation: *Relocation, allocator: Allocator) void {
        if (relocation.* == .relocated) {
            var rewritten = &relocation.relocated;
            allocator.free(rewritten.path);
            rewritten.input.object.deinit(allocator);
        }
        relocation.* = undefined;
    }
};

pub const Rewritten = struct {
    /// The new outer object and replacement path are owned. All other JSON
    /// data borrows the input, which must outlive this value.
    input: Json,
    path: []const u8,
};

const Rule = enum {
    cwd,
    path,
    root,

    fn find(flow: []const u8) ?Rule {
        const rules = std.StaticStringMap(Rule).initComptime(.{
            .{ "bash", .cwd },
            .{ "read", .path },
            .{ "ls", .path },
            .{ "grep", .root },
            .{ "glob", .root },
        });
        return rules.get(flow);
    }
};

const Ready = struct {
    rule: Rule,
    object: std.json.ObjectMap,
    path: []const u8,
};

const Prepared = union(enum) { ready: Ready, refused: Refusal };

fn prepare(flow: []const u8, input: Json) Prepared {
    const rule = Rule.find(flow) orelse return .{ .refused = .unsupported_flow };
    const record: std.json.ObjectMap = if (input == .object) input.object else .empty;
    const ready: Ready = .{ .rule = rule, .object = record, .path = "" };
    if (rule == .cwd) return .{ .ready = ready };
    const declared = record.get(@tagName(rule)) orelse return .{ .ready = ready };
    if (declared != .string) return .{ .refused = .unsupported_flow };
    const path = declared.string;
    if (std.mem.startsWith(u8, path, "/")) return .{ .refused = .{ .absolute_path = path } };
    if (!paths.contained(path)) return .{ .refused = .{ .outside_tree = path } };
    return .{ .ready = .{ .rule = rule, .object = record, .path = path } };
}

/// Validate flow and reader path before spending a checkout lease.
pub fn precheck(flow: []const u8, input: Json) ?Refusal {
    return switch (prepare(flow, input)) {
        .refused => |failure| failure,
        .ready => null,
    };
}

pub fn relocate(
    allocator: Allocator,
    flow: []const u8,
    input: Json,
    lease: checkpoints.Materialized,
) (Allocator.Error || error{InvalidInput})!Relocation {
    const ready = switch (prepare(flow, input)) {
        .refused => |failure| return .{ .refused = failure },
        .ready => |valid| valid,
    };
    const root = paths.trimRoot(lease.root);
    const guest_root = paths.trimRoot(lease.guest_root);
    const relative = try checkoutSuffix(root, lease.host);
    _ = try checkoutSuffix(guest_root, lease.guest);

    const path = if (ready.rule == .cwd) blk: {
        if (firstLiveReference(ready.object, lease)) |live| return .{ .refused = .{ .outside_tree = live } };
        const in_container = optionalString(ready.object.get("container")).len > 0;
        const cwd = optionalString(ready.object.get("cwd"));
        const kept = within(if (in_container) guest_root else root, cwd) orelse "";
        const normalized = try paths.normalize(allocator, kept);
        defer allocator.free(normalized);
        break :blk try paths.join(allocator, if (in_container) lease.guest else lease.host, normalized);
    } else blk: {
        const normalized = try paths.normalize(allocator, ready.path);
        defer allocator.free(normalized);
        break :blk try paths.join(allocator, relative, normalized);
    };
    errdefer allocator.free(path);

    var object = try ready.object.clone(allocator);
    errdefer object.deinit(allocator);
    try object.put(allocator, @tagName(ready.rule), .{ .string = path });
    return .{ .relocated = .{ .input = .{ .object = object }, .path = path } };
}

fn optionalString(value: ?Json) []const u8 {
    const present = value orelse return "";
    return if (present == .string) present.string else "";
}

fn within(root: []const u8, declared: []const u8) ?[]const u8 {
    const path = if (std.mem.startsWith(u8, declared, "/"))
        paths.suffix(root, declared) orelse return null
    else
        declared;
    return if (paths.contained(path)) path else null;
}

fn checkoutSuffix(root: []const u8, checkout: []const u8) error{InvalidInput}![]const u8 {
    if (!paths.validRoot(root) or !paths.validRoot(checkout)) return error.InvalidInput;
    const relative = within(root, checkout) orelse return error.InvalidInput;
    if (relative.len == 0) return error.InvalidInput;
    return relative;
}

fn pathCharacter(byte: u8) bool {
    return std.ascii.isAlphanumeric(byte) or std.mem.findScalar(u8, "_.~+@%/-", byte) != null;
}

/// Scans explicit command text for lexical workspace references. The Bash
/// process policy owns enforcement for paths produced at execution time.
fn namesLiveTree(text: []const u8, root: []const u8, checkout: []const u8) ?[]const u8 {
    var start: usize = 0;
    while (std.mem.findPos(u8, text, start, root)) |at| {
        start = at + 1;
        if (at > 0 and pathCharacter(text[at - 1])) continue;
        var end = at + root.len;
        if (!std.mem.endsWith(u8, root, "/") and end < text.len and text[end] != '/' and pathCharacter(text[end])) {
            continue;
        }
        while (end < text.len and pathCharacter(text[end])) : (end += 1) {}
        const path = text[at..end];
        if (within(checkout, path) == null) return path;
    }
    return null;
}

fn checkText(text: []const u8, lease: checkpoints.Materialized) ?[]const u8 {
    return namesLiveTree(text, paths.trimRoot(lease.guest_root), paths.trimRoot(lease.guest)) orelse
        namesLiveTree(text, paths.trimRoot(lease.root), paths.trimRoot(lease.host));
}

fn firstLiveReference(record: std.json.ObjectMap, lease: checkpoints.Materialized) ?[]const u8 {
    for ([_][]const u8{ "command", "script", "args", "env" }) |field| {
        const value = record.get(field) orelse continue;
        switch (value) {
            .string => |text| if (checkText(text, lease)) |live| return live,
            .array => |array| for (array.items) |item| {
                if (item == .string) if (checkText(item.string, lease)) |live| return live;
            },
            .object => |object| for (object.values()) |item| {
                if (item == .string) if (checkText(item.string, lease)) |live| return live;
            },
            else => {},
        }
    }
    return null;
}
