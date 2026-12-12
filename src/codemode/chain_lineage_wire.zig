//! Bounded, versioned checkpoints for one native Chain scope.
const std = @import("std");
const bounded = @import("../bounded_json.zig");
const canonical = @import("../canonical.zig");
const json = @import("../rpc/json.zig");
const crypto = @import("../crypto.zig");
const runner = @import("runner.zig");
const guest = @import("guest.zig");
const script_limit = @import("author_script.zig").max_source_bytes;

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
pub const max_safe: u64 = (1 << 53) - 1;
pub const max_checkpoint_bytes = 12 * 1024 * 1024;
pub const max_links = std.math.maxInt(u32) - 1;
pub const max_context_lines = 4096;
pub const max_text_bytes = 1024 * 1024;
pub const Error = Allocator.Error || error{ InvalidJournal, ReplayDivergence, ResourceLimit };

pub const Fuel = struct {
    links: u32 = 32,
    per_link: u32 = 64,
    total: ?u64 = null,

    pub fn tree(fuel: Fuel) Error!u64 {
        if (fuel.links > max_links) return error.InvalidJournal;
        const total = fuel.total orelse @as(u64, fuel.links) * @as(u64, fuel.per_link);
        if (total > max_safe) return error.InvalidJournal;
        return total;
    }
};

pub const Program = struct {
    text: []const u8,
    digest: []const u8,

    pub fn make(arena: Allocator, digester: crypto.Digest, text: []const u8) Error!Program {
        if (text.len > script_limit) return error.ResourceLimit;
        const checked = runner.Script.make(digester, text) catch return error.InvalidJournal;
        return .{ .text = text, .digest = try arena.dupe(u8, &checked.digest) };
    }

    pub fn script(program: Program, digester: crypto.Digest) Error!runner.Script {
        if (program.text.len > script_limit or !hashText(program.digest)) return error.InvalidJournal;
        const checked = runner.Script.make(digester, program.text) catch return error.InvalidJournal;
        if (!same(&checked.digest, program.digest)) return error.ReplayDivergence;
        return checked;
    }
};

pub const Reason = struct { code: guest.ParkCode, message: []const u8 };
pub const Status = enum { active, approval_wait, done, parked };

pub const Counters = struct {
    link: u32,
    ended_links: u32,
    settled_calls: u64,
    open_calls: u32,
};

pub const State = struct {
    version: u8 = 1,
    id: []const u8,
    admission: []const u8,
    goal: []const u8,
    context: []const []const u8,
    fuel: Fuel,
    link: u32 = 0,
    closed_calls: u64 = 0,
    open_calls: u32 = 0,
    authored: ?Program = null,
    // Shape refusals are the feedback of the scriptless bootstrap link.
    // Each refusal corresponds to a settled durable author slot.
    shape: []const []const u8 = &.{},
    status: Status = .active,
    reason: ?Reason = null,
    result: Json = .null,

    pub fn counters(state: State) Counters {
        return .{
            .link = state.link,
            .ended_links = state.link + @as(u32, if (state.status == .done or state.status == .parked) 1 else 0),
            .settled_calls = state.closed_calls + state.open_calls,
            .open_calls = state.open_calls,
        };
    }

    pub fn validate(state: State, digester: crypto.Digest, expected: []const u8) Error!void {
        const total = try state.fuel.tree();
        if (state.version != 1 or !same(state.id, expected) or !rootId(state.id) or !hashText(state.admission) or
            state.link > state.fuel.links or state.closed_calls > total or state.open_calls > state.fuel.per_link or
            state.open_calls > total - state.closed_calls or state.shape.len > state.open_calls)
            return error.InvalidJournal;
        const closed = state.status == .done or state.status == .parked;
        if (state.closed_calls > @as(u64, state.counters().ended_links) * state.fuel.per_link) return error.InvalidJournal;
        if (closed and (state.authored != null or state.open_calls != 0 or state.shape.len != 0)) return error.InvalidJournal;
        if (!closed and state.link != 0 and state.authored == null) return error.InvalidJournal;
        if (state.status != .done and state.result != .null) return error.InvalidJournal;
        if ((state.status == .parked or state.status == .approval_wait) != (state.reason != null)) return error.InvalidJournal;
        if (state.status == .approval_wait and state.reason.?.code != .approval) return error.InvalidJournal;
        if (state.reason) |reason| if (!validText(reason.message, max_text_bytes)) return error.InvalidJournal;
        try validateContext(state.goal, state.context);
        try validateContext("", state.shape);
        if (state.authored) |program| {
            _ = try program.script(digester);
            if (state.shape.len != 0) return error.InvalidJournal;
        }
    }
};

pub fn decode(allocator: Allocator, bytes: []const u8, expected: []const u8, digester: crypto.Digest) Error!std.json.Parsed(State) {
    json.preflight(allocator, bytes, .{
        .max_frame = max_checkpoint_bytes,
        .max_depth = 160,
        .max_tokens = 256 * 1024,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidJournal,
    };
    const value = std.json.parseFromSlice(State, allocator, bytes, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidJournal,
    };
    errdefer value.deinit();
    try value.value.validate(digester, expected);
    return value;
}

pub fn validateContext(goal: []const u8, context: []const []const u8) Error!void {
    if (!validText(goal, max_text_bytes)) return error.InvalidJournal;
    if (context.len > max_context_lines) return error.ResourceLimit;
    var remaining = max_text_bytes - goal.len;
    for (context) |line| {
        if (line.len > remaining) return error.ResourceLimit;
        if (!std.unicode.utf8ValidateSlice(line)) return error.InvalidJournal;
        remaining -= line.len;
    }
}

pub fn canonicalValue(allocator: Allocator, value: Json) Error![]u8 {
    var snapshot = try bounded.admit(allocator, value, .{
        .max_bytes = 2 * 1024 * 1024,
        .max_depth = 128,
        .max_members = 16_384,
        .max_total_members = 64 * 1024,
        .max_nodes = 64 * 1024,
    }, .{});
    defer snapshot.deinit();
    if (snapshot != .ok) return error.InvalidJournal;
    return canonical.serialize(allocator, snapshot.ok.value) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidJournal,
    };
}

pub fn rootId(id: []const u8) bool {
    if (!validText(id, 256) or std.mem.findAny(u8, id, "/\x00") != null) return false;
    const dot = std.mem.findScalar(u8, id, '.') orelse return true;
    return !digits(id[0..dot]) or !digits(id[dot + 1 ..]);
}

fn digits(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text) |character| if (!std.ascii.isDigit(character)) return false;
    return true;
}

pub fn validText(text: []const u8, limit: usize) bool {
    return text.len <= limit and std.unicode.utf8ValidateSlice(text);
}

pub fn hashText(text: []const u8) bool {
    if (text.len != 64) return false;
    for (text) |character| switch (character) {
        '0'...'9', 'a'...'f' => {},
        else => return false,
    };
    return true;
}

pub fn same(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}
