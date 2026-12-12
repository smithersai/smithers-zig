//! Native descriptor and declared-only seed admission for workspace Code Mode.
const std = @import("std");
const authority = @import("../capability.zig");
const crypto = @import("../crypto.zig");
const plans = @import("../plan.zig");
const scheduler = @import("plan_scheduler.zig");
const snapshot = @import("step_boundary_tree_snapshot.zig");
const code = @import("step_boundary_codemode.zig");
const boundary = @import("action_boundary.zig");

const Allocator = std.mem.Allocator;
const JSON = std.json.Value;
const Error = scheduler.Error;
pub const body_tag = "smithers.zig/WorkspaceCodeMode/v1";
const sandbox_tag = "flows/core/Placement/Sandbox";

pub const Selection = struct {
    profile: []const u8,
    script_digest: [64]u8,
    capabilities: code.Capabilities,
};

/// Only the explicit native body identifier opts in. Generic ActionCall,
/// Markdown, and arbitrary placement metadata continue on the existing path.
pub fn select(allocator: Allocator, work: scheduler.Invocation) Error!?Selection {
    const selected = (try admitDeclared(allocator, work.node, work.authority)) orelse return null;
    const measured = work.dispatch.boundary;
    const effects = work.node.effects;
    const removes: []const []const u8 = measured.removes orelse &.{};
    const authored_removes: []const []const u8 = effects.removes orelse &.{};
    if (measured.boundary_mode != .hard or measured.read_set.len != effects.reads.len or measured.write_set.len != effects.writes.len or
        removes.len != authored_removes.len) return error.InvalidBoundary;
    var reads: std.StringHashMapUnmanaged(void) = .empty;
    defer reads.deinit(allocator);
    for (effects.reads) |declared| try reads.put(allocator, declared.path, {});
    for (measured.read_set) |pin| {
        if (!reads.remove(pin.path)) return error.InvalidBoundary;
        if (!same(pin.digest, "absent")) _ = crypto.parseDigest(pin.digest) catch return error.InvalidBoundary;
    }
    for (effects.writes, measured.write_set) |declared, observed| {
        if (observed != .path or !same(declared.path, observed.path)) return error.InvalidBoundary;
    }
    for (authored_removes, removes) |declared, observed| if (!same(declared, observed)) return error.InvalidBoundary;
    return selected;
}

/// Checks the inert compiled node without touching the filesystem. Used at
/// the upstream measurement entry point, before the read service is invoked.
pub fn admitDeclared(allocator: Allocator, step: *const plans.PlanNode, ceiling: ?*const authority.CapabilitySet) Error!?Selection {
    const body = step.material.body;
    if (body != .object or !same(member(body, "_tag") orelse return null, body_tag)) return null;
    if (body.object.count() != 3 or step.kind != .step or step.material.kind != .sealed or step.effects.boundary_mode != .hard)
        return error.InvalidBoundary;
    const stored = member(body, "scriptDigest") orelse return error.InvalidBoundary;
    const script = crypto.parseDigest(stored) catch return error.InvalidBoundary;
    const placement = step.material.placement orelse return error.BoundaryUnavailable;
    if (!same(member(placement, "_tag") orelse return error.BoundaryUnavailable, sandbox_tag) or placement.object.count() != 2)
        return error.BoundaryUnavailable;
    const profile = member(placement, "profile") orelse return error.BoundaryUnavailable;
    if (!validProfile(profile)) return error.BoundaryUnavailable;
    const operations = body.object.get("operations") orelse return error.InvalidBoundary;
    if (operations != .array or operations.array.items.len > code.Capabilities.len) return error.InvalidBoundary;
    var requested: code.Capabilities = .empty;
    for (operations.array.items) |operation| {
        if (operation != .string) return error.InvalidBoundary;
        const kind = std.meta.stringToEnum(code.Operation, operation.string) orelse return error.InvalidBoundary;
        if (requested.contains(kind)) return error.InvalidBoundary;
        requested.insert(kind);
    }
    try checkFiles(allocator, step, ceiling orelse return error.CapabilityOutsideGrant, requested);
    return .{ .profile = profile, .script_digest = script, .capabilities = requested };
}

fn checkFiles(allocator: Allocator, step: *const plans.PlanNode, grant: *const authority.CapabilitySet, requested: code.Capabilities) Error!void {
    const effects = step.effects;
    const removes: []const []const u8 = effects.removes orelse &.{};
    if (effects.reads.len > 4096 or effects.writes.len > 4096 or removes.len > 4096)
        return error.InvalidBoundary;
    if (effects.reads.len == 0 and effects.writes.len == 0 and removes.len == 0) return error.InvalidBoundary;
    if ((effects.writes.len != 0 and !requested.contains(.write)) or
        (removes.len != 0 and !requested.contains(.remove))) return error.InvalidBoundary;

    const declaration_text = step.material.capabilities;
    if (declaration_text.len > 4096) return error.InvalidBoundary;
    const declared = try allocator.alloc(authority.CapabilityPattern, declaration_text.len);
    defer allocator.free(declared);
    for (declared, declaration_text) |*pattern, text| {
        pattern.* = authority.parsePattern(text) catch return error.CapabilityOutsideGrant;
        switch (pattern.action) {
            .@"fs:read", .@"fs:write", .@"fs:*" => {},
            else => return error.CapabilityOutsideGrant,
        }
        if (!grant.allowsPattern(pattern.*)) return error.CapabilityOutsideGrant;
    }

    var reads: std.StringHashMapUnmanaged(void) = .empty;
    defer reads.deinit(allocator);
    for (effects.reads) |read| {
        if (read != .path or !snapshot.validName(read.path)) return error.InvalidBoundary;
        if ((try reads.getOrPut(allocator, read.path)).found_existing) return error.InvalidBoundary;
        try exactGrant(grant, declared, .@"fs:read", read.path);
    }
    var outputs: std.StringHashMapUnmanaged(void) = .empty;
    defer outputs.deinit(allocator);
    for (effects.writes) |write| {
        if (write != .path or !snapshot.validName(write.path)) return error.InvalidBoundary;
        if ((try outputs.getOrPut(allocator, write.path)).found_existing) return error.InvalidBoundary;
        try exactGrant(grant, declared, .@"fs:write", write.path);
    }
    for (removes) |path| {
        if (!snapshot.validName(path) or !reads.contains(path)) return error.InvalidBoundary;
        if ((try outputs.getOrPut(allocator, path)).found_existing) return error.InvalidBoundary;
        try exactGrant(grant, declared, .@"fs:write", path);
    }
}

fn exactGrant(grant: *const authority.CapabilitySet, declared: []const authority.CapabilityPattern, action: authority.Action, path: []const u8) Error!void {
    const request = authority.Capability.init(action, path) catch return error.CapabilityOutsideGrant;
    if (!grant.allows(request)) return error.CapabilityOutsideGrant;
    for (declared) |pattern| if (authority.matches(pattern, request)) return;
    return error.CapabilityOutsideGrant;
}

fn validProfile(profile: []const u8) bool {
    if (profile.len == 0 or profile.len > 128) return false;
    for (profile) |byte| {
        if (!std.ascii.isAlphanumeric(byte) and byte != '_' and byte != '-' and byte != '.' and byte != '/') return false;
    }
    return true;
}

/// Privileged seed bytes and names are admitted before the guest can run any
/// operation. A removal can include a preimage only if it was also granted as
/// a read; blind destination output bytes never enter this tree.
pub fn checkSeed(allocator: Allocator, seed: snapshot.Snapshot, descriptor: boundary.Descriptor) Error!void {
    if (seed.phase != .before or seed.entries.len > 4096) return error.InvalidBoundary;
    var reads: std.StringHashMapUnmanaged(?[32]u8) = .empty;
    defer reads.deinit(allocator);
    var directories: std.StringHashMapUnmanaged(void) = .empty;
    defer directories.deinit(allocator);
    for (descriptor.reads) |read| {
        const slot = try reads.getOrPut(allocator, read.path);
        if (slot.found_existing) return error.InvalidBoundary;
        slot.value_ptr.* = if (same(read.digest, "absent")) null else try parseBytes(read.digest);
        try parents(allocator, &directories, read.path);
    }
    for (descriptor.writes) |write| {
        if (write != .path) return error.InvalidBoundary;
        try parents(allocator, &directories, write.path);
    }
    for (descriptor.removes) |path| {
        if (!reads.contains(path)) return error.InvalidBoundary;
    }
    for (seed.entries) |entry| switch (entry.node) {
        .file => |file| {
            const read = reads.fetchRemove(entry.path) orelse return error.BoundaryUnavailable;
            const expected = read.value orelse return error.BoundaryUnavailable;
            if (!same(&expected, &file.digest)) return error.BoundaryUnavailable;
        },
        .directory => if (!directories.contains(entry.path) or reads.contains(entry.path))
            return error.BoundaryUnavailable,
    };
    var values = reads.valueIterator();
    while (values.next()) |expected| if (expected.* != null) return error.BoundaryUnavailable;
}

fn parseBytes(value: []const u8) Error![32]u8 {
    const stamped = crypto.parseDigest(value) catch return error.InvalidBoundary;
    var bytes: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(&bytes, &stamped) catch return error.InvalidBoundary;
    return bytes;
}

fn parents(allocator: Allocator, names: *std.StringHashMapUnmanaged(void), path: []const u8) Error!void {
    var name = path;
    while (std.fs.path.dirnamePosix(name)) |parent| {
        try names.put(allocator, parent, {});
        name = parent;
    }
}

fn member(value: JSON, field: []const u8) ?[]const u8 {
    if (value != .object) return null;
    const item = value.object.get(field) orelse return null;
    return if (item == .string) item.string else null;
}

fn same(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}
