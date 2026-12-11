//! Wire format and integrity checks for a persisted plan and its history.
const std = @import("std");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");
const keys = @import("../keys.zig");
const plan = @import("../plan.zig");
const model = @import("model.zig");

const Allocator = std.mem.Allocator;
const Error = model.PlanStoreError;
pub const Seal = [64]u8;

pub const Frame = struct {
    generation: u32,
    through_nodes: usize,
    digest: [69]u8,
    seal: Seal,
};

pub const Terminal = struct {
    decision: model.Decision,
    receipt: model.ApprovalReceipt,
    seal: Seal,
};

pub const Wire = struct {
    version: u8 = 1,
    created_at_ms: u64,
    build: ?model.BuildIdentity,
    plan_json: []const u8,
    frames: []const Frame,
    terminal: ?Terminal,
};

pub fn storageId(allocator: Allocator, digest: crypto.Digest, plan_id: []const u8) Error![]u8 {
    if (!std.unicode.utf8ValidateSlice(plan_id)) return error.Constraint;
    const id = try std.fmt.allocPrint(allocator, "smithers/plan-store/v1\x00{s}", .{plan_id});
    defer allocator.free(id);
    const hash = digest.digest(id) catch return error.PersistenceFailed;
    return std.fmt.allocPrint(allocator, "plans/v1/{s}", .{&hash});
}

pub fn encodePlan(allocator: Allocator, value: plan.Plan, invalid: Error) Error![]u8 {
    return value.encode(allocator) catch |err| return formatError(err, invalid);
}

pub fn readWire(arena: Allocator, bytes: []const u8) Error!Wire {
    return std.json.parseFromSliceLeaky(Wire, arena, bytes, .{}) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.DecodeFailed,
    };
}

pub fn headerSeal(arena: Allocator, digest: crypto.Digest, value: plan.Plan, wire: Wire) Error!Seal {
    const info = .{
        .domain = "smithers.plan-store.header.v1",
        .plan_id = value.plan_id,
        .flow = value.flow,
        .base_digest = value.base_digest.text(),
        .created_at_ms = wire.created_at_ms,
        .build = wire.build,
    };
    const bytes = try std.json.Stringify.valueAlloc(arena, info, .{});
    defer arena.free(bytes);
    return digest.digest(bytes) catch return error.PersistenceFailed;
}

pub fn nodeValues(arena: Allocator, bytes: []const u8) Error![]std.json.Value {
    const value = std.json.parseFromSliceLeaky(std.json.Value, arena, bytes, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.DecodeFailed,
    };
    if (value != .object) return error.DecodeFailed;
    const nodes = value.object.get("nodes") orelse return error.DecodeFailed;
    if (nodes != .array) return error.DecodeFailed;
    return nodes.array.items;
}

pub fn makeFrame(
    arena: Allocator,
    digest: crypto.Digest,
    value: plan.Plan,
    wire: Wire,
    start: usize,
) Error!Frame {
    const nodes = try nodeValues(arena, wire.plan_json);
    if (nodes.len != value.nodes.len or start > nodes.len) return error.DecodeFailed;
    const previous = if (wire.frames.len == 0)
        try headerSeal(arena, digest, value, wire)
    else
        wire.frames[wire.frames.len - 1].seal;
    var frame: Frame = .{
        .generation = value.generation,
        .through_nodes = nodes.len,
        .digest = value.digest.text(),
        .seal = undefined,
    };
    frame.seal = try frameSeal(arena, digest, previous, frame, nodes[start..]);
    return frame;
}

pub fn frameSeal(
    arena: Allocator,
    digest: crypto.Digest,
    previous: Seal,
    frame: Frame,
    nodes: []std.json.Value,
) Error!Seal {
    var bytes: std.Io.Writer.Allocating = .init(arena);
    defer bytes.deinit();
    bytes.writer.print("smithers.plan-store.frame.v1:{s}:{d}:{d}:{s}:", .{
        &previous, frame.generation, frame.through_nodes, &frame.digest,
    }) catch return error.OutOfMemory;
    // This borrowed view is only read by the encoder. The parsed plan arena owns the nodes.
    var view: std.json.Array = .init(arena);
    view.items = nodes;
    const subset: std.json.Value = .{ .array = view };
    canonical.write(arena, &bytes.writer, subset) catch |err| return formatError(err, error.DecodeFailed);
    return digest.digest(bytes.written()) catch return error.PersistenceFailed;
}

pub fn terminalSeal(
    arena: Allocator,
    digest: crypto.Digest,
    seed: Seal,
    decision: model.Decision,
    receipt: model.ApprovalReceipt,
) Error!Seal {
    const evidence = try std.json.Stringify.valueAlloc(arena, .{
        .domain = "smithers.plan-store.decision.v1",
        .plan = seed,
        .decision = decision,
        .receipt = receipt,
    }, .{});
    defer arena.free(evidence);
    return digest.digest(evidence) catch return error.PersistenceFailed;
}

pub fn inspect(arena: Allocator, allocator: Allocator, digest: crypto.Digest, id: []const u8, wire: Wire) Error!plan.Plan {
    if (wire.version != 1 or wire.created_at_ms > model.max_timestamp or wire.frames.len == 0 or
        wire.frames.len > model.max_nodes + 1) return error.DecodeFailed;
    if (wire.build) |build| _ = model.BuildIdentity.parse(&build.source_revision, &build.execution_digest) catch {
        return error.DecodeFailed;
    };
    var value = plan.decode(allocator, digest, wire.plan_json) catch |err| return model.fromPlan(err, error.DecodeFailed);
    errdefer value.deinit();
    if (!std.mem.eql(u8, id, value.plan_id) or value.generation != wire.frames.len - 1) return error.DecodeFailed;
    const seed = try headerSeal(arena, digest, value, wire);
    try verifyFrames(arena, digest, seed, wire, value);
    if (wire.terminal) |terminal| try verifyDecision(arena, digest, seed, terminal);
    return value;
}

fn verifyFrames(arena: Allocator, digest: crypto.Digest, seed: Seal, wire: Wire, value: plan.Plan) Error!void {
    const nodes = try nodeValues(arena, wire.plan_json);
    if (nodes.len != value.nodes.len) return error.DecodeFailed;
    var prior = seed;
    var ordinal: usize = 0;
    for (wire.frames, 0..) |frame, generation| {
        if (frame.generation != generation or frame.through_nodes > nodes.len or frame.through_nodes < ordinal or
            (generation != 0 and frame.through_nodes == ordinal)) return error.DecodeFailed;
        _ = keys.StoredKey.parse(&frame.digest) catch return error.DecodeFailed;
        if (generation == 0 and !std.mem.eql(u8, &frame.digest, &value.base_digest.text())) return error.DecodeFailed;
        for (value.nodes[ordinal..frame.through_nodes]) |node| {
            if (node.generation != generation) return error.DecodeFailed;
        }
        const seal = try frameSeal(arena, digest, prior, frame, nodes[ordinal..frame.through_nodes]);
        if (!std.mem.eql(u8, &seal, &frame.seal)) return error.DecodeFailed;
        prior = seal;
        ordinal = frame.through_nodes;
    }
    const last = wire.frames[wire.frames.len - 1];
    if (ordinal != nodes.len or !std.mem.eql(u8, &last.digest, &value.digest.text())) return error.DecodeFailed;
}

fn verifyDecision(arena: Allocator, digest: crypto.Digest, seed: Seal, terminal: Terminal) Error!void {
    const receipt = terminal.receipt;
    if (terminal.decision == .pending or (terminal.decision == .approved) != (receipt.scope != null) or
        receipt.decided_at_ms > model.max_timestamp or !model.validIdentity(receipt.principal.id) or
        !model.validIdentity(receipt.principal.kind) or std.mem.eql(u8, receipt.principal.kind, "agent"))
    {
        return error.DecodeFailed;
    }
    const expected = try terminalSeal(arena, digest, seed, terminal.decision, receipt);
    if (!std.mem.eql(u8, &terminal.seal, &expected)) return error.DecodeFailed;
}

fn formatError(err: canonical.CanonicalError, invalid: Error) Error {
    return switch (err) {
        error.OutOfMemory, error.WriteFailed => error.OutOfMemory,
        else => invalid,
    };
}
