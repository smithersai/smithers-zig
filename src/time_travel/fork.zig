//! Branches a run at one of its frames into a child with its own workspace.
const std = @import("std");
const cache = @import("../step_cache.zig");
const journal = @import("../journal.zig");
const travel = @import("../time_travel.zig");
const boundary = @import("effect_boundary.zig");
const compensation = @import("compensation.zig");
const history_store = @import("history_store.zig");
const pages = @import("journal_pages.zig");
const run_port = @import("runs.zig");
const services_port = @import("services.zig");

const Allocator = std.mem.Allocator;
const Error = travel.TimeTravelError;
const Operation = travel.Operation;
const Position = travel.Position;
const Services = services_port.Services;

pub const default_workspace_root = ".flows/forks";
/// A reservation this old belongs to a fork that will never commit.
pub const intent_stale_after_ms = 5 * std.time.ms_per_min;

pub const Step = enum {
    provision_workspace,
    commit_fork,

    pub fn name(step: Step) []const u8 {
        return switch (step) {
            .provision_workspace => "provision-workspace",
            .commit_fork => "commit-fork",
        };
    }
};
pub const Hook = services_port.Hook(Step);

/// Names the payload and spawned children the new run opens with.
pub const Rebind = struct {
    context: ?*anyopaque,
    bind_fn: *const fn (?*anyopaque, *Operation, journal.RunId) Error!history_store.Rebinding,
};

pub const Options = struct {
    parent: Position,
    workspace_root: []const u8 = default_workspace_root,
    override: ?history_store.StepOverride = null,
    rebind: ?Rebind = null,
    page_size: usize = travel.default_page_size,
    max_entries: usize = travel.default_max_history_entries,
    /// Anchors the parent's frames before the fork looks one up.
    refresh_anchors: bool = true,
    hook: ?Hook = null,
};

pub const Result = struct {
    run_id: journal.RunId,
    edge: travel.LineageEdge,
    workspace_name: []const u8,
    /// What the child may repeat, because a fork never reverts anything.
    warnings: []const []const u8,
};

const name_prefix = "smithers-fork-";
const max_name_units = 64;
/// A name holds the prefix, the readable part, and a separated hash.
pub const max_workspace_name = name_prefix.len + max_name_units + "-ffffffff".len;

/// The readable part drops characters and length, so a hash of the whole ID
/// keeps two children from sharing one lane. The ID must be valid WTF-8.
pub fn workspaceName(allocator: Allocator, child_run_id: []const u8) Allocator.Error![]u8 {
    var readable: [max_name_units]u8 = undefined;
    var length: usize = 0;
    var hash: u32 = 0x811c9dc5;
    var view = std.unicode.Wtf8View.initUnchecked(child_run_id).iterator();
    while (view.nextCodepoint()) |codepoint| {
        // A name counts UTF-16 units, so an astral character takes two.
        const units: [2]u16 = if (codepoint < 0x10000)
            .{ @intCast(codepoint), 0 }
        else
            .{ @intCast(0xd800 + ((codepoint - 0x10000) >> 10)), @intCast(0xdc00 + ((codepoint - 0x10000) & 0x3ff)) };
        for (units[0..if (codepoint < 0x10000) 1 else 2]) |unit| {
            hash = (hash ^ unit) *% 0x01000193;
            if (length == readable.len) continue;
            readable[length] = if (unit < 0x80 and named(@intCast(unit))) @intCast(unit) else '-';
            length += 1;
        }
    }
    return std.fmt.allocPrint(allocator, name_prefix ++ "{s}-{x:0>8}", .{ readable[0..length], hash });
}

fn named(byte: u8) bool {
    return std.ascii.isAlphanumeric(byte) or byte == '.' or byte == '_' or byte == '-';
}

/// The caller owns the lane of a returned fork unless it retained it.
pub fn fork(op: *Operation, services: Services, options: Options) Error!Result {
    const parent = options.parent;
    const store = services.store;
    try refuseLive(op, services.runs, parent.run_id);
    if (!try services.history.addresses(op, parent)) return history_store.forkFrameMessage(op, parent);
    if (options.refresh_anchors) _ = try travel.snapshot_projector.project(op, services.history, store, parent.run_id, .{
        .up_to = parent.frame.seq,
        .max_entries = options.max_entries,
    });
    const snapshot = try store.snapshotAt(op, parent);
    const suffix = try pages.readSuffix(op, services.history, "fork", .{
        .position = parent,
        .page_size = options.page_size,
        .max_entries = options.max_entries,
        .failure = try op.text("could not read fork suffix for {s}", .{parent.run_id}),
    });
    if (options.override) |override| try admitOverride(op, services, parent, override, options.rebind != null);
    const effects = try boundary.fromEntries(op, suffix.boundary);
    const plan = try compensation.assess(op, services.cache, services.registry, effects, .{
        .change_id = if (snapshot) |pointer| pointer.change_id else null,
    });

    const child = try store.nextForkId(op, parent);
    const name = try workspaceName(op.arena, child);
    const warnings = try disclose(op, plan.assessments, if (snapshot == null) .{ .frame = parent.frame, .workspace = name } else null);
    const rebinding = if (options.rebind) |rebind| try rebind.bind_fn(rebind.context, op, child) else null;
    try Hook.run(options.hook, op, "fork", .provision_workspace);
    try store.renewForkIntent(op, child);
    const path = try op.text("{s}/{s}", .{ options.workspace_root, name });
    const workspace = services.workspace;
    workspace.vtable.add(workspace.context, op.io, .{
        .name = name,
        .path = path,
        .revision = if (snapshot) |pointer| pointer.change_id else null,
    }) catch |err| return op.wrap(err, error.Unknown, "could not add fork workspace", .{});

    errdefer discardLane(op.io, workspace, name, path);
    try Hook.run(options.hook, op, "fork", .commit_fork);
    const caller = op.io.swapCancelProtection(.blocked);
    defer _ = op.io.swapCancelProtection(caller);
    const record = try store.createFork(op, .{
        .parent = parent,
        .child_run_id = child,
        .override = options.override,
        .rebinding = rebinding,
    });
    return .{ .run_id = record.run_id, .edge = record.edge, .workspace_name = name, .warnings = warnings };
}

/// A live ancestor can still append to history that the child inherits.
fn refuseLive(op: *Operation, runs: run_port.Runs, parent_run_id: []const u8) Error!void {
    const parent = try runs.find(op, parent_run_id, "read parent") orelse return op.refuse(error.Unknown, "could not read parent", .{});
    if (run_port.live(parent)) return op.refuse(error.LiveParent, "parent run {s} is live", .{parent_run_id});
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    try seen.put(op.arena, parent_run_id, {});
    var next = parent.parent_run_id;
    while (next) |ancestor_id| {
        if ((try seen.getOrPut(op.arena, ancestor_id)).found_existing) return;
        const ancestor = try runs.find(op, ancestor_id, try op.text("read ancestor {s}", .{ancestor_id})) orelse
            return op.refuse(error.NotFound, "parent {s} was not found", .{ancestor_id});
        if (run_port.live(ancestor)) return op.refuse(error.LiveParent, "ancestor run {s} is live", .{ancestor_id});
        next = ancestor.parent_run_id;
    }
}

/// An override replaces a recorded result, so the step must have run by the
/// frame. A step in the shared cache would replay from there instead.
fn admitOverride(op: *Operation, services: Services, parent: Position, override: history_store.StepOverride, carries_children: bool) Error!void {
    const attempts = try services.store.attemptsAt(op, parent);
    const digest = override.step_key_digest;
    const admitted = for (attempts) |attempt| {
        if (std.mem.eql(u8, attempt.step_key_digest, digest)) break true;
    } else carries_children;
    if (!admitted) return op.refuse(error.NotFound, "step {s} was not admitted at {s}@{d}", .{ digest, parent.frame.lineage_id, parent.frame.seq });
    var cached: ?cache.OwnedEntry = services.cache.get_fn(services.cache.context, op.arena, op.io, digest, .{}) catch |err|
        return op.wrap(err, error.Unknown, "could not read the step cache", .{});
    if (cached) |*entry| {
        entry.deinit();
        return op.refuse(error.Invalid, "step {s} replays from the shared step cache, so a fork cannot edit its result", .{digest});
    }
}

const Unanchored = struct { frame: travel.Frame, workspace: []const u8 };

fn disclose(op: *Operation, assessments: []const compensation.Assessment, unanchored: ?Unanchored) Error![]const []const u8 {
    var warnings: std.ArrayList([]const u8) = .empty;
    try warnings.ensureTotalCapacityPrecise(op.arena, assessments.len + @intFromBool(unanchored != null));
    for (assessments) |assessment| {
        const effect = assessment.effect;
        warnings.appendAssumeCapacity(if (assessment.classification == .warning)
            try op.text("{s} ({s}): {s}", .{ effect.kind, effect.id, assessment.residue })
        else
            try op.text(
                "{s} ({s}) was classified {t} for rewind; on a fork it is never reverted and may execute again on the child. {s}",
                .{ effect.kind, effect.id, assessment.classification, assessment.residue },
            ));
    }
    if (unanchored) |missing| warnings.appendAssumeCapacity(try op.text(
        "Frame {s}@{d} has no recorded jj pointer; the fork workspace {s} starts from the lane default rather than the frame.",
        .{ missing.frame.lineage_id, missing.frame.seq, missing.workspace },
    ));
    return warnings.items;
}

/// Removes the lane of a fork that never committed. The reservation survives,
/// so a sweep retries whatever fails here.
fn discardLane(io: std.Io, workspace: travel.Workspace, name: []const u8, path: []const u8) void {
    const caller = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(caller);
    forgetLane(io, workspace, name);
    const discard = workspace.vtable.discard orelse
        return std.log.warn("time travel left the directory of a refused fork at {s}", .{path});
    discard(workspace.context, io, path) catch |err| std.log.warn("time travel could not remove a refused fork directory: {t}", .{err});
}

pub fn forgetLane(io: std.Io, workspace: travel.Workspace, name: []const u8) void {
    workspace.vtable.forget(workspace.context, io, name) catch |err|
        std.log.warn("time travel could not forget the fork workspace {s}: {t}", .{ name, err });
}
