//! Guarded replay of explicit regular-file StepBoundary postimages.
const std = @import("std");
const artifacts = @import("../artifacts.zig");
const object = @import("../jj_wasm/simple/object.zig");
const checkout_plan = @import("../jj_wasm/simple/checkout_plan.zig");
const checkout = @import("../jj_wasm/simple/checkout_apply.zig");
const directory = @import("../jj_wasm/simple/directory.zig");
const plan = @import("plan_boundary_executor.zig");
const native = @import("step_boundary_native.zig");
const evidence = @import("step_cache_replay_evidence.zig");
const cache = @import("step_cache_replay.zig");
const fs = @import("step_boundary_native_fs.zig");
const files = @import("step_boundary_native_replay_fs.zig");
const wire = @import("step_boundary_native_wire.zig");
const provenance = @import("provenance.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const Failure = Allocator.Error || Io.Cancelable;
const Error = files.Error || native.Error || artifacts.ArtifactStoreError;
const codec = std.base64.standard;
const ReceiptSize = 35;

pub const Policy = enum { strict, missing_only };

pub const Request = struct {
    /// A host-assigned stable identity of the consuming dispatch and its
    /// generation. Reuse it after interruption of that dispatch.
    ticket: []const u8,
    declaration: evidence.Descriptor,
    approved: evidence.Approved,
    policy: Policy,
};

/// The caller holds the authority and serializes workspace mutation from
/// before the first check until the replay finishes. Stage storage is private,
/// on the same mount, and outside the workspace's visible build inputs.
pub const Authority = struct {
    context: ?*anyopaque,
    check: *const fn (?*anyopaque, Io, Dir, Dir, Request) (Io.Cancelable || error{UnsupportedBoundary})!void,
};

pub const Receipt = struct {
    applied: usize = 0,
    already_applied: usize = 0,
    preserved: usize = 0,
};

pub const Result = struct {
    checked: Receipt,
    verdict: union(enum) {
        restored,
        conflict: struct { path: []const u8, reason: enum { preimage_changed, recovery_required } },
        unavailable,
        missing_artifact: cache.Artifact,
        corrupt: cache.Corruption,
    },
};

pub const Replay = struct {
    capture: *const native.Native,
    staging: Dir,
    authority: Authority,
    /// Stable ticket for the cache host binding. The same-run scheduler
    /// callback derives its own from the fenced invocation.
    cache_ticket: []const u8,
    checkout_openers: directory.Openers = .{},
    atomic_rename: checkout.Rename = .{},
    directory_sync: checkout.SyncDirectory = .{},

    pub fn cacheHost(replay: *const Replay) cache.Host {
        return .{ .context = @constCast(replay), .measure = measure, .materialize = materialize };
    }

    pub fn restoreMissing(context: ?*anyopaque, arena: Allocator, io: Io, work: plan.Work, approved: evidence.Approved) @import("plan_scheduler.zig").Error!cache.Materialization {
        const replay = get(context) orelse return .host;
        const input = work.boundary_request;
        const key = input.invocation.key.text();
        const ticket = try std.json.Stringify.valueAlloc(arena, .{
            input.invocation.run, &key, input.invocation.number, input.fence.generation,
        }, .{});
        return adapt(try replay.apply(arena, io, .{
            .ticket = ticket,
            .declaration = input.descriptor,
            .approved = approved,
            .policy = .missing_only,
        }));
    }

    /// Replays the admitted manifest in UTF-16 path order with checked
    /// per-file receipts. Failure preserves a checked prefix for the caller.
    pub fn apply(replay: Replay, allocator: Allocator, io: Io, request: Request) Failure!Result {
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const arena = scratch.allocator();
        var result: Result = .{ .checked = .{}, .verdict = .restored };
        const workspace: files.Files = .{
            .workspace = replay.capture.workspace,
            .stage_root = replay.staging,
            .rename = replay.atomic_rename,
            .sync = replay.directory_sync,
        };
        const root = replay.start(io, request, workspace) catch |err| return refused(result, err, "");
        const outputs = replay.validate(arena, request) catch |err| return refused(result, err, "");
        const manifest_id = request.approved.boundary.object.get("diffIdentity").?.string;
        var remaining = replay.capture.limits.scan_bytes;
        for (outputs) |output| {
            const verdict = replay.applyOne(allocator, io, request, workspace, root, manifest_id, output, &remaining) catch |err| return refused(result, err, output.path);
            switch (verdict) {
                .applied => result.checked.applied += 1,
                .already_applied => result.checked.already_applied += 1,
                .preserved => result.checked.preserved += 1,
                .corrupt => |corrupt| {
                    result.verdict = .{ .corrupt = corrupt };
                    return result;
                },
                .missing_artifact => |missing| {
                    result.verdict = .{ .missing_artifact = missing };
                    return result;
                },
            }
        }
        replay.check(io, request) catch |err| return refused(result, err, "");
        return result;
    }

    fn start(replay: Replay, io: Io, request: Request, workspace: files.Files) Error!fs.Identity {
        if (request.ticket.len == 0 or request.ticket.len > 4096 or !std.unicode.utf8ValidateSlice(request.ticket) or
            std.mem.indexOfScalar(u8, request.ticket, 0) != null) return error.UnsupportedBoundary;
        try replay.check(io, request);
        return workspace.validate(io);
    }

    fn check(replay: Replay, io: Io, request: Request) Error!void {
        return replay.authority.check(replay.authority.context, io, replay.capture.workspace.root, replay.staging, request);
    }

    fn validate(replay: Replay, arena: Allocator, request: Request) Error![]const wire.Output {
        if (request.approved.abstract or request.approved.trees.len != 0 or request.approved.boundary != .object or
            !evidence.validDescriptor(request.declaration, replay.capture.canonical_path)) return error.InvalidManifest;
        for (request.declaration.writes) |entry| if (entry != .path) return error.InvalidManifest;
        const meta = try provenance.object(arena, &.{
            .{ "tier", .{ .string = "sealed" } }, .{ "boundary", request.approved.boundary },
        });
        const admitted = try evidence.admit(arena, request.declaration, replay.capture.canonical_path, meta);
        if (admitted != .approved or admitted.approved.abstract or admitted.approved.trees.len != 0) return error.InvalidManifest;
        const proof = admitted.approved.boundary.object;
        const outputs = try replay.capture.decodeManifest(arena, proof.get("declaredOutputs") orelse return error.InvalidManifest);
        const expected = try wire.diffIdentity(arena, replay.capture.digest, outputs);
        const actual = proof.get("diffIdentity") orelse return error.InvalidManifest;
        if (actual != .string or !std.mem.eql(u8, expected, actual.string)) return error.InvalidManifest;
        var names: std.StringHashMapUnmanaged(void) = .empty;
        defer names.deinit(arena);
        for (outputs) |output| try names.put(arena, output.path, {});
        for (outputs) |output| {
            var path = output.path;
            while (std.fs.path.dirnamePosix(path)) |parent| {
                if (names.contains(parent)) return error.InvalidManifest;
                path = parent;
            }
        }
        return outputs;
    }

    fn applyOne(
        replay: Replay,
        allocator: Allocator,
        io: Io,
        request: Request,
        workspace: files.Files,
        root: fs.Identity,
        manifest: []const u8,
        output: wire.Output,
        remaining: *usize,
    ) Error!FileResult {
        if (request.policy == .missing_only and output.digest == null) return .preserved;
        try replay.check(io, request);
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const arena = scratch.allocator();
        const rt = artifacts.runtime(io, replay.capture.digest);
        const file_limit = @min(replay.capture.limits.file_bytes, object.max_object_bytes);
        const stage_name = try replay.stageName(arena, root, request, manifest, output.path);
        var stage = try workspace.openStage(io, root, &stage_name, false);
        defer if (stage) |dir| dir.close(io);
        const pending = if (stage) |dir| try workspace.pending(io, dir) else false;
        const current = workspace.inspect(arena, io, root, output.path, @min(file_limit, remaining.*)) catch |err| return protectPending(pending, err);
        if (current) |entry| remaining.* -= entry.bytes.len;
        const live_digest = if (current) |entry| rt.hash.hash(entry.bytes) catch |err| return protectPending(pending, err) else null;
        if (!pending) {
            const warm = sameDigest(live_digest, output.digest);
            if (warm) {
                if (stage) |dir| workspace.syncVisible(io, root, output.path, dir) catch return error.RecoveryRequired;
            }
            if (request.policy == .missing_only and current != null) return .preserved;
            if (warm) return .already_applied;
        }
        if (pending and request.policy == .missing_only and current != null and !sameDigest(live_digest, output.digest))
            return error.RecoveryRequired;

        const content = if (output.digest) |desired| content: {
            if (sameDigest(live_digest, output.digest)) break :content current.?.bytes;
            const loaded = replay.load(arena, rt, output, desired, @min(file_limit, remaining.*)) catch |err| return protectPending(pending, err);
            if (pending and loaded != .bytes) return error.RecoveryRequired;
            switch (loaded) {
                .bytes => |bytes| {
                    remaining.* -= bytes.len;
                    break :content bytes;
                },
                .corrupt => |corrupt| return .{ .corrupt = corrupt },
                .missing => return .{ .missing_artifact = .{ .path = output.path, .digest = desired.text() } },
            }
        } else null;
        if (stage == null) stage = (try workspace.openStage(io, root, &stage_name, true)) orelse return error.RecoveryRequired;
        const stage_dir = stage.?;
        const remembered = replay.readIntent(arena, io, stage_dir) catch |err| return protectPending(pending, err);
        const original = if (remembered) |intent| intent else intent: {
            if (pending) return error.RecoveryRequired;
            if (content != null) if (current) |entry| {
                const safe_mode: u32 = if (entry.executable) 0o755 else 0o644;
                if (entry.mode != safe_mode) return error.UnsafePath;
            };
            const intent: Intent = if (current) |entry| .{
                .address = replay.capture.baselines.put(rt, arena, entry.bytes) catch |err| return wire.artifactError(err),
                .executable = entry.executable,
            } else .{};
            const bytes = encodeIntent(intent);
            try workspace.publishIntent(io, stage_dir, &bytes);
            break :intent intent;
        };
        if (request.policy == .missing_only and original.address != null) return error.RecoveryRequired;
        if (!sameDigest(live_digest, output.digest) and !sameDigest(live_digest, original.address))
            return protectPending(pending, error.ConcurrentReplay);
        if (content != null and !sameDigest(live_digest, output.digest)) if (current) |entry| {
            const safe_mode: u32 = if (original.executable) 0o755 else 0o644;
            if (entry.mode != safe_mode) return error.ConcurrentReplay;
        };
        const before = if (original.address) |address| before: {
            const bytes = if (sameDigest(live_digest, original.address)) current.?.bytes else archived: {
                const held = replay.capture.baselines.getAddress(rt, arena, address) catch |err| return protectPending(pending, wire.artifactError(err));
                if (held != .found) return error.RecoveryRequired;
                if (held.found.len > file_limit or held.found.len > remaining.*) return protectPending(pending, error.BoundaryLimit);
                remaining.* -= held.found.len;
                break :archived held.found;
            };
            break :before leaf(bytes, original.executable);
        } else null;
        const operation: checkout_plan.Operation = if (content) |bytes| operation: {
            replay.check(io, request) catch |err| return protectPending(pending, err);
            workspace.ensureParents(io, root, output.path) catch |err| return protectPending(pending, err);
            const after = leaf(bytes, original.executable);
            break :operation if (before) |entry| .{ .replace = .{ .before = entry, .after = after } } else .{ .create = after };
        } else .{ .delete = before orelse return error.RecoveryRequired };
        replay.check(io, request) catch |err| return protectPending(pending, err);
        const outcome = checkout.apply(arena, io, replay.capture.workspace.root, .{
            .path = output.path,
            .posix_path = output.path,
            .operation = operation,
        }, .{
            .staging = stage_dir,
            .openers = replay.checkout_openers,
            .metadata = workspace.workspace.probe,
            .rename = replay.atomic_rename,
            .directory_sync = replay.directory_sync,
        }) catch |err| return protectPending(pending, files.nativeError(err));
        return switch (outcome) {
            .applied => .applied,
            .already_applied => .already_applied,
        };
    }

    fn stageName(replay: Replay, arena: Allocator, root: fs.Identity, request: Request, manifest: []const u8, path: []const u8) Error![64]u8 {
        const coordinates = try std.fmt.allocPrint(arena, "{x}/{x}/{x}", .{ root.device, root.mount, root.inode });
        const text = try std.json.Stringify.valueAlloc(arena, .{
            "native-file-replay/v1", coordinates, request.ticket, @tagName(request.policy), manifest, path,
        }, .{});
        return replay.capture.digest.digest(text);
    }

    fn readIntent(replay: Replay, allocator: Allocator, io: Io, stage: Dir) Error!?Intent {
        var workspace = replay.capture.workspace;
        workspace.root = stage;
        const root = try workspace.identity(io);
        const bytes = (try workspace.read(allocator, io, root, "intent", ReceiptSize)) orelse return null;
        defer allocator.free(bytes);
        return decodeIntent(bytes);
    }

    fn load(replay: Replay, allocator: Allocator, rt: artifacts.Runtime, output: wire.Output, expected: artifacts.Digest, limit: usize) Error!Loaded {
        if (output.size_bytes) |size| if (size > limit) return error.BoundaryLimit;
        const bytes = if (output.content_base64) |encoded| inline_bytes: {
            const len = codec.Decoder.calcSizeForSlice(encoded) catch return invalidBase64(output, expected);
            if (len > limit) return error.BoundaryLimit;
            const data = try allocator.alloc(u8, len);
            codec.Decoder.decode(data, encoded) catch return invalidBase64(output, expected);
            break :inline_bytes data;
        } else artifact: {
            const read = replay.capture.store.getAddress(rt, allocator, expected) catch |err| return wire.artifactError(err);
            break :artifact switch (read) {
                .found => |data| data,
                .missing => return .missing,
                .corruption => |bad| return corruption(output, expected, bad.measured_digest),
            };
        };
        if (bytes.len > limit) return error.BoundaryLimit;
        const measured = try rt.hash.hash(bytes);
        if (!measured.eql(expected)) return corruption(output, expected, measured);
        if (output.size_bytes) |declared| if (declared != bytes.len) return error.InvalidManifest;
        return .{ .bytes = bytes };
    }

    fn measure(context: ?*anyopaque, allocator: Allocator, io: Io, declaration: evidence.Descriptor) Failure!?[]const evidence.Read {
        const replay = get(context) orelse return null;
        return native.Native.cacheMeasure(@constCast(replay.capture), allocator, io, declaration);
    }

    fn materialize(context: ?*anyopaque, arena: Allocator, io: Io, candidate: cache.Candidate) Failure!cache.Materialization {
        const replay = get(context) orelse return .host;
        return adapt(try replay.apply(arena, io, .{
            .ticket = replay.cache_ticket,
            .declaration = candidate.declaration,
            .approved = candidate.approved,
            .policy = .strict,
        }));
    }
};

const FileResult = union(enum) {
    applied,
    already_applied,
    preserved,
    missing_artifact: cache.Artifact,
    corrupt: cache.Corruption,
};

const Intent = struct { address: ?artifacts.Digest = null, executable: bool = false };
const Loaded = union(enum) { bytes: []const u8, missing, corrupt: cache.Corruption };

fn encodeIntent(intent: Intent) [ReceiptSize]u8 {
    var bytes: [ReceiptSize]u8 = @splat(0);
    bytes[0] = 1;
    if (intent.address) |address| {
        bytes[1] = 1;
        bytes[2] = @intFromBool(intent.executable);
        @memcpy(bytes[3..], &address.bytes);
    }
    return bytes;
}

fn decodeIntent(bytes: []const u8) Error!?Intent {
    if (bytes.len != ReceiptSize or bytes[0] != 1 or bytes[2] > 1) return error.RecoveryRequired;
    return switch (bytes[1]) {
        0 => if (std.mem.allEqual(u8, bytes[2..], 0)) .{} else error.RecoveryRequired,
        1 => .{ .address = .{ .bytes = bytes[3..][0..32].* }, .executable = bytes[2] == 1 },
        else => error.RecoveryRequired,
    };
}

fn leaf(bytes: []const u8, executable: bool) checkout_plan.Leaf {
    return .{ .id = object.blobId(bytes), .value = .{ .file = .{ .bytes = bytes, .executable = executable, .copy_id = "" } } };
}

fn sameDigest(left: ?artifacts.Digest, right: ?artifacts.Digest) bool {
    return if (left) |first| if (right) |second| first.eql(second) else false else right == null;
}

fn invalidBase64(output: wire.Output, expected: artifacts.Digest) Loaded {
    return .{ .corrupt = .{ .path = output.path, .recorded_digest = expected.text(), .measured_digest = .invalid_base64 } };
}

fn corruption(output: wire.Output, expected: artifacts.Digest, actual: artifacts.Digest) Loaded {
    return .{ .corrupt = .{ .path = output.path, .recorded_digest = expected.text(), .measured_digest = .{ .sha256 = actual.text() } } };
}

fn refused(original: Result, err: Error, path: []const u8) Failure!Result {
    var result = original;
    result.verdict = switch (err) {
        error.OutOfMemory, error.Canceled => |problem| return problem,
        error.ConcurrentReplay, error.FileChanged => .{ .conflict = .{ .path = path, .reason = .preimage_changed } },
        error.RecoveryRequired => .{ .conflict = .{ .path = path, .reason = .recovery_required } },
        else => .unavailable,
    };
    return result;
}

fn protectPending(pending: bool, err: Error) Error {
    if (!pending or err == error.Canceled or err == error.OutOfMemory) return err;
    return error.RecoveryRequired;
}

fn adapt(result: Result) Failure!cache.Materialization {
    return switch (result.verdict) {
        .restored => .restored,
        .corrupt => |bad| .{ .corrupt = bad },
        .missing_artifact => |missing| .{ .missing_artifact = missing },
        .conflict => |conflict| if (conflict.reason == .recovery_required) error.Canceled else .host,
        .unavailable => .host,
    };
}

fn get(context: ?*anyopaque) ?*const Replay {
    return @ptrCast(@alignCast(context orelse return null));
}
