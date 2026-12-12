//! Native StepBoundary for concrete regular files under a pinned workspace.
const std = @import("std");
const artifacts = @import("../artifacts.zig");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");
const keys = @import("../keys.zig");
const dispatch = @import("../engine_plan_dispatch.zig");
const plan = @import("../plan.zig");
const attempt = @import("action_attempt.zig");
const boundary = @import("action_boundary.zig");
const publication = @import("step_cache_publish.zig");
const cache_model = @import("../step_cache/model.zig");
const paths = @import("step_cache_replay_evidence.zig");
const provenance = @import("provenance.zig");
const fs = @import("step_boundary_native_fs.zig");
const wire = @import("step_boundary_native_wire.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
const LightweightError = Allocator.Error || Io.Cancelable;
pub const Error = fs.Error || wire.Error || error{ BaselineUnavailable, InvalidDescriptor };
pub const Workspace = fs.Workspace;
pub const Output = wire.Output;
pub const absent_digest = "absent";
const baseline_prefix = "native-step-boundary/v1:";
const state_bytes = 33;

pub const Access = union(enum) {
    prepare: boundary.Request,
    settle: boundary.Request,
    cache_measure: boundary.Descriptor,
    scheduling: dispatch.BoundaryRequest,
};

/// A binding belongs to a caller-held workspace lease or isolated mount.
/// The host verifies that the preopened root and exact declared accesses
/// remain within that authority. No filesystem-only proof certifies what the
/// body read or wrote elsewhere.
pub const Confinement = struct {
    context: ?*anyopaque,
    check: *const fn (?*anyopaque, Io, Io.Dir, Access) (Io.Cancelable || error{UnsupportedBoundary})!void,
};

pub const Limits = struct {
    paths: usize = 4096,
    file_bytes: usize = 16 * 1024 * 1024,
    scan_bytes: usize = 64 * 1024 * 1024,
    inline_bytes: usize = 1024 * 1024,
    total_inline_bytes: usize = 8 * 1024 * 1024,

    fn validate(limits: Limits) Error!void {
        if (limits.paths > 4096 or limits.file_bytes > 128 * 1024 * 1024 or
            limits.scan_bytes > 256 * 1024 * 1024 or limits.inline_bytes > 8 * 1024 * 1024 or
            limits.total_inline_bytes > 8 * 1024 * 1024) return error.BoundaryLimit;
    }
};

pub const Native = struct {
    workspace: Workspace,
    confinement: Confinement,
    /// Bind a durable bounded store for output spill.
    store: artifacts.Store,
    /// The dispatcher binds private, durable, bounded storage through the
    /// running attempt's lifetime. This port carries prepare-time read receipts.
    baselines: artifacts.Store,
    digest: crypto.Digest,
    limits: Limits = .{},
    canonical_path: paths.CanonicalPath = .ascii,

    pub fn service(native: *const Native) boundary.Host {
        return .{ .context = @constCast(native), .prepare = prepare, .settle = settle };
    }

    pub fn scheduledReads(native: *const Native) dispatch.MeasuredReads {
        return .{ .context = @constCast(native), .measure = planMeasure };
    }

    pub fn artifactEvidence(native: *const Native) publication.ArtifactEvidence {
        return .{ .context = @constCast(native), .verify = verifyArtifacts };
    }

    /// Matches the cache reader's measurement callback. The materialization
    /// callback is supplied by the separately authorized replay host.
    pub fn cacheMeasure(context: ?*anyopaque, allocator: Allocator, io: Io, descriptor: boundary.Descriptor) LightweightError!?[]const boundary.Read {
        const native = nativeContext(context) orelse return null;
        const missing: ?[]const boundary.Read = null;
        const root = native.begin(io, .{ .cache_measure = descriptor }) catch |err| return degrade(err, missing);
        native.validate(descriptor) catch |err| return degrade(err, missing);
        const reads = native.measure(allocator, io, root, descriptor.reads) catch |err| return degrade(err, missing);
        native.check(io, .{ .cache_measure = descriptor }) catch |err| return degrade(err, missing);
        return reads;
    }

    pub fn loadPostimage(native: Native, allocator: Allocator, io: Io, output: Output) Error!?[]u8 {
        try native.limits.validate();
        if (!fs.validPath(output.path)) return error.InvalidManifest;
        return wire.load(allocator, artifacts.runtime(io, native.digest), native.store, output, native.limits.file_bytes);
    }

    pub fn decodeManifest(native: Native, allocator: Allocator, value: Json) Error![]Output {
        try native.limits.validate();
        return wire.parseManifest(allocator, value, native.limits.paths);
    }

    fn prepare(context: ?*anyopaque, allocator: Allocator, io: Io, request: boundary.Request) LightweightError!boundary.Preparation {
        const native = nativeContext(context) orelse return .{ .refused = try hostRefusal(allocator, "prepare", error.UnsupportedBoundary) };
        return native.prepareFiles(allocator, io, request) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |problem| return problem,
            else => .{ .refused = try hostRefusal(allocator, "prepare", err) },
        };
    }

    fn settle(context: ?*anyopaque, allocator: Allocator, io: Io, request: boundary.Request, prepared: boundary.Prepared) LightweightError!boundary.Settlement {
        const native = nativeContext(context) orelse return .{ .refused = try hostRefusal(allocator, "settle", error.UnsupportedBoundary) };
        return native.settleFiles(allocator, io, request, prepared) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |problem| return problem,
            else => .{ .refused = try hostRefusal(allocator, "settle", err) },
        };
    }

    fn prepareFiles(native: Native, allocator: Allocator, io: Io, request: boundary.Request) Error!boundary.Preparation {
        try native.validate(request.descriptor);
        const access: Access = .{ .prepare = request };
        const root = try native.begin(io, access);
        const reads = try native.measure(allocator, io, root, request.descriptor.reads);
        try native.check(io, access);
        const binding = try native.bindDigest(allocator, root, request, reads);
        const baseline = try encodeBaseline(allocator, binding, reads);
        defer allocator.free(baseline);
        const rt = artifacts.runtime(io, native.digest);
        const address = native.baselines.put(rt, allocator, baseline) catch |err| return wire.artifactError(err);
        const handle = try std.mem.concat(allocator, u8, &.{ baseline_prefix, &address.text() });
        return .{ .measured = .{ .handle = handle, .reads = reads } };
    }

    fn settleFiles(native: Native, allocator: Allocator, io: Io, request: boundary.Request, prepared: boundary.Prepared) Error!boundary.Settlement {
        try native.validate(request.descriptor);
        if (prepared.generation != request.fence.generation or prepared.mode != request.descriptor.mode) return error.BaselineUnavailable;
        const saved_address = parseHandle(prepared.handle) orelse return error.BaselineUnavailable;
        const access: Access = .{ .settle = request };
        const root = try native.begin(io, access);
        const sorted = try readPaths(allocator, request.descriptor.reads);
        const binding = try native.bindDigest(allocator, root, request, sorted);
        const rt = artifacts.runtime(io, native.digest);
        const captured = native.baselines.getAddress(rt, allocator, saved_address) catch |err| return wire.artifactError(err);
        defer captured.deinit(allocator);
        if (captured != .found) return error.BaselineUnavailable;
        const baseline = try verifiedBaseline(captured.found, binding, sorted.len);

        var declared: std.StringHashMapUnmanaged(bool) = .empty;
        defer declared.deinit(allocator);
        for (request.descriptor.writes) |entry| try declared.put(allocator, entry.path, false);
        for (request.descriptor.removes) |path| try declared.put(allocator, path, true);
        if (declared.count() > native.limits.paths) return error.BoundaryLimit;

        var scan = native.limits.scan_bytes;
        var undeclared: std.ArrayList([]const u8) = .empty;
        defer undeclared.deinit(allocator);
        for (sorted, 0..) |entry, index| {
            if (declared.contains(entry.path)) continue;
            const old = try decodeState(baseline[index * state_bytes ..][0..state_bytes]);
            const current = try native.digestPath(allocator, io, root, entry.path, &scan);
            if (!equalAddress(old, current)) try undeclared.append(allocator, entry.path);
        }

        const names = try allocator.alloc([]const u8, declared.count());
        defer allocator.free(names);
        var iter = declared.keyIterator();
        for (names) |*path| path.* = iter.next().?.*;
        std.mem.sortUnstable([]const u8, names, {}, pathLess);
        var missing: std.ArrayList([]const u8) = .empty;
        defer missing.deinit(allocator);
        var surviving: std.ArrayList([]const u8) = .empty;
        defer surviving.deinit(allocator);
        const outputs = try allocator.alloc(Output, names.len);
        defer allocator.free(outputs);
        var inline_left = native.limits.total_inline_bytes;
        // Leave room for the durable evidence wrapper and manifest fields
        // under the native cache JSON ceiling, independent of raw budgets.
        var metadata_left: usize = cache_model.maximum_json_bytes - 64 * 1024;
        for (names) |name| {
            const maximum_row = name.len * 6 + 160;
            if (maximum_row > metadata_left) return error.BoundaryLimit;
            metadata_left -= maximum_row;
        }
        for (names, outputs) |name, *output| {
            output.* = .{ .path = name };
            const removal = declared.get(name) orelse return error.InvalidDescriptor;
            const bytes = (try native.readPath(allocator, io, root, name, &scan)) orelse {
                if (!removal) try missing.append(allocator, name);
                continue;
            };
            defer allocator.free(bytes);
            const digest = try rt.hash.hash(bytes);
            output.digest = digest;
            output.size_bytes = bytes.len;
            if (removal) try surviving.append(allocator, name);
            const encoded_length = std.base64.standard.Encoder.calcSize(bytes.len);
            if (bytes.len <= native.limits.inline_bytes and bytes.len <= inline_left and encoded_length <= metadata_left) {
                output.content_base64 = try wire.encodeBase64(allocator, bytes);
                inline_left -= bytes.len;
                metadata_left -= encoded_length;
                continue;
            }
            const stored = native.store.put(rt, allocator, bytes) catch |err| return wire.artifactError(err);
            if (!stored.eql(digest)) return .{ .refused = try wire.refusal(allocator, .boundary_corruption, .{ .corruption = .{
                .path = name,
                .recorded = &stored.text(),
                .measured = &digest.text(),
            } }) };
        }
        try native.check(io, access);
        const diff = try wire.diffIdentity(allocator, native.digest, outputs);
        const Violation = struct { hard: attempt.boundary.Fault, soft: boundary.Deviation.Kind, paths: []const []const u8 };
        const offending: ?Violation = if (undeclared.items.len != 0)
            .{ .hard = .undeclared_write, .soft = .expected_set_deviation, .paths = undeclared.items }
        else if (missing.items.len != 0)
            .{ .hard = .missing_declared_output, .soft = .missing_declared_output, .paths = missing.items }
        else if (surviving.items.len != 0)
            .{ .hard = .surviving_declared_removal, .soft = .surviving_declared_removal, .paths = surviving.items }
        else
            null;
        var deviation: ?boundary.Deviation = null;
        if (offending) |view| {
            if (request.descriptor.mode == .hard) return .{ .refused = try wire.refusal(allocator, view.hard, .{ .violation = .{ .paths = view.paths, .identity = diff } }) };
            deviation = .{ .kind = view.soft, .paths = try allocator.dupe([]const u8, view.paths), .diff_identity = diff };
        }
        return .{ .settled = .{
            .declared_outputs = try wire.materialized(allocator, outputs),
            .diff_identity = diff,
            .proof = .partial,
            .deviation = deviation,
        } };
    }

    fn validate(native: Native, descriptor: boundary.Descriptor) Error!void {
        try native.limits.validate();
        if (descriptor.reads.len > native.limits.paths or descriptor.writes.len +| descriptor.removes.len > native.limits.paths or
            !boundary.validDescriptor(descriptor, native.canonical_path)) return error.InvalidDescriptor;
        for (descriptor.reads) |read| if (!fs.validPath(read.path)) return error.InvalidDescriptor;
        for (descriptor.writes) |entry| if (entry != .path or !fs.validPath(entry.path)) return error.InvalidDescriptor;
        for (descriptor.removes) |path| if (!fs.validPath(path)) return error.InvalidDescriptor;
    }

    fn begin(native: Native, io: Io, access: Access) Error!fs.Identity {
        try native.limits.validate();
        try native.check(io, access);
        return native.workspace.identity(io);
    }

    fn check(native: Native, io: Io, access: Access) Error!void {
        const guard = native.confinement;
        try guard.check(guard.context, io, native.workspace.root, access);
    }

    fn measure(native: Native, allocator: Allocator, io: Io, root: fs.Identity, entries: []const boundary.Read) Error![]boundary.Read {
        const reads = try readPaths(allocator, entries);
        var remaining = native.limits.scan_bytes;
        for (reads) |*entry| {
            const current = try native.digestPath(allocator, io, root, entry.path, &remaining);
            entry.digest = if (current) |address| try allocator.dupe(u8, &address.text()) else absent_digest;
        }
        return reads;
    }

    fn digestPath(native: Native, allocator: Allocator, io: Io, root: fs.Identity, path: []const u8, remaining: *usize) Error!?artifacts.Digest {
        const bytes = (try native.readPath(allocator, io, root, path, remaining)) orelse return null;
        defer allocator.free(bytes);
        return try artifacts.runtime(io, native.digest).hash.hash(bytes);
    }

    fn readPath(native: Native, allocator: Allocator, io: Io, root: fs.Identity, path: []const u8, remaining: *usize) Error!?[]u8 {
        const bytes = (try native.workspace.read(allocator, io, root, path, @min(remaining.*, native.limits.file_bytes))) orelse return null;
        remaining.* -= bytes.len;
        return bytes;
    }

    fn bindDigest(native: Native, allocator: Allocator, root: fs.Identity, request: boundary.Request, reads: []const boundary.Read) Error![64]u8 {
        var read_names: std.json.Array = .init(allocator);
        for (reads) |entry| try read_names.append(str(entry.path));
        var write_names: std.json.Array = .init(allocator);
        for (request.descriptor.writes) |entry| try write_names.append(str(entry.path));
        var remove_names: std.json.Array = .init(allocator);
        for (request.descriptor.removes) |path| try remove_names.append(str(path));
        const root_name = try std.fmt.allocPrint(allocator, "{x}/{x}/{x}", .{ root.device, root.mount, root.inode });
        const material = try provenance.object(allocator, &.{
            .{ "version", str(baseline_prefix) },
            .{ "workspace", str(root_name) },
            .{ "run", str(request.invocation.run) },
            .{ "flow", str(request.invocation.flow) },
            .{ "key", str(&request.invocation.key.text()) },
            .{ "generation", .{ .integer = request.fence.generation } },
            .{ "attempt", .{ .integer = request.invocation.number } },
            .{ "mode", str(@tagName(request.descriptor.mode)) },
            .{ "reads", .{ .array = read_names } },
            .{ "writes", .{ .array = write_names } },
            .{ "removes", .{ .array = remove_names } },
        });
        return (try keys.deriveKey(allocator, native.digest, material)).hash;
    }

    fn planMeasure(context: ?*anyopaque, allocator: Allocator, io: Io, request: dispatch.BoundaryRequest) dispatch.SchedulerError![]const plan.dispatch_identity.Hermetic.Read {
        const native = nativeContext(context) orelse return error.BoundaryUnavailable;
        return native.measurePlan(allocator, io, request) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |problem| problem,
            else => error.BoundaryUnavailable,
        };
    }

    fn measurePlan(native: Native, allocator: Allocator, io: Io, request: dispatch.BoundaryRequest) Error![]const plan.dispatch_identity.Hermetic.Read {
        const access: Access = .{ .scheduling = request };
        const root = try native.begin(io, access);
        var entries: std.ArrayList(boundary.Read) = .empty;
        defer entries.deinit(allocator);
        for (request.step.effects.reads) |declaration| {
            var buffer: [1]plan.file_set.Entry = undefined;
            for (declaration.expand(&buffer)) |entry| {
                if (entry != .path or entries.items.len == native.limits.paths) return error.InvalidDescriptor;
                try entries.append(allocator, .{ .path = entry.path, .digest = absent_digest });
            }
        }
        const descriptor: boundary.Descriptor = .{ .mode = .hard, .reads = entries.items };
        try native.validate(descriptor);
        const measured = try native.measure(allocator, io, root, entries.items);
        const result = try allocator.alloc(plan.dispatch_identity.Hermetic.Read, measured.len);
        for (result, measured) |*slot, entry| slot.* = .{ .path = entry.path, .digest = entry.digest };
        try native.check(io, access);
        return result;
    }

    fn verifyArtifacts(context: ?*anyopaque, allocator: Allocator, io: Io, candidate: publication.Candidate) LightweightError!bool {
        const native = nativeContext(context) orelse return false;
        return native.verifyManifest(allocator, io, candidate.raw_meta_json) catch |err| return degrade(err, false);
    }

    fn verifyManifest(native: Native, allocator: Allocator, io: Io, raw_meta: []const u8) Error!bool {
        const meta = attempt.cause.parseJson(allocator, raw_meta, true) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return false,
        };
        defer meta.deinit();
        if (meta.value != .object) return false;
        const evidence = meta.value.object.get("boundary") orelse return false;
        if (evidence != .object) return false;
        const manifest = evidence.object.get("declaredOutputs") orelse return false;
        const identity = evidence.object.get("diffIdentity") orelse return false;
        if (identity != .string) return false;
        const outputs = try native.decodeManifest(allocator, manifest);
        defer allocator.free(outputs);
        const expected = try wire.diffIdentity(allocator, native.digest, outputs);
        defer allocator.free(expected);
        if (!std.mem.eql(u8, expected, identity.string)) return false;
        var remaining = native.limits.scan_bytes;
        for (outputs) |entry| {
            const file = (try wire.load(allocator, artifacts.runtime(io, native.digest), native.store, entry, @min(remaining, native.limits.file_bytes))) orelse continue;
            defer allocator.free(file);
            remaining -= file.len;
        }
        return true;
    }
};

fn readPaths(allocator: Allocator, entries: []const boundary.Read) Allocator.Error![]boundary.Read {
    const values = try allocator.dupe(boundary.Read, entries);
    std.mem.sortUnstable(boundary.Read, values, {}, struct {
        fn less(_: void, a: boundary.Read, b: boundary.Read) bool {
            return pathLess({}, a.path, b.path);
        }
    }.less);
    return values;
}

fn pathLess(_: void, left: []const u8, right: []const u8) bool {
    return canonical.utf16LessThan(left, right);
}

fn encodeBaseline(allocator: Allocator, commitment: [64]u8, reads: []const boundary.Read) Error![]u8 {
    const data = try allocator.alloc(u8, commitment.len + state_bytes * reads.len);
    errdefer allocator.free(data);
    @memcpy(data[0..commitment.len], &commitment);
    for (reads, 0..) |entry, index| {
        const state = data[commitment.len + index * state_bytes ..][0..state_bytes];
        @memset(state, 0);
        if (std.mem.eql(u8, entry.digest, absent_digest)) continue;
        const hash = artifacts.Digest.parse(entry.digest) catch return error.BaselineUnavailable;
        state[0] = 1;
        @memcpy(state[1..], &hash.bytes);
    }
    return data;
}

fn verifiedBaseline(data: []const u8, commitment: [64]u8, count: usize) Error![]const u8 {
    if (data.len != commitment.len + state_bytes * count or !std.mem.eql(u8, data[0..commitment.len], &commitment)) return error.BaselineUnavailable;
    return data[commitment.len..];
}

fn decodeState(data: *const [state_bytes]u8) Error!?artifacts.Digest {
    return switch (data[0]) {
        0 => if (std.mem.allEqual(u8, data[1..], 0)) null else error.BaselineUnavailable,
        1 => .{ .bytes = data[1..].* },
        else => error.BaselineUnavailable,
    };
}

fn parseHandle(handle: []const u8) ?artifacts.Digest {
    if (!std.mem.startsWith(u8, handle, baseline_prefix)) return null;
    return artifacts.Digest.parse(handle[baseline_prefix.len..]) catch null;
}

fn equalAddress(left: ?artifacts.Digest, right: ?artifacts.Digest) bool {
    return if (left) |first| if (right) |second| first.eql(second) else false else right == null;
}

fn nativeContext(context: ?*anyopaque) ?*const Native {
    return @ptrCast(@alignCast(context orelse return null));
}

fn hostRefusal(allocator: Allocator, operation: []const u8, fault: Error) Allocator.Error!boundary.Refusal {
    return wire.refusal(allocator, .unsupported_boundary, .{ .host = .{ .operation = operation, .reason = @errorName(fault) } });
}

fn degrade(err: Error, default: anytype) LightweightError!@TypeOf(default) {
    return switch (err) {
        error.OutOfMemory, error.Canceled => |problem| problem,
        else => default,
    };
}

fn str(value: []const u8) Json {
    return .{ .string = value };
}
