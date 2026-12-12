//! Host-injected preparation and settlement for owner-fenced sealed attempts.
const std = @import("std");
const attempt = @import("action_attempt.zig");
const publication = @import("step_cache_publish.zig");
const output_policy = @import("step_cache_replay_evidence.zig");
const provenance = @import("provenance.zig");
const keys = @import("../keys.zig");
const waits = @import("waits.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const JSON = std.json.Value;

pub const Error = attempt.Error || publication.Error;
pub const Descriptor = output_policy.Descriptor;
pub const Read = output_policy.Read;
pub const Prepared = attempt.boundary.Prepared;
pub const Evidence = attempt.boundary.Evidence;
pub const Deviation = attempt.boundary.Deviation;
pub const Refusal = attempt.boundary.Refusal;
pub const Owned = waits.Owned(attempt.Outcome);

pub const Request = struct {
    fence: publication.Fence,
    invocation: attempt.Invocation,
    descriptor: Descriptor,
};

pub const Measurement = struct { handle: []const u8, reads: []const Read };
pub const Preparation = union(enum) { measured: Measurement, refused: Refusal };
pub const Settlement = union(enum) { settled: Evidence, refused: Refusal };

pub const Host = struct {
    context: ?*anyopaque,
    /// Measurement and handle storage borrow the supplied scratch scope.
    /// A returned handle identifies an opaque preparation the host can reopen.
    prepare: *const fn (?*anyopaque, Allocator, Io, Request) (Allocator.Error || Io.Cancelable)!Preparation,
    /// The caller has run the body under the prepared host capability.
    /// Capture and artifact work happen outside the database writer.
    settle: *const fn (?*anyopaque, Allocator, Io, Request, Prepared) (Allocator.Error || Io.Cancelable)!Settlement,
};

pub const Store = struct {
    attempts: attempt.Store,
    publisher: publication.Publisher,
    host: Host,
    canonical_path: output_policy.CanonicalPath = .ascii,
    allow_expected: bool = false,

    /// Call with the dispatcher holding its attempt and workspace admission.
    /// A running returned row carries the preparation required to enter the
    /// body. A terminal row is its first durable settlement.
    pub fn prepare(store: Store, allocator: Allocator, request: Request) Error!Owned {
        try store.validate(request);
        const owner = authority(request);
        var row = try store.attempts.apply(allocator, request.invocation, .{ .boundary_open = owner });
        const record = recordOf(row.value) orelse {
            row.deinit();
            return error.AttemptAdmissionRejected;
        };
        if (record.state == .succeeded or record.state == .failed) return row;
        defer row.deinit();
        if (record.state != .running) return error.UnsupportedBoundary;
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const key = try store.descriptorDigest(scratch, request.descriptor);
        if (record.preparation) |pending| {
            try matches(pending, owner, key);
            return store.attempts.apply(allocator, request.invocation, .{ .boundary_check = .{ .authority = owner, .prepared = pending } });
        }
        const io = store.attempts.history.store.writer.io;
        switch (try store.host.prepare(store.host.context, scratch, io, request)) {
            .refused => |refusal| return store.attempts.apply(allocator, request.invocation, .{ .boundary_finish = .{
                .authority = owner,
                .prepared = null,
                .result = .{ .refusal = refusal },
            } }),
            .measured => |measured| {
                if (!output_policy.validMeasurement(measured.reads)) return error.InvalidBoundaryEvidence;
                const prepared: Prepared = .{
                    .generation = owner.generation,
                    .descriptor_digest = key,
                    .handle = measured.handle,
                    .read_set_verified = output_policy.readSetMatches(request.descriptor.reads, measured.reads),
                    .mode = request.descriptor.mode,
                };
                return store.attempts.apply(allocator, request.invocation, .{ .boundary_prepare = .{ .authority = owner, .prepared = prepared } });
            },
        }
    }

    /// Once a body has returned its exit, capture and commit settlement
    /// before restoring the caller's cancellation protection.
    pub fn settle(store: Store, allocator: Allocator, request: Request, prepared: Prepared, outcome: attempt.Settlement) Error!Owned {
        try store.validate(request);
        const io = store.attempts.history.store.writer.io;
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const owner = authority(request);
        try matches(prepared, owner, try store.descriptorDigest(scratch, request.descriptor));

        var previous = try store.attempts.apply(allocator, request.invocation, .{ .boundary_check = .{ .authority = owner, .prepared = prepared } });
        const record = recordOf(previous.value) orelse {
            previous.deinit();
            return error.BoundaryPreparationChanged;
        };
        if (record.state == .succeeded or record.state == .failed) {
            errdefer previous.deinit();
            if (record.state == .succeeded and (outcome != .succeeded or !sameResult(record.state.succeeded, outcome.succeeded))) return error.AttemptConflict;
            return previous;
        }
        defer previous.deinit();
        const change: attempt.boundary.Completion = .{
            .authority = owner,
            .prepared = prepared,
            .result = switch (outcome) {
                .succeeded => |raw| switch (try store.host.settle(store.host.context, scratch, io, request, prepared)) {
                    .settled => |proof| blk: {
                        if (proof.deviation != null) {
                            if (request.descriptor.mode != .expected) return error.InvalidBoundaryEvidence;
                        } else if (proof.proof == .complete) {
                            try store.checkOutputs(scratch, request.descriptor, proof);
                        }
                        break :blk .{ .success = .{ .result_json = raw, .evidence = proof } };
                    },
                    .refused => |refusal| .{ .refusal = refusal },
                },
                .failed => |raw| .{ .failed = raw },
                .interrupted => |value| .{ .interrupted = .{
                    .disposition = switch (value.disposition) {
                        .parked => .parked,
                        .released => .released,
                        .cancelled => .cancelled,
                    },
                    .cause_json = value.cause_json,
                } },
            },
        };
        return store.attempts.apply(allocator, request.invocation, .{ .boundary_finish = change });
    }

    /// Optional local cache publication follows the durable attempt. A
    /// retry can use its first completion without repeating host settlement.
    pub fn publishCompletion(store: Store, allocator: Allocator, request: Request, artifacts: publication.ArtifactEvidence) Error!?publication.Published {
        try store.validate(request);
        if (request.descriptor.mode != .hard) return null;
        const digester = store.attempts.history.services.digest;
        const key = request.invocation.key.encode() catch return error.InvalidBoundaryEvidence;
        const cache_key = request.invocation.cache_key orelse try digester.digest(&key);
        return store.publisher.publish(allocator, .{
            .fence = request.fence,
            .invocation = request.invocation,
            .key_digest = &cache_key,
            .source_id = store.attempts.history.source,
            .artifacts = artifacts,
        }) catch |err| switch (err) {
            error.PublicationRefused => null,
            else => |failure| failure,
        };
    }

    fn validate(store: Store, request: Request) Error!void {
        if (store.attempts.history.store.writer != store.publisher.journal_store.writer) return error.InvalidTransaction;
        if (request.invocation.tier != .sealed or
            (request.descriptor.mode == .expected and !store.allow_expected) or
            !validDescriptor(request.descriptor, store.canonical_path)) return error.UnsupportedBoundary;
        const scope = request.fence.scope;
        if (!equal(scope.execution, request.invocation.run) or !equal(scope.flow, request.invocation.flow)) return error.InvalidBoundaryEvidence;
    }

    fn checkOutputs(store: Store, scratch: Allocator, descriptor: Descriptor, evidence: Evidence) Error!void {
        const meta = try provenance.object(scratch, &.{
            .{ "tier", string("sealed") },
            .{ "boundary", try evidence.encode(scratch) },
        });
        const admitted = try output_policy.admit(scratch, descriptor, store.canonical_path, meta);
        if (admitted != .approved) return error.InvalidBoundaryEvidence;
    }

    pub fn descriptorDigest(store: Store, scratch: Allocator, descriptor: Descriptor) Error![64]u8 {
        var reads: std.json.Array = .init(scratch);
        for (descriptor.reads) |read| try reads.append(try provenance.object(scratch, &.{
            .{ "path", string(read.path) }, .{ "digest", string(read.digest) },
        }));
        var writes: std.json.Array = .init(scratch);
        for (descriptor.writes) |write| {
            const value = switch (write) {
                .path => |path| string(path),
                .tree_artifact => |path| try provenance.object(scratch, &.{ .{ "_tag", string("TreeArtifact") }, .{ "path", string(path) } }),
                .glob => |glob| blk: {
                    var fields = try provenance.object(scratch, &.{
                        .{ "_tag", string("Glob") },
                        .{ "include", try strings(scratch, glob.include) },
                    });
                    if (glob.exclude) |omit| try fields.object.put(scratch, "exclude", try strings(scratch, omit));
                    break :blk fields;
                },
            };
            try writes.append(value);
        }
        const material = try provenance.object(scratch, &.{
            .{ "kind", string("action-boundary-preparation/v1") },
            .{ "readSet", .{ .array = reads } },
            .{ "writeSet", .{ .array = writes } },
            .{ "removes", try strings(scratch, descriptor.removes) },
            .{ "boundaryMode", string(@tagName(descriptor.mode)) },
        });
        return (try keys.deriveKey(scratch, store.attempts.history.services.digest, material)).hash;
    }
};

pub fn validDescriptor(descriptor: Descriptor, paths: output_policy.CanonicalPath) bool {
    // Shape and path validation are the same for both modes. Cache policy
    // owns the additional hard-mode eligibility gate.
    var shape = descriptor;
    shape.mode = .hard;
    return output_policy.validDescriptor(shape, paths);
}

pub fn recordOf(outcome: attempt.Outcome) ?attempt.Record {
    return switch (outcome) {
        .missing => null,
        .observed, .started, .adopted, .finished, .preserved => |record| record,
    };
}

fn authority(request: Request) attempt.boundary.Authority {
    return .{ .owner = request.fence.scope.owner, .generation = request.fence.generation };
}

fn matches(prepared: Prepared, current: attempt.boundary.Authority, descriptor: [64]u8) Error!void {
    if (prepared.generation != current.generation) return error.GenerationChanged;
    if (!prepared.valid() or !equal(&prepared.descriptor_digest, &descriptor)) return error.BoundaryPreparationChanged;
}

fn strings(allocator: Allocator, values: []const []const u8) Allocator.Error!JSON {
    var items: std.json.Array = .init(allocator);
    errdefer items.deinit();
    for (values) |value| try items.append(string(value));
    return .{ .array = items };
}

fn string(value: []const u8) JSON {
    return .{ .string = value };
}

fn equal(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}

fn sameResult(left: ?[]const u8, right: ?[]const u8) bool {
    if (left) |value| return equal(value, right orelse return false);
    return right == null;
}
