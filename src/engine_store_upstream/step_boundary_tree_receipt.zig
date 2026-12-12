//! Fenced promotion of verified, completed whole-tree sandbox receipts.
const std = @import("std");
const db = @import("../database.zig");
const journal = @import("../journal.zig");
const runs = @import("../run_store_upstream.zig");
const run_model = @import("../run_store_upstream/model.zig");
const input_scope = @import("../owned_flow_wait.zig");
const attempt = @import("action_attempt.zig");
const boundary = @import("action_boundary.zig");
const policy = @import("step_cache_replay_evidence.zig");
const native = @import("step_boundary_native.zig");
const materialized = @import("step_boundary_native_wire.zig");
const tree = @import("step_boundary_tree.zig");
const snapshot = @import("step_boundary_tree_snapshot.zig");
const provenance = @import("provenance.zig");
pub const commitments = @import("step_boundary_tree_receipt_wire.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Tx = db.Transaction;
const Json = std.json.Value;
const Owned = @import("waits.zig").Owned;

pub const Refusal = error{
    InvalidReceiptRequest,
    IneligibleAssessment,
    PostimageMismatch,
    UnverifiedArtifact,
    PreparationNotAdmitted,
    SettlementAlreadyRecorded,
    MediationReceiptMismatch,
    PreflightReceiptMismatch,
    CopyBackReceiptMismatch,
};
pub const VerifyError = Allocator.Error || Io.Cancelable || error{ ReceiptUnavailable, UnauthenticatedReceipt };
pub const Error = Refusal || VerifyError || boundary.Error || native.Error || tree.Error || commitments.Error;

pub const Input = struct {
    request: boundary.Request,
    prepared: boundary.Prepared,
    before: *const tree.Snapshot,
    after: *const tree.Snapshot,
    trace: tree.Transcript,
    /// The intended host destination is supplied by the trusted dispatcher.
    destination: snapshot.Identity,
    captured: boundary.Evidence,
    result_json: ?[]const u8,
};

pub const References = struct { mediation: []const u8, preflight: []const u8, copy_back: []const u8 };
pub const Request = struct { input: Input, references: References, escrow: ?attempt.boundary.CopyBackReference = null };

/// These services authenticate and load read-only receipt records. The
/// mediation record is minted only after closing the guest's sole filesystem
/// capability and quiescing all writers. Preflight and copy-back come from a
/// controller that held the destination mutation fence throughout install
/// and reported durable completion of the exact preimages and postimages.
/// Borrowed fields must remain immutable until the verifier's caller copies
/// them, before invoking the next service.
pub const Verifiers = struct {
    context: ?*anyopaque,
    mediation: *const fn (?*anyopaque, Allocator, Io, []const u8) VerifyError!commitments.Mediation,
    preflight: *const fn (?*anyopaque, Allocator, Io, []const u8) VerifyError!commitments.Preflight,
    copy_back: *const fn (?*anyopaque, Allocator, Io, []const u8) VerifyError!commitments.CopyBack,
};

pub const Claims = struct {
    mediation: commitments.Mediation,
    manifest: commitments.Stamp,
};

pub const Store = struct {
    boundary_store: boundary.Store,
    capture: *const native.Native,
    verifiers: Verifiers,
    tree_limits: tree.Limits = .{},
    max_rebases: u32 = 3,

    /// Computes content commitments for a controller. These commitments
    /// carry no authentication and cannot settle a durable attempt.
    pub fn describe(store: Store, allocator: Allocator, io: Io, input: Input) Error!Claims {
        var temporary: std.heap.ArenaAllocator = .init(allocator);
        defer temporary.deinit();
        const scratch = temporary.allocator();
        try store.validateInput(scratch, input);
        return (try store.inspect(scratch, io, input)).claims;
    }

    /// Verifies records outside SQL. The final native attempt update and
    /// both pinned audit events share the owner- and generation-fenced write.
    /// A durable terminal result is recovered through the ordinary replay
    /// path, which does not need any of these external verifiers.
    pub fn settle(store: Store, allocator: Allocator, command: Request) Error!Owned(attempt.Outcome) {
        try validateReferences(command.references);
        if (command.escrow) |expected| {
            if (!same(&expected.ticket, command.references.preflight) or !same(&expected.ticket, command.references.copy_back))
                return error.CopyBackReceiptMismatch;
        }
        const store_attempts = store.boundary_store.attempts;
        const writer = store_attempts.history.store.writer;
        const io = writer.io;
        var temporary: std.heap.ArenaAllocator = .init(allocator);
        defer temporary.deinit();
        const scratch = temporary.allocator();
        try store.validateInput(scratch, command.input);
        try store.current(scratch, command.input, command.escrow);
        const checked = try store.inspect(scratch, io, command.input);
        const claims = checked.claims;
        const input = command.input;
        var call = input.request.invocation;
        call.run = try scratch.dupe(u8, call.run);
        call.flow = try scratch.dupe(u8, call.flow);
        var owner = input.request.fence.scope.owner;
        owner.host_id = try scratch.dupe(u8, owner.host_id);
        owner.nonce = try scratch.dupe(u8, owner.nonce);
        const prepared = try input.prepared.copy(scratch);
        const refs: References = .{
            .mediation = try scratch.dupe(u8, command.references.mediation),
            .preflight = try scratch.dupe(u8, command.references.preflight),
            .copy_back = try scratch.dupe(u8, command.references.copy_back),
        };
        const bases = try snapshotPreimages(scratch, input, checked.outputs);
        const verifier = store.verifiers;
        const found = try verifier.mediation(verifier.context, scratch, io, refs.mediation);
        if (!std.meta.eql(found, claims.mediation)) return error.MediationReceiptMismatch;
        const hash = store_attempts.history.services.digest;
        const sealed_mediation = try commitments.mediation(scratch, hash, found);
        var preflight = try verifier.preflight(verifier.context, scratch, io, refs.preflight);
        try checkPreflight(input.destination, bases, checked.outputs, claims.mediation.dispatch, sealed_mediation, preflight);
        const installations = try scratch.dupe(commitments.Installation, preflight.installations);
        for (installations, checked.outputs) |*entry, output| entry.path = output.path;
        preflight.installations = installations;
        const preflight_id = try commitments.preflight(scratch, hash, preflight);
        const bundle = try commitments.bundle(scratch, hash, installations);
        const copy_back = try verifier.copy_back(verifier.context, scratch, io, refs.copy_back);
        if (!same(&copy_back.dispatch, &claims.mediation.dispatch) or !same(&copy_back.preflight, &preflight_id) or
            !same(&copy_back.manifest, &claims.manifest) or !same(&copy_back.bundle.hash, &bundle.hash) or
            !std.meta.eql(copy_back.destination, input.destination) or copy_back.rebases > store.max_rebases)
            return error.CopyBackReceiptMismatch;

        // Check bytes after receipt verification, just before sealing the
        // attempt. Publication still performs its normal independent check.
        try store.verifyArtifacts(scratch, io, checked.outputs);
        var promoted = checked.evidence;
        promoted.proof = .complete;
        var final: Finalize = .{
            .allocator = allocator,
            .invocation = call,
            .authority = .{ .owner = owner, .generation = input.request.fence.generation },
            .prepared = prepared,
            .escrow = command.escrow,
            .store = store_attempts,
            .evidence = promoted,
            .result_json = checked.result_json,
            .bundle = bundle,
            .installations = installations,
            .rebases = copy_back.rebases,
        };
        errdefer final.clear();
        writer.write(.{ .context = &final, .run = Finalize.run }) catch |err| {
            if (err == error.InvalidStatement) if (final.cause) |refusal| return refusal;
            return err;
        };
        return final.result orelse error.InvalidTransaction;
    }

    fn validateInput(store: Store, arena: Allocator, input: Input) Error!void {
        const request = input.request;
        const scope = request.fence.scope;
        if (store.boundary_store.attempts.history.store.writer != store.boundary_store.publisher.journal_store.writer or
            request.invocation.tier != .sealed or request.invocation.number == 0 or request.descriptor.mode != .hard or
            !run_model.identifier(request.invocation.run) or journal.isCompanionRunId(request.invocation.run) or
            !input_scope.validAddressPart(request.invocation.flow, 16 * 1024) or !run_model.validOwner(scope.owner) or
            !same(scope.execution, request.invocation.run) or !same(scope.flow, request.invocation.flow) or
            !input.prepared.valid() or input.prepared.mode != .hard or input.prepared.generation != request.fence.generation or
            !boundary.validDescriptor(request.descriptor, store.boundary_store.canonical_path) or
            input.destination.inode == 0 or input.before.root.inode == 0 or std.meta.eql(input.destination, input.before.root) or
            input.captured.proof != .partial or input.captured.deviation != null) return error.InvalidReceiptRequest;
        if (!input.prepared.read_set_verified) return error.IneligibleAssessment;
        _ = try @import("../journal/model.zig").identifierLength(store.boundary_store.attempts.history.source);
        for (request.descriptor.writes) |entry| if (entry != .path) return error.InvalidReceiptRequest;
        const descriptor = try store.boundary_store.descriptorDigest(arena, request.descriptor);
        if (!same(&descriptor, &input.prepared.descriptor_digest)) return error.PreparationNotAdmitted;
    }

    fn current(store: Store, allocator: Allocator, input: Input, escrow: ?attempt.boundary.CopyBackReference) Error!void {
        const request = input.request;
        const now = try store.boundary_store.publisher.capture(request.fence.scope);
        if (now.generation != request.fence.generation) return error.GenerationChanged;
        var observed = try store.boundary_store.attempts.apply(allocator, request.invocation, .observe);
        defer observed.deinit();
        if (observed.value != .observed) return error.PreparationNotAdmitted;
        try checkAdmitted(observed.value.observed, input.prepared);
        if (!attempt.boundary.CopyBackReference.sameOptional(observed.value.observed.copy_back, escrow)) return error.CopyBackReceiptMismatch;
    }

    fn inspect(store: Store, allocator: Allocator, io: Io, input: Input) Error!Inspection {
        const request = input.request;
        const hash = store.boundary_store.attempts.history.services.digest;
        const encoded = request.invocation.key.encode() catch return error.InvalidReceiptRequest;
        const step = try hash.digest(&encoded);
        const scope: tree.Scope = .{
            .dispatch_digest = step,
            .generation = request.fence.generation,
            .attempt = request.invocation.number,
        };
        if (!std.meta.eql(scope, input.trace.scope)) return error.MediationReceiptMismatch;
        var assessment = try tree.assess(allocator, io, hash, input.before.*, input.after.*, request.descriptor, input.trace, store.tree_limits);
        defer assessment.deinit();
        if (assessment.seed != .declared_only or assessment.declared_reads != .matched or assessment.decision != .accepted or
            assessment.missing_outputs.len != 0 or assessment.surviving_removals.len != 0) return error.IneligibleAssessment;
        const json = if (input.result_json) |raw| result: {
            var parsed = try attempt.cause.parseJson(allocator, raw, true);
            defer parsed.deinit();
            break :result try allocator.dupe(u8, raw);
        } else null;
        const actual = try checkedManifest(allocator, store.capture, request.descriptor, input.captured, input.after.entries, hash);
        return .{
            .evidence = actual.evidence,
            .outputs = actual.outputs,
            .result_json = json,
            .claims = .{
                .mediation = .{
                    .dispatch = try commitments.dispatch(allocator, hash, request, input.prepared, store.boundary_store.attempts.history.source, step, input.destination),
                    .before_tree = try commitments.capturedTree(allocator, hash, input.before.*),
                    .after_tree = try commitments.capturedTree(allocator, hash, input.after.*),
                    .transcript = try commitments.transcript(allocator, hash, input.trace),
                    .result = if (json) |raw| try hash.digest(raw) else null,
                    .effect_count = 0,
                },
                .manifest = try commitments.manifest(allocator, hash, actual.evidence),
            },
        };
    }

    fn verifyArtifacts(store: Store, allocator: Allocator, io: Io, outputs: []const materialized.Output) Error!void {
        const hash = store.boundary_store.attempts.history.services.digest;
        var remaining = store.capture.limits.scan_bytes;
        for (outputs) |output| {
            const expected = output.digest orelse continue;
            const size = output.size_bytes orelse return error.PostimageMismatch;
            if (size > remaining) return error.UnverifiedArtifact;
            const bytes = (store.capture.loadPostimage(allocator, io, output) catch |err| switch (err) {
                error.OutOfMemory, error.Canceled => |reason| return reason,
                else => return error.UnverifiedArtifact,
            }) orelse return error.UnverifiedArtifact;
            defer allocator.free(bytes);
            if (bytes.len != size or !std.mem.eql(u8, &expected.bytes, &(try hash.hash(bytes)))) return error.UnverifiedArtifact;
            remaining -= bytes.len;
        }
    }
};

const Inspection = struct {
    claims: Claims,
    evidence: boundary.Evidence,
    outputs: []const materialized.Output,
    result_json: ?[]const u8,
};

fn checkedManifest(
    allocator: Allocator,
    capture: *const native.Native,
    descriptor: boundary.Descriptor,
    serialized: boundary.Evidence,
    after: []const snapshot.Entry,
    hash: @import("../crypto.zig").Digest,
) Error!struct { evidence: boundary.Evidence, outputs: []const materialized.Output } {
    // Validate budgets before detaching JSON so cyclic or excessive input
    // never becomes durable settlement evidence.
    _ = try serialized.encode(allocator);
    const detached = @import("../json_clone.zig").copy(allocator, allocator, serialized.declared_outputs) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.PostimageMismatch,
    };
    const diff_identity = try allocator.dupe(u8, serialized.diff_identity);
    const outputs = try capture.decodeManifest(allocator, detached);
    if (!same(diff_identity, try materialized.diffIdentity(allocator, hash, outputs))) return error.PostimageMismatch;

    const comparison: boundary.Evidence = .{ .declared_outputs = detached, .diff_identity = diff_identity, .proof = .complete };
    const shape = try provenance.object(allocator, &.{
        .{ "tier", str("sealed") }, .{ "boundary", try comparison.encode(allocator) },
    });
    const admitted = try policy.admit(allocator, descriptor, capture.canonical_path, shape);
    if (admitted != .approved or admitted.approved.abstract or admitted.approved.trees.len != 0 or
        admitted.approved.outputs.len != outputs.len) return error.PostimageMismatch;
    for (outputs) |output| {
        const node = findNode(after, output.path);
        if (output.digest) |address| {
            const file = node orelse return error.PostimageMismatch;
            if (file != .file or (output.size_bytes orelse return error.PostimageMismatch) != file.file.size or
                !std.mem.eql(u8, &file.file.digest, &address.bytes)) return error.PostimageMismatch;
        } else if (node != null) return error.PostimageMismatch;
    }
    return .{ .evidence = .{ .declared_outputs = detached, .diff_identity = diff_identity, .proof = .partial }, .outputs = outputs };
}

const Preimage = union(enum) { exact: ?[32]u8, blind_write };

fn snapshotPreimages(allocator: Allocator, input: Input, outputs: []const materialized.Output) Error![]const Preimage {
    const descriptor = input.request.descriptor;
    const bases = try allocator.alloc(Preimage, outputs.len);
    for (outputs, bases) |output, *base| {
        if (findNode(input.before.entries, output.path)) |node| {
            if (node != .file) return error.PreflightReceiptMismatch;
            base.* = .{ .exact = node.file.digest };
            continue;
        }
        // An absent seeded read or an absent declared removal is known
        // evidence. Only an unseeded blind output can name a new host base.
        base.* = .blind_write;
        for (descriptor.reads) |read| if (same(read.path, output.path)) {
            base.* = .{ .exact = null };
            break;
        };
        if (base.* == .blind_write) for (descriptor.removes) |path| if (same(path, output.path)) {
            base.* = .{ .exact = null };
            break;
        };
    }
    return bases;
}

fn checkPreflight(destination: snapshot.Identity, bases: []const Preimage, outputs: []const materialized.Output, dispatch: commitments.Stamp, mediation: commitments.Stamp, plan: commitments.Preflight) Error!void {
    if (!same(&plan.dispatch, &dispatch) or !same(&plan.mediation, &mediation) or
        !std.meta.eql(plan.destination, destination) or plan.installations.len != outputs.len) return error.PreflightReceiptMismatch;
    for (outputs, bases, plan.installations) |output, base, entry| {
        if (!same(entry.path, output.path)) return error.PreflightReceiptMismatch;
        const desired: ?[32]u8 = if (output.digest) |address| address.bytes else null;
        if (!std.meta.eql(entry.after, desired)) return error.PreflightReceiptMismatch;
        if (base == .exact and !std.meta.eql(base.exact, entry.before)) return error.PreflightReceiptMismatch;
    }
}

fn findNode(entries: []const snapshot.Entry, path: []const u8) ?@FieldType(snapshot.Entry, "node") {
    var lower: usize = 0;
    var upper = entries.len;
    while (lower < upper) {
        const index = lower + (upper - lower) / 2;
        switch (std.mem.order(u8, entries[index].path, path)) {
            .lt => lower = index + 1,
            .eq => return entries[index].node,
            .gt => upper = index,
        }
    }
    return null;
}

fn checkAdmitted(record: attempt.Record, prepared: boundary.Prepared) Error!void {
    switch (record.state) {
        .running => {
            const held = record.preparation orelse return error.PreparationNotAdmitted;
            if (!held.eql(prepared)) return error.PreparationNotAdmitted;
        },
        .succeeded, .failed => return error.SettlementAlreadyRecorded,
        .suspended => return error.PreparationNotAdmitted,
    }
}

fn validateReferences(refs: References) Error!void {
    for ([_][]const u8{ refs.mediation, refs.preflight, refs.copy_back }) |reference| {
        if (!input_scope.validAddressPart(reference, 4096)) return error.InvalidReceiptRequest;
    }
}

const Finalize = struct {
    allocator: Allocator,
    invocation: attempt.Invocation,
    authority: attempt.boundary.Authority,
    prepared: boundary.Prepared,
    escrow: ?attempt.boundary.CopyBackReference,
    store: attempt.Store,
    evidence: boundary.Evidence,
    result_json: ?[]const u8,
    bundle: @import("../keys.zig").StoredKey,
    installations: []const commitments.Installation,
    rebases: u32,
    result: ?Owned(attempt.Outcome) = null,
    cause: ?Error = null,

    fn clear(final: *Finalize) void {
        if (final.result) |*owned| owned.deinit();
        final.result = null;
    }

    fn run(context: ?*anyopaque, tx: *Tx) db.DatabaseError!void {
        const final: *Finalize = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        final.clear();
        final.cause = null;
        var arena: std.heap.ArenaAllocator = .init(final.allocator);
        defer arena.deinit();
        final.apply(tx, arena.allocator()) catch |err| switch (err) {
            error.OutOfMemory,
            error.Canceled,
            error.Busy,
            error.Constraint,
            error.DatabaseIo,
            error.Schema,
            error.UnsupportedBackend,
            error.UnknownDatabaseFailure,
            error.RollbackFailed,
            error.PublicationFailed,
            error.InvalidStatement,
            error.InvalidTransaction,
            => |cause| return cause,
            else => |refusal| {
                final.cause = refusal;
                return error.InvalidStatement;
            },
        };
    }

    fn apply(final: *Finalize, tx: *Tx, arena: Allocator) Error!void {
        var checked = try final.store.applyInTransaction(tx, arena, final.invocation, .{
            .boundary_check = .{ .authority = final.authority, .prepared = final.prepared },
        });
        defer checked.deinit();
        if (checked.value != .observed) return error.PreparationNotAdmitted;
        try checkAdmitted(checked.value.observed, final.prepared);
        if (!attempt.boundary.CopyBackReference.sameOptional(checked.value.observed.copy_back, final.escrow)) return error.CopyBackReceiptMismatch;
        const step = checked.value.observed.step_key_digest;
        try final.audit(tx, arena, final.authority.owner, step);
        final.result = try final.store.applyInTransaction(tx, final.allocator, final.invocation, .{
            .boundary_finish = .{
                .authority = final.authority,
                .prepared = final.prepared,
                .escrow = final.escrow,
                .result = .{ .success = .{ .result_json = final.result_json, .evidence = final.evidence } },
            },
        });
        if (final.result.?.value != .finished) return error.PreparationNotAdmitted;
    }

    fn audit(final: *const Finalize, tx: *Tx, allocator: Allocator, owner: runs.OwnerId, step: [64]u8) Error!void {
        const call = final.invocation;
        const sink = final.store.history;
        const bundle = final.bundle.text();
        const cache_key = call.cache_key orelse step;
        const lineage = try provenance.journalLineage(allocator, call.run);
        const meta = try provenance.object(allocator, &.{ .{ "lineageId", str(lineage) }, .{ "cacheKey", str(&cache_key) } });
        const source = try std.fmt.allocPrint(allocator, "{s}:attempt:{s}:{d}", .{ sink.source, &step, call.number });
        var changed: std.json.Array = .init(allocator);
        for (final.installations) |entry| if (!std.meta.eql(entry.before, entry.after)) try changed.append(str(entry.path));
        const captured = try provenance.object(allocator, &.{
            .{ "runId", str(call.run) },
            .{ "stepKeyDigest", str(&step) },
            .{ "attempt", .{ .integer = call.number } },
            .{ "bundleIdentity", str(&bundle) },
            .{ "changedPaths", .{ .array = changed } },
            .{ "deviations", .{ .array = .init(allocator) } },
        });
        _ = try sink.store.appendInTransaction(tx, allocator, .{
            .run_id = call.run,
            .source_id = try std.fmt.allocPrint(allocator, "{s}:diff-bundle:{s}", .{ source, &bundle }),
            .source_seq = 0,
            .event_type = "flows.engine.diff-bundle-captured",
            .payload = captured,
            .meta = meta,
        }, .{ .owned = owner }, sink.services);
        const installed = try provenance.object(allocator, &.{
            .{ "runId", str(call.run) },
            .{ "stepKeyDigest", str(&step) },
            .{ "attempt", .{ .integer = call.number } },
            .{ "bundleIdentity", str(&bundle) },
            .{ "rebases", .{ .integer = final.rebases } },
            .{ "queued", .{ .array = .init(allocator) } },
            .{ "dispatched", .{ .array = .init(allocator) } },
        });
        _ = try sink.store.appendInTransaction(tx, allocator, .{
            .run_id = call.run,
            .source_id = try std.fmt.allocPrint(allocator, "{s}:copy-back:{s}", .{ source, &bundle }),
            .source_seq = 0,
            .event_type = "flows.engine.copy-back-settled",
            .payload = installed,
            .meta = meta,
        }, .{ .owned = owner }, sink.services);
    }
};

fn str(text: []const u8) Json {
    return .{ .string = text };
}

fn same(first: []const u8, second: []const u8) bool {
    return std.mem.eql(u8, first, second);
}
