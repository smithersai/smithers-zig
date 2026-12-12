//! The sole filesystem capability of a frozen, private sandbox workspace.
const std = @import("std");
const artifacts = @import("../artifacts.zig");
const boundary = @import("action_boundary.zig");
const attempt = @import("action_attempt.zig");
const crypto = @import("../crypto.zig");
const native = @import("step_boundary_native.zig");
const manifest = @import("step_boundary_native_wire.zig");
const tree = @import("step_boundary_tree.zig");
const snapshot = @import("step_boundary_tree_snapshot.zig");
const receipt = @import("step_boundary_tree_receipt.zig");
const file = @import("step_boundary_mediation_fs.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = Io.Dir;
const wire = receipt.commitments;
const Node = @FieldType(snapshot.Entry, "node");
pub const Error = receipt.Error || file.Error || artifacts.ArtifactStoreError || error{
    MediationClosed,
    MediationAuthorityLost,
    MediationLimit,
    MediationLedgerUnavailable,
    UnsupportedWorkspaceOperation,
};

pub const Phase = enum { opening, operation, frozen };

/// The runtime owns this lifetime. It withholds every raw workspace handle
/// and alternative filesystem route, mounts the workspace privately, and
/// freezes all clients before approving `frozen`. A private pathname or a
/// claim made by the guest is insufficient to supply this service.
pub const Exclusivity = struct {
    context: ?*anyopaque,
    check: *const fn (?*anyopaque, Io, Dir, wire.Stamp, Phase) (Io.Cancelable || error{MediationAuthorityLost})!void,
};

pub const Binding = struct {
    request: boundary.Request,
    prepared: boundary.Prepared,
    destination: snapshot.Identity,
};

pub const Options = struct {
    workspace: native.Workspace,
    exclusivity: Exclusivity,
    settlement: receipt.Store,
    ledger: *const Ledger,
    limits: snapshot.Limits = .{},
    /// Bounds successful read/write bytes returned or accepted in the session.
    transfer_bytes: usize = 64 * 1024 * 1024,
};

/// Snapshot, exact terminal JSON, and trace storage are borrowed from the
/// broker. Keep it alive until copy-back and receipt settlement have finished.
pub const Sealed = struct {
    input: receipt.Input,
    reference: [69]u8,
};

/// The backing pointer remains stable across calls. Guest transport code may
/// invoke only read, probe, list, write, and remove, never open or seal.
pub const Broker = struct {
    allocator: Allocator,
    io: Io,
    options: Options,
    binding: Binding,
    scope: tree.Scope,
    dispatch: wire.Stamp,
    storage: std.heap.ArenaAllocator,
    gate: Io.Mutex = .init,
    state: enum { opening, running, frozen, sealed, refused } = .opening,
    before: ?tree.Snapshot = null,
    after: ?tree.Snapshot = null,
    live: std.StringHashMapUnmanaged(Node) = .empty,
    spellings: std.StringHashMapUnmanaged([]const u8) = .empty,
    events: std.ArrayList(tree.Event) = .empty,
    live_bytes: usize = 0,
    path_remaining: usize,
    transfer_remaining: usize,
    inspection_remaining: usize,
    work_remaining: usize,

    pub fn open(allocator: Allocator, io: Io, options: Options, binding: Binding) Error!*Broker {
        const request = binding.request;
        const store = options.settlement.boundary_store;
        const limits = options.settlement.tree_limits;
        if (store.attempts.history.store.writer != store.publisher.journal_store.writer or
            binding.destination.inode == 0 or request.invocation.tier != .sealed or request.descriptor.mode != .hard or
            !binding.prepared.valid() or binding.prepared.mode != .hard or !binding.prepared.read_set_verified or
            binding.prepared.generation != request.fence.generation or request.invocation.number == 0 or
            !same(request.invocation.run, request.fence.scope.execution) or !same(request.invocation.flow, request.fence.scope.flow) or
            !boundary.validDescriptor(request.descriptor, store.canonical_path)) return error.InvalidReceiptRequest;
        for (request.descriptor.writes) |entry| if (entry != .path or !snapshot.validName(entry.path)) return error.InvalidReceiptRequest;
        for (request.descriptor.reads) |entry| if (!snapshot.validName(entry.path)) return error.InvalidReceiptRequest;
        for (request.descriptor.removes) |path| if (!snapshot.validName(path)) return error.InvalidReceiptRequest;
        try options.limits.validate();
        if (options.transfer_bytes > 128 * 1024 * 1024 or limits.entries > 4096 or limits.events > 65_536 or
            limits.transcript_path_bytes > 8 * 1024 * 1024 or limits.comparison_work > 4_000_000) return error.MediationLimit;
        try options.ledger.check(io, options.workspace);
        const hash = store.attempts.history.services.digest;
        const key = request.invocation.key.encode() catch return error.InvalidReceiptRequest;
        const step = try hash.digest(&key);
        const broker = try allocator.create(Broker);
        errdefer allocator.destroy(broker);
        broker.* = .{
            .allocator = allocator,
            .io = io,
            .options = options,
            .binding = binding,
            .scope = .{ .dispatch_digest = step, .generation = request.fence.generation, .attempt = request.invocation.number },
            .dispatch = undefined,
            .storage = .init(allocator),
            .path_remaining = limits.transcript_path_bytes,
            .transfer_remaining = options.transfer_bytes,
            .inspection_remaining = options.transfer_bytes,
            .work_remaining = limits.comparison_work,
        };
        errdefer broker.release();
        const arena = broker.storage.allocator();
        const descriptor = try store.descriptorDigest(arena, request.descriptor);
        if (!same(&descriptor, &binding.prepared.descriptor_digest)) return error.PreparationNotAdmitted;
        broker.binding = try copyBinding(arena, binding);
        broker.dispatch = try wire.dispatch(arena, hash, request, binding.prepared, store.attempts.history.source, step, binding.destination);
        try broker.checkAdmitted(arena);
        broker.before = try broker.view().capture(allocator, io, broker.scope, .before);
        const seeded = &broker.before.?;
        if (std.meta.eql(seeded.root, binding.destination) or seeded.entries.len > broker.entryLimit()) return error.InvalidReceiptRequest;
        for (seeded.entries) |entry| {
            _ = try broker.ownPath(entry.path);
            try broker.live.put(arena, entry.path, entry.node);
            if (entry.node == .file) broker.live_bytes += entry.node.file.size;
        }
        broker.state = .running;
        return broker;
    }

    /// Drop after the runtime has disconnected all clients and released any
    /// borrowed Sealed values. The independently durable receipt survives.
    pub fn deinit(broker: *Broker) void {
        const allocator = broker.allocator;
        broker.release();
        allocator.destroy(broker);
    }

    /// The passed allocator owns returned bytes. Null is the recorded
    /// observation that the workspace has no file at this name.
    pub fn read(broker: *Broker, allocator: Allocator, path: []const u8) Error!?[]u8 {
        try broker.lockOperation(path, false);
        defer broker.gate.unlock(broker.io);
        errdefer broker.state = .refused;
        const name = try broker.reserve(path);
        const current = broker.live.get(path);
        if (current) |node| if (node != .file) return error.UnsupportedWorkspaceOperation;
        const limit = @min(broker.options.limits.file_bytes, broker.transfer_remaining);
        const bytes = try broker.options.workspace.read(allocator, broker.io, broker.before.?.root, path, limit);
        errdefer if (bytes) |content| allocator.free(content);
        const measured = if (bytes) |content| try broker.digest().hash(content) else null;
        const expected: ?[32]u8 = if (current) |node| node.file.digest else null;
        if (!std.meta.eql(measured, expected) or (bytes != null and bytes.?.len != current.?.file.size)) return error.WorkspaceChanged;
        try broker.check(.operation);
        if (bytes) |content| broker.transfer_remaining -= content.len;
        broker.events.appendAssumeCapacity(.{ .read = .{ .path = name, .digest = measured } });
        return bytes;
    }

    pub fn probe(broker: *Broker, path: []const u8) Error!bool {
        try broker.lockOperation(path, true);
        defer broker.gate.unlock(broker.io);
        errdefer broker.state = .refused;
        const name = try broker.reserve(path);
        const exists = name.len == 0 or broker.live.contains(name);
        try broker.check(.operation);
        broker.events.appendAssumeCapacity(.{ .presence = .{ .path = name, .observation = if (exists) .present else .absent } });
        return exists;
    }

    /// The caller owns both the array and its copied names.
    pub fn list(broker: *Broker, allocator: Allocator, path: []const u8) Error![][]u8 {
        try broker.lockOperation(path, true);
        defer broker.gate.unlock(broker.io);
        errdefer broker.state = .refused;
        const name = try broker.reserve(path);
        if (name.len != 0) {
            const node = broker.live.get(name) orelse {
                const empty = try allocator.alloc([]u8, 0);
                errdefer allocator.free(empty);
                try broker.check(.operation);
                broker.events.appendAssumeCapacity(.{ .presence = .{ .path = name, .observation = .absent } });
                return empty;
            };
            if (node != .directory) return error.UnsupportedWorkspaceOperation;
        }
        if (broker.live.count() > broker.work_remaining) return error.MediationLimit;
        broker.work_remaining -= broker.live.count();
        var observed: std.ArrayList([]const u8) = .empty;
        errdefer observed.deinit(broker.storage.allocator());
        var iter = broker.live.keyIterator();
        while (iter.next()) |child| {
            try broker.io.checkCancel();
            if (!same(std.fs.path.dirnamePosix(child.*) orelse "", name)) continue;
            const basename = std.fs.path.basenamePosix(child.*);
            if (basename.len > broker.path_remaining) return error.MediationLimit;
            broker.path_remaining -= basename.len;
            try observed.append(broker.storage.allocator(), basename);
        }
        std.mem.sortUnstable([]const u8, observed.items, {}, less);
        const names = try allocator.alloc([]u8, observed.items.len);
        errdefer allocator.free(names);
        var copied: usize = 0;
        errdefer for (names[0..copied]) |child| allocator.free(child);
        for (names, observed.items) |*destination, child| {
            destination.* = try allocator.dupe(u8, child);
            copied += 1;
        }
        try broker.check(.operation);
        broker.events.appendAssumeCapacity(.{ .list = .{ .path = name, .entries = observed.items } });
        return names;
    }

    pub fn write(broker: *Broker, path: []const u8, bytes: []const u8) Error!void {
        try broker.lockOperation(path, false);
        defer broker.gate.unlock(broker.io);
        errdefer broker.state = .refused;
        const name = try broker.reserve(path);
        if (std.fs.path.dirnamePosix(name)) |parent| {
            const node = broker.live.get(parent) orelse return error.MissingWorkspaceParent;
            if (node != .directory) return error.UnsupportedWorkspaceOperation;
        }
        const current = broker.live.get(name);
        if (current) |node| {
            if (node != .file) return error.UnsupportedWorkspaceOperation;
            try broker.checkPreimage(name, node.file);
        } else if (broker.live.count() == broker.entryLimit()) return error.MediationLimit;
        const old_size = if (current) |node| node.file.size else 0;
        const retained = broker.live_bytes - old_size;
        if (bytes.len > broker.transfer_remaining or bytes.len > broker.options.limits.file_bytes or
            bytes.len > broker.options.limits.total_file_bytes - retained) return error.MediationLimit;
        const mode: u9 = if (current) |node| node.file.mode else switch (broker.options.settlement.tree_limits.create_mode) {
            .private => 0o600,
            .ordinary => 0o644,
        };
        const measured = try broker.digest().hash(bytes);
        try broker.live.ensureUnusedCapacity(broker.storage.allocator(), 1);
        try broker.workspace().write(broker.io, name, bytes, mode, current != null);
        try broker.check(.operation);
        broker.live.putAssumeCapacity(name, .{ .file = .{ .digest = measured, .size = bytes.len, .mode = mode } });
        broker.live_bytes = retained + bytes.len;
        broker.transfer_remaining -= bytes.len;
        broker.events.appendAssumeCapacity(.{ .write = .{ .path = name, .digest = measured, .size = bytes.len } });
    }

    pub fn remove(broker: *Broker, path: []const u8) Error!void {
        try broker.lockOperation(path, false);
        defer broker.gate.unlock(broker.io);
        errdefer broker.state = .refused;
        const name = try broker.reserve(path);
        if (broker.live.get(name)) |node| {
            if (node != .file) return error.UnsupportedWorkspaceOperation;
            try broker.checkPreimage(name, node.file);
            try broker.workspace().remove(broker.io, name, node.file.mode);
            broker.live_bytes -= node.file.size;
            _ = broker.live.remove(name);
        }
        try broker.check(.operation);
        broker.events.appendAssumeCapacity(.{ .remove = name });
    }

    /// The trusted runtime supplies the already authenticated terminal value
    /// after disconnecting the last guest operation. A failed freeze or
    /// structural assessment refuses the whole run and emits no credential.
    pub fn seal(broker: *Broker, result_json: ?[]const u8) Error!Sealed {
        try broker.gate.lock(broker.io);
        defer broker.gate.unlock(broker.io);
        if (broker.state != .running) return error.MediationClosed;
        broker.state = .frozen;
        errdefer broker.state = .refused;
        const arena = broker.storage.allocator();
        try broker.check(.frozen);
        if (result_json) |raw| {
            var parsed = try attempt.cause.parseJson(arena, raw, true);
            defer parsed.deinit();
        }
        broker.after = try broker.view().capture(broker.allocator, broker.io, broker.scope, .after);
        try broker.checkAdmitted(arena);
        const captured = try broker.materialized();
        const input: receipt.Input = .{
            .request = broker.binding.request,
            .prepared = broker.binding.prepared,
            .destination = broker.binding.destination,
            .before = &broker.before.?,
            .after = &broker.after.?,
            .trace = .{ .scope = broker.scope, .events = broker.events.items },
            .captured = captured.evidence,
            .result_json = if (result_json) |raw| try arena.dupe(u8, raw) else null,
        };
        const claims = try broker.options.settlement.describe(broker.allocator, broker.io, input);
        if (!same(&broker.dispatch, &claims.mediation.dispatch)) return error.MediationAuthorityLost;
        try broker.retain(captured.outputs);
        try broker.check(.frozen);
        const reference = try broker.options.ledger.issue(arena, broker.io, broker.options.workspace, claims.mediation);
        broker.state = .sealed;
        return .{ .input = input, .reference = reference };
    }

    fn release(broker: *Broker) void {
        if (broker.before) |*before| before.deinit();
        if (broker.after) |*after| after.deinit();
        broker.storage.deinit();
    }

    fn entryLimit(broker: *const Broker) usize {
        return @min(broker.options.limits.entries, broker.options.settlement.tree_limits.entries);
    }

    fn workspace(broker: *const Broker) file.Workspace {
        return .{ .workspace = broker.options.workspace, .root = broker.before.?.root, .depth = broker.options.limits.depth };
    }

    fn digest(broker: *const Broker) crypto.Digest {
        return broker.options.settlement.boundary_store.attempts.history.services.digest;
    }

    fn view(broker: *Broker) tree.View {
        return .{
            .workspace = broker.options.workspace,
            .lease = .{ .context = broker, .check = frozenView },
            .limits = broker.options.limits,
            .digest = broker.digest(),
        };
    }

    fn check(broker: *const Broker, phase: Phase) Error!void {
        try broker.io.checkCancel();
        const access = broker.options.exclusivity;
        try access.check(access.context, broker.io, broker.options.workspace.root, broker.dispatch, phase);
    }

    fn lockOperation(broker: *Broker, path: []const u8, allow_root: bool) Error!void {
        try broker.gate.lock(broker.io);
        errdefer broker.gate.unlock(broker.io);
        if (broker.state != .running) return error.MediationClosed;
        if (!(allow_root and path.len == 0) and !snapshot.validName(path)) return error.InvalidWorkspacePath;
        broker.check(.operation) catch |err| {
            broker.state = .refused;
            return err;
        };
    }

    fn reserve(broker: *Broker, path: []const u8) Error![]const u8 {
        const limit = broker.options.settlement.tree_limits;
        if (broker.events.items.len >= limit.events or path.len > broker.path_remaining) return error.MediationLimit;
        const name = try broker.ownPath(path);
        try broker.events.ensureUnusedCapacity(broker.storage.allocator(), 1);
        broker.path_remaining -= name.len;
        return name;
    }

    fn ownPath(broker: *Broker, path: []const u8) Error![]const u8 {
        var folded: [4096]u8 = undefined;
        const lower = std.ascii.lowerString(folded[0..path.len], path);
        if (broker.spellings.get(lower)) |existing| {
            if (!same(existing, path)) return error.InvalidWorkspacePath;
            return existing;
        }
        const arena = broker.storage.allocator();
        const name = try arena.dupe(u8, path);
        try broker.spellings.put(arena, try arena.dupe(u8, lower), name);
        return name;
    }

    fn checkAdmitted(broker: *const Broker, allocator: Allocator) Error!void {
        const store = broker.options.settlement.boundary_store;
        const request = broker.binding.request;
        const held = try store.publisher.capture(request.fence.scope);
        if (held.generation != request.fence.generation) return error.GenerationChanged;
        var attempt_view = try store.attempts.apply(allocator, request.invocation, .observe);
        defer attempt_view.deinit();
        if (attempt_view.value != .observed or attempt_view.value.observed.state != .running) return error.PreparationNotAdmitted;
        const prepared = attempt_view.value.observed.preparation orelse return error.PreparationNotAdmitted;
        if (!prepared.eql(broker.binding.prepared)) return error.PreparationNotAdmitted;
    }

    fn checkPreimage(broker: *Broker, path: []const u8, expected: snapshot.File) Error!void {
        if (expected.size > broker.inspection_remaining) return error.MediationLimit;
        const bytes = (try broker.options.workspace.read(broker.allocator, broker.io, broker.before.?.root, path, expected.size)) orelse
            return error.WorkspaceChanged;
        defer broker.allocator.free(bytes);
        if (bytes.len != expected.size or !same(&(try broker.digest().hash(bytes)), &expected.digest)) return error.WorkspaceChanged;
        broker.inspection_remaining -= bytes.len;
    }

    fn materialized(broker: *Broker) Error!struct { evidence: boundary.Evidence, outputs: []const manifest.Output } {
        const arena = broker.storage.allocator();
        const descriptor = broker.binding.request.descriptor;
        const outputs = try arena.alloc(manifest.Output, descriptor.writes.len + descriptor.removes.len);
        const entries = broker.after.?.entries;
        for (descriptor.writes, outputs[0..descriptor.writes.len]) |write_entry, *output| {
            const actual = find(entries, write_entry.path) orelse return error.IneligibleAssessment;
            if (actual != .file) return error.IneligibleAssessment;
            output.* = .{ .path = write_entry.path, .digest = .{ .bytes = actual.file.digest }, .size_bytes = actual.file.size };
        }
        for (descriptor.removes, outputs[descriptor.writes.len..]) |name, *output| {
            if (find(entries, name) != null) return error.IneligibleAssessment;
            output.* = .{ .path = name };
        }
        std.mem.sortUnstable(manifest.Output, outputs, {}, lessOutput);
        return .{
            .outputs = outputs,
            .evidence = .{
                .declared_outputs = try manifest.materialized(arena, outputs),
                .diff_identity = try manifest.diffIdentity(arena, broker.digest(), outputs),
                .proof = .partial,
            },
        };
    }

    fn retain(broker: *const Broker, outputs: []const manifest.Output) Error!void {
        const capture = broker.options.settlement.capture;
        const rt = artifacts.runtime(broker.io, broker.digest());
        var remaining = capture.limits.scan_bytes;
        for (outputs) |output| {
            const expected = output.digest orelse continue;
            const size = output.size_bytes orelse return error.WorkspaceChanged;
            if (size > remaining or size > capture.limits.file_bytes) return error.MediationLimit;
            const bytes = (try broker.options.workspace.read(broker.allocator, broker.io, broker.after.?.root, output.path, size)) orelse return error.WorkspaceChanged;
            defer broker.allocator.free(bytes);
            if (bytes.len != size or !same(&(try broker.digest().hash(bytes)), &expected.bytes)) return error.WorkspaceChanged;
            const stored = try capture.store.put(rt, broker.allocator, bytes);
            if (!stored.eql(expected)) return error.UnverifiedArtifact;
            remaining -= bytes.len;
        }
    }
};

fn frozenView(context: ?*anyopaque, io: Io, dir: Dir, scope: tree.Scope, phase: snapshot.Phase) (Io.Cancelable || error{UnsupportedBoundary})!void {
    const broker: *Broker = @ptrCast(@alignCast(context orelse return error.UnsupportedBoundary));
    if (dir.handle != broker.options.workspace.root.handle or !std.meta.eql(scope, broker.scope) or
        (phase == .before and broker.state != .opening) or (phase == .after and broker.state != .frozen)) return error.UnsupportedBoundary;
    const policy = broker.options.exclusivity;
    policy.check(policy.context, io, dir, broker.dispatch, if (phase == .before) .opening else .frozen) catch |err|
        return if (err == error.Canceled) error.Canceled else error.UnsupportedBoundary;
}

fn copyBinding(allocator: Allocator, original: Binding) Allocator.Error!Binding {
    var value = original;
    value.request.invocation.run = try allocator.dupe(u8, original.request.invocation.run);
    value.request.invocation.flow = try allocator.dupe(u8, original.request.invocation.flow);
    value.request.fence.scope.execution = value.request.invocation.run;
    value.request.fence.scope.flow = value.request.invocation.flow;
    value.request.fence.scope.owner.host_id = try allocator.dupe(u8, original.request.fence.scope.owner.host_id);
    value.request.fence.scope.owner.nonce = try allocator.dupe(u8, original.request.fence.scope.owner.nonce);
    const reads = try allocator.dupe(boundary.Read, original.request.descriptor.reads);
    for (reads) |*item| {
        item.path = try allocator.dupe(u8, item.path);
        item.digest = try allocator.dupe(u8, item.digest);
    }
    const writes = try allocator.dupe(std.meta.Child(@FieldType(boundary.Descriptor, "writes")), original.request.descriptor.writes);
    for (writes) |*item| item.path = try allocator.dupe(u8, item.path);
    const removes = try allocator.dupe([]const u8, original.request.descriptor.removes);
    for (removes) |*name| name.* = try allocator.dupe(u8, name.*);
    value.request.descriptor = .{ .mode = .hard, .reads = reads, .writes = writes, .removes = removes };
    value.prepared = try original.prepared.copy(allocator);
    return value;
}

fn find(entries: []const snapshot.Entry, path: []const u8) ?Node {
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

fn less(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.order(u8, a, b) == .lt;
}

fn lessOutput(_: void, a: manifest.Output, b: manifest.Output) bool {
    return less({}, a.path, b.path);
}

fn same(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

/// This store is the authentication capability. It is a dedicated mode-private
/// local CAS writable only by the mediator and kept outside the guest and seed
/// tree. Never share it with artifact uploaders or accept receipt bytes from
/// the guest. The verifier reopens the recorded bytes by content address.
pub const Ledger = struct {
    store: *artifacts.filesystem.FileStore,
    digest: crypto.Digest,

    const prefix = "med1_";
    const version = "SM-MEDIATION/1\x00";
    const byte_count = version.len + 64 * 5 + 1;
    const probe = @import("../jj_wasm/simple/workspace_capture/posix.zig").Reader{};

    pub fn verify(context: ?*anyopaque, allocator: Allocator, io: Io, reference: []const u8) receipt.VerifyError!wire.Mediation {
        const ledger: *const Ledger = @ptrCast(@alignCast(context orelse return error.ReceiptUnavailable));
        if (!std.mem.startsWith(u8, reference, prefix)) return error.UnauthenticatedReceipt;
        const address = artifacts.Digest.parse(reference[prefix.len..]) catch return error.UnauthenticatedReceipt;
        _ = ledger.privateRoot(io) catch |err| return ledgerError(err);
        const rt = artifacts.runtime(io, ledger.digest);
        const stored = ledger.store.store().getAddress(rt, allocator, address) catch |err| return ledgerError(err);
        const bytes = switch (stored) {
            .found => |bytes| bytes,
            .missing => return error.ReceiptUnavailable,
            .corruption => return error.UnauthenticatedReceipt,
        };
        defer allocator.free(bytes);
        if (!same(&(ledger.digest.hash(bytes) catch |err| return ledgerError(err)), &address.bytes)) return error.UnauthenticatedReceipt;
        return unpack(bytes);
    }

    fn issue(ledger: *const Ledger, allocator: Allocator, io: Io, workspace: native.Workspace, record: wire.Mediation) Error![69]u8 {
        try ledger.check(io, workspace);
        if (record.effect_count != 0) return error.MediationAuthorityLost;
        const optional = if (record.result) |value| [_]u8{1} ++ value else [_]u8{0} ++ @as([64]u8, @splat(0));
        const bytes = version.* ++ record.dispatch ++ record.before_tree ++ record.after_tree ++ record.transcript ++ optional;
        const address = try ledger.store.store().put(artifacts.runtime(io, ledger.digest), allocator, &bytes);
        return prefix.* ++ address.text();
    }

    fn unpack(bytes: []const u8) receipt.VerifyError!wire.Mediation {
        if (bytes.len != byte_count or !same(bytes[0..version.len], version)) return error.UnauthenticatedReceipt;
        const body = bytes[version.len..];
        const dispatch = try stamp(body[0..64]);
        const before = try stamp(body[64..128]);
        const after = try stamp(body[128..192]);
        const transcript = try stamp(body[192..256]);
        const data = body[257..][0..64];
        const result: ?wire.Stamp = switch (body[256]) {
            0 => if (std.mem.allEqual(u8, data, 0)) null else return error.UnauthenticatedReceipt,
            1 => try stamp(data),
            else => return error.UnauthenticatedReceipt,
        };
        return .{ .dispatch = dispatch, .before_tree = before, .after_tree = after, .transcript = transcript, .result = result, .effect_count = 0 };
    }

    fn stamp(bytes: []const u8) receipt.VerifyError!wire.Stamp {
        return crypto.parseDigest(bytes) catch error.UnauthenticatedReceipt;
    }

    fn privateRoot(ledger: *const Ledger, io: Io) Error!snapshot.Identity {
        if (ledger.store.options.durability != .required or
            (ledger.store.options.max_blob_bytes.toInt() orelse return error.MediationLedgerUnavailable) != byte_count)
            return error.MediationLedgerUnavailable;
        const info = probe.stat(probe.context, io, ledger.store.root.handle, null) catch |err| return switch (err) {
            error.Canceled => error.Canceled,
            else => error.MediationLedgerUnavailable,
        };
        if (info.kind != .directory or info.mode & 0o077 != 0) return error.MediationLedgerUnavailable;
        return .{ .device = info.device, .mount = info.mount, .inode = info.inode };
    }

    fn check(ledger: *const Ledger, io: Io, workspace: native.Workspace) Error!void {
        const root = try ledger.privateRoot(io);
        if (std.meta.eql(root, try workspace.identity(io))) return error.MediationLedgerUnavailable;
    }

    pub fn options() artifacts.filesystem.Options {
        return .{ .max_blob_bytes = .limited(byte_count) };
    }
};

fn ledgerError(err: anyerror) receipt.VerifyError {
    return switch (err) {
        error.OutOfMemory, error.Canceled => |problem| @errorCast(problem),
        else => error.ReceiptUnavailable,
    };
}
