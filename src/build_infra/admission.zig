//! Cache worker method, credential, namespace and in-flight admission.
const std = @import("std");
const crypto = @import("../crypto.zig");
const policy = @import("policy.zig");

const Allocator = std.mem.Allocator;
const Text = []const u8;

pub const contract = "result-only-v1";
pub const max_key_bytes = 512;
pub const max_run_id_bytes = 512;
pub const max_target_bytes = 8192;
pub const safe_integer = 9_007_199_254_740_991;

pub const Error = Allocator.Error || std.Io.Cancelable || error{DependencyFailed};
pub const ConfigError = Allocator.Error || policy.ConfigError || error{InvalidNamespace};
pub const BudgetRoute = enum { request, find_missing };

pub const Budget = struct {
    context: ?*anyopaque,
    charge: *const fn (?*anyopaque, std.Io, [32]u8, BudgetRoute) Error!bool,
};

pub const RateLimit = struct {
    context: ?*anyopaque,
    charge_key: *const fn (?*anyopaque, std.Io, Text) Error!bool,
};

pub const StageBudget = struct {
    allocator: Allocator,
    stage: Text,
    request: RateLimit,
    find_missing: RateLimit,

    pub fn service(adapter: *StageBudget) Budget {
        return .{ .context = adapter, .charge = charge };
    }

    fn charge(context: ?*anyopaque, io: std.Io, key: [32]u8, route: BudgetRoute) Error!bool {
        const adapter: *const StageBudget = @ptrCast(@alignCast(context orelse return error.DependencyFailed));
        const rate = if (route == .request) adapter.request else adapter.find_missing;
        const scoped = try policy.budgetKey(adapter.allocator, adapter.stage, key);
        defer adapter.allocator.free(scoped);
        return rate.charge_key(rate.context, io, scoped);
    }
};

pub const Limits = struct {
    request: usize = 64,
    action_publication: usize = 4,
    find_missing: usize = 8,
    artifact_transfer: usize = 2,
    artifact_read: usize = 16,
};

const Slot = enum(u3) { request, action_publication, find_missing, artifact_transfer, artifact_read };

/// Keep one instance across cache handler or credential rotations.
pub const State = struct {
    mutex: std.Io.Mutex = .init,
    counts: [5]usize = @splat(0),
    limits: Limits = .{},

    fn take(state: *State, io: std.Io, slot: Slot) std.Io.Cancelable!bool {
        try state.mutex.lock(io);
        defer state.mutex.unlock(io);
        const counter = &state.counts[@backingInt(slot)];
        const maximum = switch (slot) {
            inline else => |field| @field(state.limits, @tagName(field)),
        };
        if (counter.* >= maximum) return false;
        counter.* += 1;
        return true;
    }
};

const Lease = struct {
    state: *State,
    io: std.Io,
    root: bool = false,
    route: ?Slot = null,

    fn release(lease: *Lease) void {
        if (!lease.root and lease.route == null) return;
        const state = lease.state;
        state.mutex.lockUncancelable(lease.io);
        defer state.mutex.unlock(lease.io);
        if (lease.root) state.counts[@backingInt(Slot.request)] -= 1;
        if (lease.route) |slot| state.counts[@backingInt(slot)] -= 1;
        lease.root = false;
        lease.route = null;
    }

    fn add(lease: *Lease, slot: Slot) std.Io.Cancelable!bool {
        if (!try lease.state.take(lease.io, slot)) return false;
        lease.route = slot;
        return true;
    }
};

pub const Request = struct {
    method: std.http.Method,
    target: Text,
    authorization: ?Text = null,
};

pub const Fence = struct { run_id: Text, event_seq: u64 };
pub const Action = struct { key: Text, op: enum { read, publish, delete }, fence: ?Fence = null };
pub const Artifact = struct { digest: [64]u8, op: enum { read, probe, publish } };

pub const Route = union(enum) {
    health: enum { read, probe },
    action: Action,
    artifact: Artifact,
    find_missing,
};

pub const Refusal = struct {
    status: u16,
    reason: enum {
        unauthorized,
        forbidden,
        invalid_path,
        invalid_key,
        invalid_digest,
        invalid_fence,
        method_not_allowed,
        busy,
        rate_limited,
        missing,
        unsupported_provenance,
    },
    allow: ?Text = null,
};

pub const Authorized = struct {
    arena: std.heap.ArenaAllocator,
    lease: Lease,
    route: Route,

    /// Keep the admission until the response stream settles.
    pub fn deinit(receipt: *Authorized) void {
        receipt.lease.release();
        receipt.arena.deinit();
        receipt.* = undefined;
    }
};

pub const Outcome = union(enum) { authorized: Authorized, refused: Refusal };

const Presented = struct {
    kind: enum { read, write },
    digest: [32]u8,
};

pub const Authorizer = struct {
    digest: crypto.Digest,
    verifiers: policy.Verifiers,
    namespace_bytes: [max_key_bytes]u8,
    namespace_len: usize,
    budget: ?Budget,

    pub fn init(
        digest: crypto.Digest,
        verifiers: policy.Verifiers,
        read_namespace: Text,
        budget: ?Budget,
    ) ConfigError!Authorizer {
        if (std.crypto.timing_safe.eql([32]u8, verifiers.read, verifiers.write)) return error.SameVerifiers;
        if (read_namespace.len > 0) {
            if (read_namespace.len < 2 or read_namespace.len > max_key_bytes or
                !std.mem.endsWith(u8, read_namespace, "/")) return error.InvalidNamespace;
            for (read_namespace[0 .. read_namespace.len - 1]) |byte| {
                if (!std.ascii.isAlphanumeric(byte) and byte != '_' and byte != '-') return error.InvalidNamespace;
            }
        }
        var namespace: [max_key_bytes]u8 = @splat(0);
        @memcpy(namespace[0..read_namespace.len], read_namespace);
        return .{
            .digest = digest,
            .verifiers = verifiers,
            .namespace_bytes = namespace,
            .namespace_len = read_namespace.len,
            .budget = budget,
        };
    }

    pub fn admit(
        auth: Authorizer,
        allocator: Allocator,
        io: std.Io,
        slots: *State,
        request: Request,
    ) Error!Outcome {
        if (request.target.len == 0 or request.target.len > max_target_bytes or request.target[0] != '/' or
            containsControls(request.target) or std.mem.findScalar(u8, request.target, '#') != null)
            return refused(400, .invalid_path);
        const path, const query = std.mem.cutScalar(u8, request.target, '?') orelse .{ request.target, "" };
        var arena = std.heap.ArenaAllocator.init(allocator);
        var lease: Lease = .{ .state = slots, .io = io };
        var retained = false;
        defer if (!retained) {
            lease.release();
            arena.deinit();
        };

        if (policy.equal(path, "/healthz")) {
            if (request.method != .GET and request.method != .HEAD) return methodRefused("GET, HEAD");
            retained = true;
            return .{ .authorized = .{
                .arena = arena,
                .lease = lease,
                .route = .{ .health = if (request.method == .HEAD) .probe else .read },
            } };
        }
        if (!try slots.take(io, .request)) return refused(503, .busy);
        lease.root = true;
        const credential = (try auth.present(request.authorization)) orelse return refused(401, .unauthorized);
        if ((request.method == .PUT or request.method == .DELETE) and credential.kind != .write)
            return refused(403, .forbidden);
        if (!try auth.charge(io, credential, .request)) return refused(429, .rate_limited);

        var segments = std.mem.splitScalar(u8, path[1..], '/');
        const family = segments.first();
        const encoded = segments.next() orelse return refused(404, .missing);
        if (segments.next() != null) return refused(404, .missing);
        const read_namespace = auth.namespace_bytes[0..auth.namespace_len];
        const restricted = credential.kind == .read and read_namespace.len > 0;
        const action_cache = policy.equal(family, "ac");
        const artifact_cache = policy.equal(family, "cas");
        if (!action_cache and !artifact_cache) return refused(404, .missing);
        if (restricted and artifact_cache) return refused(403, .forbidden);

        const gpa = arena.allocator();
        const route: Route = blk: {
            if (artifact_cache and policy.equal(encoded, "findMissing")) {
                if (!try lease.add(.find_missing)) return refused(503, .busy);
                if (!try auth.charge(io, credential, .find_missing)) return refused(429, .rate_limited);
                if (request.method != .POST) return methodRefused("POST");
                break :blk .find_missing;
            }
            const decoded = decode(gpa, encoded, false) catch |failure| switch (failure) {
                error.OutOfMemory => return error.OutOfMemory,
                error.InvalidEncoding => return refused(400, .invalid_path),
            };
            if (action_cache) {
                if (restricted and !std.mem.startsWith(u8, decoded, read_namespace)) return refused(403, .forbidden);
                if (request.method == .PUT and !try lease.add(.action_publication)) return refused(503, .busy);
                if (!validKey(decoded)) return refused(400, .invalid_key);
                switch (request.method) {
                    .GET, .DELETE => {
                        const fence = queryFence(gpa, query, request.method == .GET) catch |failure| switch (failure) {
                            error.OutOfMemory => return error.OutOfMemory,
                            error.InvalidFence, error.InvalidEncoding => return refused(400, .invalid_fence),
                            error.Unsupported => return refused(422, .unsupported_provenance),
                        };
                        break :blk .{ .action = .{
                            .key = decoded,
                            .op = if (request.method == .GET) .read else .delete,
                            .fence = fence,
                        } };
                    },
                    .PUT => break :blk .{ .action = .{ .key = decoded, .op = .publish } },
                    else => return methodRefused("GET, PUT, DELETE"),
                }
            }
            if (request.method == .GET and !try lease.add(.artifact_read)) return refused(503, .busy);
            if (request.method == .PUT and !try lease.add(.artifact_transfer)) return refused(503, .busy);
            const digest = crypto.parseDigest(decoded) catch return refused(400, .invalid_digest);
            break :blk .{ .artifact = .{
                .digest = digest,
                .op = switch (request.method) {
                    .GET => .read,
                    .HEAD => .probe,
                    .PUT => .publish,
                    else => return methodRefused("GET, HEAD, PUT"),
                },
            } };
        };
        retained = true;
        return .{ .authorized = .{ .arena = arena, .lease = lease, .route = route } };
    }

    fn present(auth: Authorizer, supplied: ?Text) Error!?Presented {
        const header = std.mem.trim(u8, supplied orelse "", " \t");
        const bearer = header.len > 6 and std.ascii.eqlIgnoreCase(header[0..6], "bearer") and header[6] == ' ';
        const token = if (bearer) std.mem.trimStart(u8, header[6..], " ") else "";
        if (token.len > policy.max_token_bytes) return null;
        const digest = auth.digest.hash(token) catch return error.DependencyFailed;
        const write = std.crypto.timing_safe.eql([32]u8, digest, auth.verifiers.write);
        const read = std.crypto.timing_safe.eql([32]u8, digest, auth.verifiers.read);
        if (!bearer or token.len == 0) return null;
        if (write) return .{ .kind = .write, .digest = digest };
        return if (read) .{ .kind = .read, .digest = digest } else null;
    }

    fn charge(auth: Authorizer, io: std.Io, credential: Presented, route: BudgetRoute) Error!bool {
        const budget = auth.budget orelse return true;
        return budget.charge(budget.context, io, credential.digest, route);
    }
};

pub fn validKey(key: Text) bool {
    return key.len > 0 and key.len <= max_key_bytes and std.unicode.utf8ValidateSlice(key) and !containsControls(key);
}

pub fn validRunId(text: Text) bool {
    return text.len > 0 and text.len <= max_run_id_bytes and std.unicode.utf8ValidateSlice(text) and !containsControls(text);
}

fn containsControls(text: Text) bool {
    for (text) |byte| if (byte < 0x20 or byte == 0x7f) return true;
    return false;
}

fn refused(status: u16, reason: @FieldType(Refusal, "reason")) Outcome {
    return .{ .refused = .{ .status = status, .reason = reason } };
}

fn methodRefused(allow: Text) Outcome {
    return .{ .refused = .{ .status = 405, .reason = .method_not_allowed, .allow = allow } };
}

const DecodeError = Allocator.Error || error{InvalidEncoding};

fn decode(allocator: Allocator, encoded: Text, form: bool) DecodeError!Text {
    var bytes: std.ArrayList(u8) = .empty;
    defer bytes.deinit(allocator);
    var index: usize = 0;
    while (index < encoded.len) : (index += 1) {
        const byte = encoded[index];
        if (byte == '%') {
            if (encoded.len - index < 3) return error.InvalidEncoding;
            const high = std.fmt.charToDigit(encoded[index + 1], 16) catch return error.InvalidEncoding;
            const low = std.fmt.charToDigit(encoded[index + 2], 16) catch return error.InvalidEncoding;
            try bytes.append(allocator, high * 16 + low);
            index += 2;
        } else {
            try bytes.append(allocator, if (form and byte == '+') ' ' else byte);
        }
    }
    if (!std.unicode.utf8ValidateSlice(bytes.items)) return error.InvalidEncoding;
    return bytes.toOwnedSlice(allocator);
}

fn queryFence(allocator: Allocator, query: Text, read: bool) (DecodeError || error{ InvalidFence, Unsupported })!?Fence {
    var params = std.mem.splitScalar(u8, query, '&');
    var run: ?Text = null;
    var seq: ?Text = null;
    while (params.next()) |param| {
        const encoded, const value = std.mem.cutScalar(u8, param, '=') orelse .{ param, "" };
        const name = try decode(allocator, encoded, true);
        if (policy.equal(name, "recordedRunId")) {
            if (read) return error.Unsupported;
            if (run != null) return error.InvalidFence;
            run = try decode(allocator, value, true);
        } else if (policy.equal(name, "recordedEventSeq")) {
            if (read) return error.Unsupported;
            if (seq != null) return error.InvalidFence;
            seq = try decode(allocator, value, true);
        }
    }
    if ((run == null) != (seq == null)) return error.InvalidFence;
    const run_id = run orelse return null;
    if (!validRunId(run_id)) return error.InvalidFence;
    const digits = seq.?;
    if (digits.len == 0) return error.InvalidFence;
    for (digits) |byte| if (!std.ascii.isDigit(byte)) return error.InvalidFence;
    const event_seq = std.fmt.parseInt(u64, digits, 10) catch return error.InvalidFence;
    if (event_seq > safe_integer) return error.InvalidFence;
    return .{ .run_id = run_id, .event_seq = event_seq };
}
