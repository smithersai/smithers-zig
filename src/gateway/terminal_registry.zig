//! Native terminal ownership, branch admission and revocable viewer leases.
const std = @import("std");
const upgrade = @import("terminal_upgrade.zig");
const terminal = @import("../platform_node/terminal.zig");
const mux = terminal.multiplexer;

pub const NativeOwner = @import("terminal_registry_owner.zig").NativeOwner;

const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const lease_ms: u64 = 60_000;
pub const renew_ahead_ms: u64 = 10_000;
pub const check_timeout_ms: u64 = 5_000;
pub const renewal_timeout_ms: u64 = 10_000;
pub const max_per_person = 50;
pub const BranchId = [36]u8;
pub const SessionKey = [16]u8;
pub const Error = terminal.Error || error{ TerminalAlreadyRegistered, TerminalOwnerUnavailable, InvalidTerminalOwner, TerminalBusy };

pub const RunId = struct {
    length: u8,
    bytes: [128]u8,

    pub fn init(text: []const u8) error{InvalidSession}!RunId {
        if (text.len == 0 or text.len > 128) return error.InvalidSession;
        for (text) |byte| if (byte < 0x21 or byte > 0x7e) return error.InvalidSession;
        var id: RunId = .{ .length = @intCast(text.len), .bytes = @splat(0) };
        @memcpy(id.bytes[0..text.len], text);
        return id;
    }

    fn valid(id: RunId) bool {
        if (id.length == 0 or id.length > id.bytes.len) return false;
        for (id.bytes[0..id.length]) |byte| if (byte < 0x21 or byte > 0x7e) return false;
        return std.mem.allEqual(u8, id.bytes[id.length..], 0);
    }
};

pub const Namespace = struct {
    branch: BranchId,
    run: ?RunId = null,
};

pub const Binding = struct {
    terminal_id: terminal.SessionId,
    namespace: Namespace,
    owner: mux.Principal,
    machine_generation: u64,
    incarnation: mux.Incarnation,
    child: terminal.Identity,

    fn valid(binding: Binding) bool {
        if (!terminal.isSessionId(binding.terminal_id) or !terminal.isSessionId(binding.namespace.branch) or
            zero(&binding.owner) or zero(&binding.incarnation) or binding.child.pid == 0 or zero(&binding.child.birth))
            return false;
        return if (binding.namespace.run) |run| run.valid() else true;
    }
};

pub const Actor = struct {
    principal: mux.Principal,
    session: SessionKey,
    alias: ?SessionKey = null,
    run: ?RunId = null,

    fn valid(actor: Actor) bool {
        if (zero(&actor.principal) or zero(&actor.session)) return false;
        if (actor.alias) |alias| if (zero(&alias)) return false;
        return if (actor.run) |run| run.valid() else true;
    }
};

pub const BranchAccess = enum { none, read, edit, owner };

pub const Proof = struct {
    actor: Actor,
    binding: Binding,
    member_or_above: bool,
    access: BranchAccess,
    /// All three times come from the same authority clock.
    server_now_ms: u64,
    session_expires_ms: u64,
    role_verified_ms: ?u64,
};

pub const AuthorityVerdict = union(enum) { allowed: Proof, expired, revoked, unavailable };
pub const AuthError = Io.Cancelable || Allocator.Error || error{AuthorityUnavailable};

pub const Auth = struct {
    context: ?*anyopaque,
    /// Resolves request credentials to an opaque stable session/alias identity.
    /// The registry retains no Cookie or Authorization bytes.
    authenticate: *const fn (?*anyopaque, Allocator, Io, upgrade.Credentials, u64) AuthError!?Actor,
    /// Checks session, alias, role and branch access on the supplied exact
    /// owner binding. Both operations must honor their monotonic deadlines.
    check: *const fn (?*anyopaque, Io, Actor, Binding, u64) AuthError!AuthorityVerdict,
};

pub const Clock = struct {
    context: ?*anyopaque,
    now: *const fn (?*anyopaque, Io) u64,

    fn millis(clock: Clock, io: Io) u64 {
        return clock.now(clock.context, io);
    }
};

pub const OwnerStatus = enum { live, lost, unavailable };
pub const Custody = struct {
    context: ?*anyopaque,
    /// Verifies the retained owner without waking or starting a terminal.
    observe: *const fn (?*anyopaque, Io, Binding) Error!OwnerStatus,
    /// Confirms cleanup of this exact owner. Must be safe to retry with the
    /// same binding when cleanup has not yet been confirmed.
    stop: *const fn (?*anyopaque, Io, Binding, terminal.EndReason) Error!void,
};

pub const Registration = struct {
    binding: Binding,
    session: *mux.Session,
    custody: Custody,
};

pub const Register = union(enum) { registered, existing: terminal.SessionId };
pub const Revocation = enum { session_ended, revoked, changed, unverified };
pub const ViewScope = struct {
    branch: BranchId,
    principal: ?mux.Principal = null,
    credential: ?Credential = null,

    pub const Credential = struct { session: SessionKey, alias: ?SessionKey };
};

pub const Options = struct {
    role_fresh_ms: u64,
    max_terminals: usize = 64,
    max_leases: usize = 256,
};

pub const Registry = struct {
    allocator: Allocator,
    auth: Auth,
    clock: Clock,
    options: Options,
    lock: Io.Mutex = .init,
    entries: std.ArrayList(*Entry) = .empty,
    leases: std.ArrayList(*Lease) = .empty,
    serial: u64 = 0,
    pending_admissions: usize = 0,
    renew_in_progress: bool = false,
    accepting: bool = true,

    pub fn init(allocator: Allocator, auth: Auth, clock: Clock, options: Options) Error!Registry {
        if (options.role_fresh_ms == 0 or options.max_terminals == 0 or options.max_terminals > 256 or
            options.max_leases == 0 or options.max_leases > 4096) return error.ResourceLimit;
        return .{ .allocator = allocator, .auth = auth, .clock = clock, .options = options };
    }

    /// Join endpoint requests, then stop and remove every owner before release.
    pub fn deinit(registry: *Registry, io: Io) Error!void {
        registry.lock.lockUncancelable(io);
        defer registry.lock.unlock(io);
        if (registry.entries.items.len != 0 or registry.leases.items.len != 0 or registry.renew_in_progress or registry.pending_admissions != 0)
            return error.TerminalBusy;
        registry.entries.deinit(registry.allocator);
        registry.leases.deinit(registry.allocator);
    }

    pub fn endpoint(registry: *Registry) upgrade.Endpoint {
        return .{ .context = registry, .admit = admitEndpoint };
    }

    /// Fence new requests and every existing viewer before host shutdown.
    pub fn closeAdmissions(registry: *Registry, io: Io) void {
        registry.lock.lockUncancelable(io);
        defer registry.lock.unlock(io);
        registry.accepting = false;
    }

    /// Owner pins held by viewer scopes or admission checks.
    pub fn references(registry: *Registry, io: Io, binding: Binding) Error!usize {
        try registry.lock.lock(io);
        defer registry.lock.unlock(io);
        const entry = registry.find(binding.terminal_id) orelse return error.InvalidTerminalOwner;
        if (!std.meta.eql(entry.registration.binding, binding)) return error.InvalidTerminalOwner;
        return entry.references;
    }

    /// A naturally ended terminal may drain existing viewers. It no longer
    /// admits fresh sockets, including an in-flight request with older proof.
    pub fn closeViewerAdmissions(registry: *Registry, io: Io, binding: Binding) Error!void {
        registry.lock.lockUncancelable(io);
        defer registry.lock.unlock(io);
        const entry = registry.find(binding.terminal_id) orelse return error.InvalidTerminalOwner;
        if (!std.meta.eql(entry.registration.binding, binding)) return error.InvalidTerminalOwner;
        entry.admitting = false;
    }

    pub fn quiescent(registry: *Registry, io: Io) bool {
        registry.lock.lockUncancelable(io);
        defer registry.lock.unlock(io);
        return registry.entries.items.len == 0 and registry.leases.items.len == 0 and
            registry.pending_admissions == 0 and !registry.renew_in_progress;
    }

    /// Publishes an already-authorized owner under its exact working scope.
    /// The host retains the session, driver and custody until remove succeeds.
    pub fn register(registry: *Registry, io: Io, registration: Registration) Error!Register {
        const binding = registration.binding;
        const session = registration.session;
        if (!binding.valid() or !std.mem.eql(u8, &binding.terminal_id, &session.attachment.request.id) or
            !std.mem.eql(u8, &binding.owner, &session.owner.principal) or !std.mem.eql(u8, &binding.incarnation, &session.owner.incarnation) or
            !std.meta.eql(binding.child, session.attachment.request.child)) return error.InvalidTerminalOwner;
        const custody = registration.custody;
        if (try custody.observe(custody.context, io, binding) != .live) return error.TerminalOwnerUnavailable;
        try registry.lock.lock(io);
        defer registry.lock.unlock(io);
        if (!registry.accepting) return error.TerminalBusy;
        if (registry.find(binding.terminal_id)) |entry| {
            if (entry.phase == .open and entry.admitting and std.meta.eql(binding, entry.registration.binding) and session == entry.registration.session)
                return .{ .existing = binding.terminal_id };
            return error.TerminalAlreadyRegistered;
        }
        for (registry.entries.items) |entry| {
            const bound = entry.registration.binding;
            if (entry.phase != .ended and std.meta.eql(bound.namespace, binding.namespace) and std.mem.eql(u8, &bound.owner, &binding.owner)) {
                if (entry.phase == .open and entry.admitting and bound.machine_generation == binding.machine_generation)
                    return .{ .existing = bound.terminal_id };
                return error.TerminalBusy;
            }
        }
        if (registry.entries.items.len == registry.options.max_terminals) return error.ResourceLimit;
        const entry = try registry.allocator.create(Entry);
        errdefer registry.allocator.destroy(entry);
        entry.* = .{ .registration = registration };
        try registry.entries.append(registry.allocator, entry);
        return .registered;
    }

    /// Invalidates active and in-flight viewer admission for this branch.
    /// The owner remains independently live until explicit retirement.
    pub fn revokeViewers(registry: *Registry, io: Io, scope: ViewScope, why: Revocation) Error!usize {
        if (!terminal.isSessionId(scope.branch)) return error.InvalidSession;
        try registry.lock.lock(io);
        defer registry.lock.unlock(io);
        for (registry.entries.items) |entry| {
            if (std.mem.eql(u8, &entry.registration.binding.namespace.branch, &scope.branch) and entry.epoch == std.math.maxInt(u64))
                return error.ResourceLimit;
        }
        for (registry.entries.items) |entry| {
            if (std.mem.eql(u8, &entry.registration.binding.namespace.branch, &scope.branch)) entry.epoch += 1;
        }
        var count: usize = 0;
        for (registry.leases.items) |lease| {
            if (!lease.attached or lease.revoked != null or !std.mem.eql(u8, &lease.entry.registration.binding.namespace.branch, &scope.branch)) continue;
            if (scope.principal) |id| if (!std.mem.eql(u8, &id, &lease.actor.principal)) continue;
            if (scope.credential) |credential| {
                if (!std.mem.eql(u8, &credential.session, &lease.actor.session) or !std.meta.eql(credential.alias, lease.actor.alias)) continue;
            }
            lease.revoked = why;
            count += 1;
        }
        return count;
    }

    /// Runs up to budget authority renewals outside terminal and registry
    /// locks. The host schedules this on its existing service lifecycle.
    pub fn renewDue(registry: *Registry, io: Io, budget: usize) Error!usize {
        if (budget > 64) return error.ResourceLimit;
        if (budget == 0) return 0;
        const until = std.math.add(u64, registry.clock.millis(io), renewal_timeout_ms) catch return error.ResourceLimit;
        try registry.lock.lock(io);
        if (registry.renew_in_progress or !registry.accepting) {
            registry.lock.unlock(io);
            return 0;
        }
        registry.renew_in_progress = true;
        registry.lock.unlock(io);
        defer {
            registry.lock.lockUncancelable(io);
            registry.renew_in_progress = false;
            registry.lock.unlock(io);
        }
        var count: usize = 0;
        while (count < budget and registry.clock.millis(io) < until) : (count += 1) {
            const pending = (try registry.beginRenewal(io)) orelse break;
            const lease = pending.lease;
            const checked = registry.evaluate(io, lease.actor, lease.entry.registration.binding, until) catch |err| {
                registry.finishRenewal(io, pending, .{ .closed = .unverified });
                return err;
            };
            registry.finishRenewal(io, pending, checked);
        }
        return count;
    }

    /// Monotonic deadline in the injected clock domain of the next lease check.
    pub fn nextRenewalAt(registry: *Registry, io: Io) Io.Cancelable!?u64 {
        try registry.lock.lock(io);
        defer registry.lock.unlock(io);
        if (!registry.accepting) return null;
        var earliest: ?u64 = null;
        for (registry.leases.items) |lease| {
            const due = lease.renewalAt() orelse continue;
            earliest = @min(earliest orelse due, due);
        }
        return earliest;
    }

    /// Revokes viewer delivery first, detaches the bridge, then cleans up
    /// only the retained owner. Cleanup failure keeps the binding for retry.
    pub fn retire(registry: *Registry, io: Io, binding: Binding, reason: terminal.EndReason) Error!void {
        const entry = (try registry.beginRetire(io, binding, reason)) orelse return;
        const owner = entry.registration;
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        owner.session.end(io, reason);
        const result = owner.custody.stop(owner.custody.context, io, binding, reason);
        registry.lock.lockUncancelable(io);
        defer registry.lock.unlock(io);
        entry.phase = if (result) |_| .ended else |_| .closing;
        return result;
    }

    pub fn remove(registry: *Registry, io: Io, binding: Binding) Error!void {
        try registry.lock.lock(io);
        defer registry.lock.unlock(io);
        const entry = registry.find(binding.terminal_id) orelse return error.InvalidTerminalOwner;
        if (!std.meta.eql(entry.registration.binding, binding)) return error.InvalidTerminalOwner;
        if (entry.phase != .ended or entry.references != 0) return error.TerminalBusy;
        const index = std.mem.findScalar(*Entry, registry.entries.items, entry) orelse return error.InvalidTerminalOwner;
        _ = registry.entries.swapRemove(index);
        registry.allocator.destroy(entry);
    }

    fn beginRetire(registry: *Registry, io: Io, binding: Binding, reason: terminal.EndReason) Error!?*Entry {
        try registry.lock.lock(io);
        defer registry.lock.unlock(io);
        const entry = registry.find(binding.terminal_id) orelse return error.InvalidTerminalOwner;
        if (!std.meta.eql(entry.registration.binding, binding)) return error.InvalidTerminalOwner;
        if (entry.phase == .ended) return null;
        if (entry.phase == .stopping) return error.TerminalBusy;
        if (entry.end_reason) |prior| if (reason != prior) return error.InvalidTerminalOwner;
        entry.phase = .stopping;
        entry.end_reason = reason;
        return entry;
    }

    fn find(registry: *const Registry, id: terminal.SessionId) ?*Entry {
        for (registry.entries.items) |entry| {
            if (std.mem.eql(u8, &id, &entry.registration.binding.terminal_id)) return entry;
        }
        return null;
    }

    fn admitEndpoint(context: ?*anyopaque, allocator: Allocator, io: Io, credentials: upgrade.Credentials) error{ Canceled, OutOfMemory }!upgrade.Decision {
        const registry: *Registry = @ptrCast(@alignCast(context orelse return .unavailable));
        return registry.admit(allocator, io, credentials);
    }

    fn admit(registry: *Registry, allocator: Allocator, io: Io, credentials: upgrade.Credentials) error{ Canceled, OutOfMemory }!upgrade.Decision {
        if (!try registry.beginAdmission(io)) return .unavailable;
        defer registry.endAdmission(io);
        const start = registry.clock.millis(io);
        const deadline = std.math.add(u64, start, check_timeout_ms) catch return .unavailable;
        const authenticated = registry.auth.authenticate(registry.auth.context, allocator, io, credentials, deadline) catch |err| switch (err) {
            error.AuthorityUnavailable => return .unavailable,
            else => |failure| return failure,
        };
        const observed = registry.clock.millis(io);
        if (observed < start or observed >= deadline) return .unavailable;
        const actor = authenticated orelse return .unauthenticated;
        if (!actor.valid()) return .unauthenticated;
        const acquired = try registry.pin(io, credentials.terminal_id);
        const pending = switch (acquired) {
            .pinned => |held| held,
            .not_found => return .not_found,
            .inactive => return .inactive,
        };
        var transfer = false;
        defer if (!transfer) registry.unpin(io, pending.entry);
        const registration = pending.entry.registration;
        const binding = registration.binding;
        if (actor.run != null and !std.meta.eql(actor.run, binding.namespace.run)) return .forbidden;
        const checked = switch (try registry.evaluate(io, actor, binding, null)) {
            .live => |authority| authority,
            .closed => |verdict| return switch (verdict) {
                .session_ended => .unauthenticated,
                .revoked, .changed => .forbidden,
                .unverified => .unavailable,
            },
        };
        const custody = registration.custody;
        switch (custody.observe(custody.context, io, binding) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            error.OutOfMemory => return error.OutOfMemory,
            else => return .unavailable,
        }) {
            .live => {},
            .lost => return .lost,
            .unavailable => return .unavailable,
        }

        try registry.lock.lock(io);
        defer registry.lock.unlock(io);
        if (!registry.accepting or pending.entry.phase != .open or !pending.entry.admitting) return .inactive;
        if (pending.entry.epoch != pending.epoch) return .forbidden;
        const now = registry.clock.millis(io);
        if (now < checked.start or now >= checked.session_expires) return .unauthenticated;
        if (now >= checked.expires or registry.leases.items.len == registry.options.max_leases) return .unavailable;
        var count: usize = 0;
        for (registry.leases.items) |lease| {
            if (lease.attached and lease.revoked == null and std.mem.eql(u8, &lease.actor.principal, &actor.principal) and
                std.mem.eql(u8, &lease.entry.registration.binding.namespace.branch, &binding.namespace.branch)) count += 1;
        }
        if (count >= max_per_person) return .unavailable;
        const serial = std.math.add(u64, registry.serial, 1) catch return .unavailable;
        registry.serial = serial;
        var token: terminal.Lease = @splat(0);
        std.mem.writeInt(u64, token[8..], serial, .big);
        const lease = try registry.allocator.create(Lease);
        errdefer registry.allocator.destroy(lease);
        const writes = std.mem.eql(u8, &actor.principal, &binding.owner) and std.meta.eql(actor.run, binding.namespace.run) and
            (checked.access == .edit or checked.access == .owner);
        lease.* = .{
            .registry = registry,
            .entry = pending.entry,
            .actor = actor,
            .token = token,
            .writes = writes,
            .checked = checked,
        };
        try registry.leases.append(registry.allocator, lease);
        transfer = true;
        return .{ .admitted = .{
            .session = registration.session,
            .viewer = .{ .principal = actor.principal, .authorizer = .{ .context = lease, .check = checkLease } },
            .release = .{ .context = lease, .run = releaseLease },
        } };
    }

    fn beginAdmission(registry: *Registry, io: Io) Io.Cancelable!bool {
        try registry.lock.lock(io);
        defer registry.lock.unlock(io);
        if (!registry.accepting or registry.pending_admissions + registry.leases.items.len >= registry.options.max_leases) return false;
        registry.pending_admissions += 1;
        return true;
    }

    fn endAdmission(registry: *Registry, io: Io) void {
        registry.lock.lockUncancelable(io);
        defer registry.lock.unlock(io);
        registry.pending_admissions -= 1;
    }

    fn pin(registry: *Registry, io: Io, id: terminal.SessionId) Io.Cancelable!union(enum) { pinned: Pin, not_found, inactive } {
        try registry.lock.lock(io);
        defer registry.lock.unlock(io);
        if (!registry.accepting) return .inactive;
        const entry = registry.find(id) orelse return .not_found;
        if (entry.phase != .open or !entry.admitting) return .inactive;
        entry.references += 1;
        return .{ .pinned = .{ .entry = entry, .epoch = entry.epoch } };
    }

    fn unpin(registry: *Registry, io: Io, entry: *Entry) void {
        registry.lock.lockUncancelable(io);
        defer registry.lock.unlock(io);
        entry.references -= 1;
    }

    fn evaluate(registry: *Registry, io: Io, actor: Actor, binding: Binding, until: ?u64) error{ Canceled, OutOfMemory }!Check {
        const start = registry.clock.millis(io);
        const local = std.math.add(u64, start, check_timeout_ms) catch return .{ .closed = .unverified };
        const deadline = @min(local, until orelse local);
        if (deadline <= start) return .{ .closed = .unverified };
        const evidence = registry.auth.check(registry.auth.context, io, actor, binding, deadline) catch |err| switch (err) {
            error.AuthorityUnavailable => return .{ .closed = .unverified },
            else => |failure| return failure,
        };
        const observed = registry.clock.millis(io);
        if (observed < start or observed >= deadline) return .{ .closed = .unverified };
        const proof = switch (evidence) {
            .allowed => |proved| proved,
            .expired => return .{ .closed = .session_ended },
            .revoked => return .{ .closed = .revoked },
            .unavailable => return .{ .closed = .unverified },
        };
        if (!std.meta.eql(proof.actor, actor)) return .{ .closed = .session_ended };
        if (!std.meta.eql(proof.binding, binding)) return .{ .closed = .revoked };
        if (proof.server_now_ms >= proof.session_expires_ms) return .{ .closed = .session_ended };
        const role_time = proof.role_verified_ms orelse return .{ .closed = .unverified };
        if (role_time > proof.server_now_ms or proof.server_now_ms - role_time > registry.options.role_fresh_ms)
            return .{ .closed = .unverified };
        if (!proof.member_or_above or proof.access == .none) return .{ .closed = .revoked };
        const session_expires = std.math.add(u64, start, proof.session_expires_ms - proof.server_now_ms) catch return .{ .closed = .unverified };
        const expires = @min(session_expires, std.math.add(u64, start, lease_ms) catch return .{ .closed = .unverified });
        if (expires <= observed) return .{ .closed = .session_ended };
        return .{ .live = .{
            .start = start,
            .access = proof.access,
            .expires = expires,
            .session_expires = session_expires,
        } };
    }

    fn beginRenewal(registry: *Registry, io: Io) Io.Cancelable!?Renew {
        try registry.lock.lock(io);
        defer registry.lock.unlock(io);
        if (!registry.accepting) return null;
        const now = registry.clock.millis(io);
        for (registry.leases.items) |lease| {
            const due = lease.renewalAt() orelse continue;
            if (due > now) continue;
            lease.renewing = true;
            return .{ .lease = lease, .epoch = lease.entry.epoch };
        }
        return null;
    }

    fn finishRenewal(registry: *Registry, io: Io, pending: Renew, checked: Check) void {
        registry.lock.lockUncancelable(io);
        defer registry.lock.unlock(io);
        const lease = pending.lease;
        lease.renewing = false;
        if (!lease.attached) {
            registry.destroyLease(lease);
            return;
        }
        if (!registry.accepting or lease.revoked != null or lease.entry.phase != .open) return;
        if (lease.entry.epoch != pending.epoch) return;
        switch (checked) {
            .closed => |verdict| lease.revoked = verdict,
            .live => |fresh| {
                if (fresh.access != lease.checked.access) {
                    lease.revoked = .changed;
                    return;
                }
                lease.checked = fresh;
            },
        }
    }

    fn checkLease(context: ?*anyopaque, io: Io, id: terminal.SessionId, child: terminal.Identity) terminal.Error!terminal.Grant {
        const lease: *Lease = @ptrCast(@alignCast(context orelse return error.PermissionDenied));
        const registry = lease.registry;
        try registry.lock.lock(io);
        defer registry.lock.unlock(io);
        const binding = lease.entry.registration.binding;
        if (!std.mem.eql(u8, &id, &binding.terminal_id) or !std.meta.eql(child, binding.child)) return error.ChildIdentityMismatch;
        if (!registry.accepting or !lease.attached or lease.entry.phase != .open) return .deny;
        if (lease.revoked) |verdict| return refusal(verdict);
        const now = registry.clock.millis(io);
        if (now >= lease.checked.session_expires) return error.TerminalViewerSessionEnded;
        if (now < lease.checked.start or now >= lease.checked.expires) return error.TerminalViewerUnverified;
        return if (lease.writes) .{ .write = lease.token } else .read;
    }

    fn releaseLease(context: ?*anyopaque, io: Io) void {
        const lease: *Lease = @ptrCast(@alignCast(context orelse return));
        const registry = lease.registry;
        registry.lock.lockUncancelable(io);
        defer registry.lock.unlock(io);
        lease.attached = false;
        if (!lease.renewing) registry.destroyLease(lease);
    }

    fn destroyLease(registry: *Registry, lease: *Lease) void {
        const index = std.mem.findScalar(*Lease, registry.leases.items, lease) orelse return;
        _ = registry.leases.swapRemove(index);
        lease.entry.references -= 1;
        registry.allocator.destroy(lease);
    }
};

const Entry = struct {
    registration: Registration,
    phase: enum { open, stopping, closing, ended } = .open,
    end_reason: ?terminal.EndReason = null,
    epoch: u64 = 0,
    references: usize = 0,
    admitting: bool = true,
};
const Pin = struct { entry: *Entry, epoch: u64 };
const Renew = struct { lease: *Lease, epoch: u64 };
const Lease = struct {
    registry: *Registry,
    entry: *Entry,
    actor: Actor,
    checked: Checked,
    token: terminal.Lease,
    writes: bool,
    attached: bool = true,
    renewing: bool = false,
    revoked: ?Revocation = null,

    fn renewalAt(lease: *const Lease) ?u64 {
        if (!lease.attached or lease.renewing or lease.revoked != null or lease.entry.phase != .open) return null;
        if (lease.checked.expires == lease.checked.session_expires) return lease.checked.expires;
        return lease.checked.expires -| renew_ahead_ms;
    }
};
const Checked = struct { start: u64, access: BranchAccess, expires: u64, session_expires: u64 };
const Check = union(enum) { live: Checked, closed: Revocation };

fn refusal(verdict: Revocation) terminal.Error!terminal.Grant {
    return switch (verdict) {
        .session_ended => error.TerminalViewerSessionEnded,
        .revoked => .deny,
        .changed => error.TerminalViewerAccessChanged,
        .unverified => error.TerminalViewerUnverified,
    };
}

fn zero(value: []const u8) bool {
    return std.mem.allEqual(u8, value, 0);
}
