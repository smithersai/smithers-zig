//! Scope-owned action implementations for native flow composition.
const std = @import("std");
const engine = @import("engine.zig");
const scoped = @import("scope.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const DuplicateImplementation = error{DuplicateImplementation};
pub const duplicate_tag = "@smthrs/flow/Action/DuplicateImplementation";
pub const Error = Allocator.Error || DuplicateImplementation || error{ ScopeClosed, InvalidImplementation, ImplementationsInUse };

pub const Implementation = struct {
    name: []const u8,
    implementation_version: ?[]const u8 = null,
    actions: engine.Actions,
};

const Slot = struct { name: []u8, head: ?*Entry = null };
const Entry = struct {
    registry: *Registry,
    slot: *Slot,
    identity: *const Implementation,
    version: ?[]u8,
    actions: engine.Actions,
    older: ?*Entry = null,
    newer: ?*Entry = null,
    leases: usize = 0,
};

/// A Registry must outlive its registration scopes and leases. A scope's
/// closure withdraws its registrations before joining their existing leases.
pub const Registry = struct {
    allocator: Allocator,
    io: Io,
    mutex: Io.Mutex = .init,
    joined: Io.Condition = .init,
    slots: std.StringHashMapUnmanaged(*Slot) = .empty,
    closing: usize = 0,
    closed: bool = false,

    pub fn init(allocator: Allocator, io: Io) Registry {
        return .{ .allocator = allocator, .io = io };
    }

    pub fn deinit(registry: *Registry) Error!void {
        registry.mutex.lockUncancelable(registry.io);
        defer registry.mutex.unlock(registry.io);
        if (registry.closed) return;
        if (registry.slots.count() != 0 or registry.closing != 0) return error.ImplementationsInUse;
        registry.slots.deinit(registry.allocator);
        registry.closed = true;
    }

    /// Overrides belong to the registering scope. The implementation's
    /// identity and backing services must live through its scope's closure.
    pub fn add(registry: *Registry, scope: *scoped.Scope, implementation: *const Implementation, override: bool) Error!void {
        if (!std.unicode.utf8ValidateSlice(implementation.name)) return error.InvalidImplementation;
        if (implementation.implementation_version) |version| {
            if (!std.unicode.utf8ValidateSlice(version)) return error.InvalidImplementation;
        }
        registry.mutex.lockUncancelable(registry.io);
        defer registry.mutex.unlock(registry.io);
        if (registry.closed) return error.ScopeClosed;
        const existing = registry.slots.get(implementation.name);
        if (existing) |slot| {
            const current = slot.head orelse return error.InvalidImplementation;
            if (!override and current.identity != implementation) return error.DuplicateImplementation;
        }
        const entry = try registry.allocator.create(Entry);
        errdefer registry.allocator.destroy(entry);
        const version = if (implementation.implementation_version) |text| try registry.allocator.dupe(u8, text) else null;
        errdefer if (version) |text| registry.allocator.free(text);
        const slot = existing orelse try registry.createSlot(implementation.name);
        errdefer if (existing == null) registry.destroySlot(slot);
        entry.* = .{ .registry = registry, .slot = slot, .identity = implementation, .version = version, .actions = implementation.actions, .older = slot.head };
        try scope.addOpenFinalizer(.{ .context = entry, .run = withdraw });
        if (slot.head) |older| older.newer = entry;
        slot.head = entry;
    }

    pub fn acquire(registry: *Registry, name: []const u8) ?Lease {
        registry.mutex.lockUncancelable(registry.io);
        defer registry.mutex.unlock(registry.io);
        if (registry.closed) return null;
        const slot = registry.slots.get(name) orelse return null;
        const entry = slot.head orelse return null;
        entry.leases += 1;
        return .{ .entry = entry };
    }

    fn createSlot(registry: *Registry, name: []const u8) Allocator.Error!*Slot {
        const slot = try registry.allocator.create(Slot);
        errdefer registry.allocator.destroy(slot);
        const copy = try registry.allocator.dupe(u8, name);
        errdefer registry.allocator.free(copy);
        slot.* = .{ .name = copy };
        try registry.slots.put(registry.allocator, copy, slot);
        return slot;
    }

    fn destroySlot(registry: *Registry, slot: *Slot) void {
        _ = registry.slots.remove(slot.name);
        registry.allocator.free(slot.name);
        registry.allocator.destroy(slot);
    }
};

fn withdraw(context: ?*anyopaque, _: Io, _: scoped.Exit) error{InvalidImplementation}!void {
    const entry: *Entry = @ptrCast(@alignCast(context orelse return error.InvalidImplementation));
    const registry = entry.registry;
    registry.mutex.lockUncancelable(registry.io);
    defer registry.mutex.unlock(registry.io);
    const slot = entry.slot;
    if (entry.newer) |newer| {
        newer.older = entry.older;
    } else {
        slot.head = entry.older;
    }
    if (entry.older) |older| older.newer = entry.newer;
    if (slot.head == null) registry.destroySlot(slot);
    registry.closing += 1;
    defer registry.closing -= 1;
    while (entry.leases > 0) registry.joined.waitUncancelable(registry.io, &registry.mutex);
    if (entry.version) |version| registry.allocator.free(version);
    registry.allocator.destroy(entry);
}

/// A lease is released exactly once by its owner, after the implementation returns.
pub const Lease = struct {
    entry: ?*Entry,

    pub fn release(lease: *Lease) void {
        const entry = lease.entry orelse return;
        const registry = entry.registry;
        registry.mutex.lockUncancelable(registry.io);
        defer registry.mutex.unlock(registry.io);
        lease.entry = null;
        entry.leases -= 1;
        if (entry.leases == 0 and registry.closing != 0) registry.joined.broadcast(registry.io);
    }

    pub fn version(lease: Lease) ?[]const u8 {
        const entry = lease.entry orelse return null;
        return entry.version;
    }

    pub fn run(lease: Lease, allocator: Allocator, io: Io, request: engine.ActionRequest) engine.RuntimeError!engine.ActionOutcome {
        const entry = lease.entry orelse return error.ActionDispatchFailed;
        return entry.actions.run(entry.actions.context, allocator, io, request);
    }
};

pub const Reference = struct { action: []const u8, version: ?[]const u8 = null };

/// Maps the caller's pinned plan representation to the implementation table.
pub const Dispatch = struct {
    registry: *Registry,
    selector: Selector,

    pub const Selector = struct {
        context: ?*anyopaque,
        select: *const fn (?*anyopaque, Allocator, Io, engine.ActionRequest) engine.RuntimeError!Reference,
    };

    pub fn actions(dispatch: *Dispatch) engine.Actions {
        return .{ .context = dispatch, .run = run };
    }

    fn run(context: ?*anyopaque, allocator: Allocator, io: Io, request: engine.ActionRequest) engine.RuntimeError!engine.ActionOutcome {
        const dispatch: *const Dispatch = @ptrCast(@alignCast(context orelse return error.ActionDispatchFailed));
        try io.checkCancel();
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const selector = dispatch.selector;
        const reference = try selector.select(selector.context, scratch.allocator(), io, request);
        var lease = dispatch.registry.acquire(reference.action) orelse return error.UnresolvedAction;
        defer lease.release();
        if (reference.version) |expected| {
            const live = lease.version() orelse return error.ImplementationVersionMismatch;
            if (!std.mem.eql(u8, expected, live)) return error.ImplementationVersionMismatch;
        }
        return lease.run(allocator, io, request);
    }
};

test "scoped implementations reject a competing identity and remove out-of-order shadows" {
    const Host = struct {
        fn run(_: ?*anyopaque, _: Allocator, _: Io, _: engine.ActionRequest) engine.RuntimeError!engine.ActionOutcome {
            return .{ .success = .null };
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var registry = Registry.init(allocator, io);
    defer registry.deinit() catch |err| std.log.err("Closing test action registry failed {t}", .{err});
    var first = scoped.Scope.init(allocator, io, .sequential);
    defer {
        var report = first.close(.success);
        report.deinit();
    }
    var middle = scoped.Scope.init(allocator, io, .sequential);
    defer {
        var report = middle.close(.success);
        report.deinit();
    }
    var last = scoped.Scope.init(allocator, io, .sequential);
    defer {
        var report = last.close(.success);
        report.deinit();
    }
    const a: Implementation = .{ .name = "test/action", .implementation_version = "one", .actions = .{ .context = null, .run = Host.run } };
    const b: Implementation = .{ .name = "test/action", .implementation_version = "two", .actions = .{ .context = null, .run = Host.run } };
    try registry.add(&first, &a, false);
    try std.testing.expectError(error.DuplicateImplementation, registry.add(&middle, &b, false));
    try registry.add(&middle, &b, true);
    try registry.add(&last, &b, false);
    try std.testing.expectError(error.ImplementationsInUse, registry.deinit());
    var oldest = first.close(.success);
    defer oldest.deinit();
    var intermediate = middle.close(.success);
    defer intermediate.deinit();
    var lease = registry.acquire(a.name).?;
    defer lease.release();
    try std.testing.expectEqualStrings("two", lease.version().?);
    lease.release();
    var newest = last.close(.success);
    defer newest.deinit();
    try std.testing.expectEqual(@as(?Lease, null), registry.acquire(a.name));
    try std.testing.expectError(error.ScopeClosed, registry.add(&last, &a, false));
    var cursor: usize = 0;
    try std.testing.expectEqual(null, oldest.nextFailure(&cursor));
    cursor = 0;
    try std.testing.expectEqual(null, intermediate.nextFailure(&cursor));
    cursor = 0;
    try std.testing.expectEqual(null, newest.nextFailure(&cursor));
}

test "implementation dispatch resolves the requested tag and checks a pinned version" {
    const Fixture = struct {
        version: []const u8 = "v1",
        calls: usize = 0,

        fn select(context: ?*anyopaque, _: Allocator, _: Io, request: engine.ActionRequest) engine.RuntimeError!Reference {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.ActionDispatchFailed));
            if (request.step.material.body != .string) return error.ActionDispatchFailed;
            return .{ .action = request.step.material.body.string, .version = fixture.version };
        }

        fn run(context: ?*anyopaque, _: Allocator, _: Io, request: engine.ActionRequest) engine.RuntimeError!engine.ActionOutcome {
            const fixture: *@This() = @ptrCast(@alignCast(context orelse return error.ActionDispatchFailed));
            fixture.calls += 1;
            return .{ .success = request.payload };
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture: Fixture = .{};
    var registry = Registry.init(allocator, io);
    defer registry.deinit() catch |err| std.log.err("Closing test action registry failed {t}", .{err});
    var owner = scoped.Scope.init(allocator, io, .sequential);
    defer {
        var report = owner.close(.success);
        report.deinit();
    }
    const implementation: Implementation = .{
        .name = "registered",
        .implementation_version = "v1",
        .actions = .{ .context = &fixture, .run = Fixture.run },
    };
    try registry.add(&owner, &implementation, false);
    const plan = @import("plan.zig");
    var compiled = try plan.compile(allocator, .standard, .{
        .plan_id = "fixture",
        .flow = "f",
        .nodes = &.{.{ .id = "step", .material = .{ .body = .{ .string = "registered" } } }},
    });
    defer compiled.deinit();
    const request: engine.ActionRequest = .{
        .execution_id = "run",
        .step = &compiled.nodes[0],
        .attempt = 1,
        .lease_until_ms = 1000,
        .payload = .{ .bool = true },
        .input = &.{},
        .resume_value = null,
    };
    var dispatch: Dispatch = .{ .registry = &registry, .selector = .{ .context = &fixture, .select = Fixture.select } };
    const adapter = dispatch.actions();
    const first = try adapter.run(adapter.context, allocator, io, request);
    try std.testing.expect(first.success.bool);
    fixture.version = "another";
    try std.testing.expectError(error.ImplementationVersionMismatch, adapter.run(adapter.context, allocator, io, request));
    try std.testing.expectEqual(@as(usize, 1), fixture.calls);
}

test "closing a scope withdraws a registration and joins its active dispatch lease" {
    const Fixture = struct {
        fn handle(_: ?*anyopaque, _: Allocator, _: Io, _: engine.ActionRequest) engine.RuntimeError!engine.ActionOutcome {
            return .{ .success = .null };
        }

        fn close(owner: *scoped.Scope, done: *Io.Event, io: Io) bool {
            var report = owner.close(.success);
            defer report.deinit();
            defer done.set(io);
            var cursor: usize = 0;
            return report.nextFailure(&cursor) == null;
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var registry = Registry.init(allocator, io);
    defer registry.deinit() catch |err| std.log.err("Closing test action registry failed {t}", .{err});
    var owner = scoped.Scope.init(allocator, io, .sequential);
    defer {
        var report = owner.close(.success);
        report.deinit();
    }
    const implementation: Implementation = .{
        .name = "owned",
        .implementation_version = "alive",
        .actions = .{ .context = null, .run = Fixture.handle },
    };
    try registry.add(&owner, &implementation, false);
    var lease = registry.acquire(implementation.name).?;
    defer lease.release();
    var done: Io.Event = .unset;
    var future = try io.concurrent(Fixture.close, .{ &owner, &done, io });
    defer {
        lease.release();
        _ = future.cancel(io);
    }
    for (0..1000) |_| {
        var current = registry.acquire(implementation.name) orelse break;
        current.release();
        try io.sleep(.fromMilliseconds(1), .awake);
    } else return error.RegistrationDidNotClose;
    try std.testing.expect(!done.isSet());
    try std.testing.expectError(error.ImplementationsInUse, registry.deinit());
    try std.testing.expectEqualStrings("alive", lease.version().?);
    lease.release();
    try std.testing.expect(future.await(io));
    try std.testing.expect(done.isSet());
}
