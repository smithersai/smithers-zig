//! Attended permission decisions, captured ceilings, and durable activation.
const std = @import("std");
const cap = @import("capability.zig");
const permission = cap.permission;
const crypto = @import("crypto.zig");
const resource = @import("capability/resource.zig");
const kernel = @import("kernel.zig");

const Allocator = std.mem.Allocator;
const Rule = permission.Rule;
const Pattern = cap.CapabilityPattern;
const Ceiling = cap.CapabilitySet;
const Failure = permission.DecodedPermissionError;
pub const max_rules = 1024;
pub const max_pending = 1024;
pub const max_envelope_patterns = 256;
pub const max_event_bytes = 256 * 1024;
pub const max_identity_length = 4096;
pub const max_persist_duration: std.Io.Duration = .fromSeconds(30);

pub const Error = Allocator.Error || std.Io.Cancelable || error{
    DuplicateRequest,
    RequestNotFound,
    JournalFailed,
    StoreClosed,
    InvalidResolution,
};

pub const Resolution = enum { once, run, remembered, deny };
pub const EnvelopeScope = enum { run, remembered };

pub const Persist = struct {
    context: ?*anyopaque,
    /// A successful return means the encoded event is durable. The adapter owns deadline enforcement.
    write: *const fn (?*anyopaque, std.Io, []const u8, std.Io.Timeout) Error!void,
};

pub const CapturedRule = struct {
    rule: Rule,
    groups: []const Ceiling.Group = &.{},
};

pub const Options = struct {
    attended: bool = false,
    bind_ceiling: bool = false,
    configured: []const Rule = &.{},
    run_rules: []const CapturedRule = &.{},
    remembered: []const Rule = &.{},
    run_id: ?[]const u8 = null,
    plan_digest: ?[]const u8 = null,
    persist: ?Persist = null,
};

pub const Envelope = struct {
    plan_digest: []const u8,
    patterns: []const Pattern,
    scope: EnvelopeScope = .run,
};

const Pending = struct {
    failure: *const Failure,
    ceiling: *const Ceiling,
    event: std.Io.Event = .unset,
    outcome: enum { waiting, allowed, denied, closed } = .waiting,
    resolving: bool = false,

    fn request(pending: *const Pending) permission.PermissionRequired {
        return pending.failure.value.permission_required;
    }
};

pub const View = struct {
    store: *Store,
    ceiling: *const Ceiling,

    pub fn check(view: View, allocator: Allocator, request: cap.Capability, meta: std.json.ObjectMap, ambient: *const Ceiling) Error!?Failure {
        const store = view.store;
        var effective = try intersect(allocator, view.ceiling, ambient);
        defer effective.deinit();
        const tier = try cap.tierOf(allocator, request, .{ .workspace_root = store.workspace_root });

        var failure = permission.permissionRequired(allocator, .{
            .request_id = "permission-0",
            .run_id = store.run_id,
            .capability = request,
            .tier = tier,
            .meta = meta,
        }) catch |err| return validationError(err);
        var transferred = false;
        defer if (!transferred) failure.deinit();

        try store.mutex.lock(store.io);
        var locked = true;
        defer if (locked) store.mutex.unlock(store.io);
        if (store.closed) return error.StoreClosed;
        if (!effective.allows(request)) return try deny(allocator, request, "outside capability ceiling");
        switch (store.evaluate(request)) {
            .allow => return null,
            .deny => return try deny(allocator, request, "denied by permission policy"),
            .ask => {},
        }
        if (store.next_id == std.math.maxInt(u64)) return error.InvalidResolution;
        const id = store.next_id;
        store.next_id += 1;
        failure.value.permission_required.request_id = try std.fmt.allocPrint(failure.arena.allocator(), "permission-{d}", .{id});
        if (!store.attended) {
            transferred = true;
            return failure;
        }

        var pending: Pending = .{ .failure = &failure, .ceiling = &effective };
        if (store.pending.count() >= max_pending) return error.InvalidResolution;
        try store.pending.put(store.allocator, id, &pending);
        store.mutex.unlock(store.io);
        locked = false;
        defer {
            store.mutex.lockUncancelable(store.io);
            _ = store.pending.remove(id);
            store.mutex.unlock(store.io);
        }

        try pending.event.wait(store.io);
        return switch (pending.outcome) {
            .allowed => null,
            .denied => try deny(allocator, request, "permission request denied"),
            .closed => try deny(allocator, request, "grant store closed"),
            .waiting => error.InvalidResolution,
        };
    }

    pub fn list(view: View, allocator: Allocator) Error!PendingRequests {
        const store = view.store;
        try store.mutex.lock(store.io);
        defer store.mutex.unlock(store.io);
        var result: PendingRequests = .{ .allocator = allocator };
        errdefer result.deinit();
        var pending = store.pending.iterator();
        while (pending.next()) |item| {
            const request = item.value_ptr.*.request();
            if (!view.ceiling.allows(request.capability)) continue;
            var snapshot = permission.permissionRequired(allocator, request) catch |err| return validationError(err);
            errdefer snapshot.deinit();
            try result.entries.append(allocator, .{ .id = item.key_ptr.*, .failure = snapshot });
        }
        std.mem.sortUnstable(PendingRequests.Entry, result.entries.items, {}, PendingRequests.lessThan);
        return result;
    }

    pub fn reply(view: View, request_id: []const u8, resolution: Resolution, supplied: ?Pattern) Error!void {
        const store = view.store;
        const id = parseRequestId(request_id) orelse return error.RequestNotFound;
        const retained = resolution == .run or resolution == .remembered;
        const arena = try createArena(store.allocator);
        var transferred = false;
        defer if (!transferred) destroyArena(arena);
        const allocator = arena.allocator();

        try store.mutex.lock(store.io);
        var locked = true;
        defer if (locked) store.mutex.unlock(store.io);
        if (store.closed) return error.StoreClosed;
        const waiting = store.pending.get(id) orelse return error.RequestNotFound;
        const request = waiting.request();
        if (waiting.resolving or !view.ceiling.allows(request.capability)) return error.RequestNotFound;
        const pattern = if (retained)
            supplied orelse cap.patternFromCapability(request.capability) orelse return error.InvalidResolution
        else
            Pattern{ .action = .exact(request.capability.action), .resource = request.capability.resource };
        const copied = try copyPattern(allocator, pattern);
        if (retained) {
            if (resolution == .run and store.plan_digest == null) return error.InvalidResolution;
            // A reply is constrained by its bound view, and run rules additionally
            // retain the original caller's entire ceiling.
            if (!fitsCeiling(view.ceiling, copied) or
                !try validGrantPattern(allocator, copied, request.capability, request.tier, store.workspace_root))
                return error.InvalidResolution;
            if (store.ruleCount() + store.reserved >= max_rules) return error.InvalidResolution;
        }

        const groups = if (resolution == .run) try copyGroups(allocator, waiting.ceiling.groups) else &.{};
        var wire: std.heap.ArenaAllocator = .init(store.allocator);
        defer wire.deinit();
        const payload = try replyEvent(wire.allocator(), store, request, resolution, copied, groups);
        waiting.resolving = true;
        if (retained) store.reserved += 1;
        store.mutex.unlock(store.io);
        locked = false;
        const persisted = store.persistEvent(payload);
        store.mutex.lockUncancelable(store.io);
        locked = true;
        if (store.pending.get(id)) |entry| entry.resolving = false;
        if (retained) store.reserved -= 1;
        try persisted;
        if (store.closed) return error.StoreClosed;

        if (retained) {
            const rule: Rule = .{ .effect = .allow, .pattern = copied };
            if (resolution == .run) {
                store.run_rules.appendAssumeCapacity(.{ .rule = rule, .groups = groups });
            } else {
                store.remembered.appendAssumeCapacity(rule);
            }
            store.owned.appendAssumeCapacity(arena);
            transferred = true;
            store.resolveCovered();
            return;
        }
        const entry = store.pending.fetchRemove(id) orelse return error.RequestNotFound;
        entry.value.outcome = if (resolution == .deny) .denied else .allowed;
        entry.value.event.set(store.io);
    }

    pub fn grantEnvelope(view: View, envelope: Envelope) Error!void {
        const store = view.store;
        if (envelope.patterns.len == 0) return;
        const expected = store.plan_digest orelse return error.InvalidResolution;
        if (!std.mem.eql(u8, envelope.plan_digest, expected)) return error.InvalidResolution;

        const arena = try createArena(store.allocator);
        var transferred = false;
        defer if (!transferred) destroyArena(arena);
        const allocator = arena.allocator();
        const patterns = try canonicalPatterns(allocator, envelope.patterns);
        for (patterns) |pattern| {
            if (!fitsCeiling(view.ceiling, pattern) or
                !try validEnvelopePattern(allocator, pattern, store.workspace_root)) return error.InvalidResolution;
        }
        var wire: std.heap.ArenaAllocator = .init(store.allocator);
        defer wire.deinit();
        const signature = try signatureOf(wire.allocator(), store.digester, expected, envelope.scope, patterns);
        const payload = try envelopeEvent(wire.allocator(), store, expected, envelope.scope, patterns);
        var flight: EnvelopeFlight = .{};

        try store.mutex.lock(store.io);
        if (store.closed) {
            store.mutex.unlock(store.io);
            return error.StoreClosed;
        }
        if (store.granted.contains(signature)) {
            store.mutex.unlock(store.io);
            return;
        }
        if (store.granting.get(signature)) |current| {
            current.waiters += 1;
            store.mutex.unlock(store.io);
            return awaitEnvelope(store, current);
        }
        if (store.ruleCount() + store.reserved + patterns.len > max_rules or
            store.granting.count() + store.granted.count() >= max_rules)
        {
            store.mutex.unlock(store.io);
            return error.InvalidResolution;
        }
        store.granting.putAssumeCapacity(signature, &flight);
        store.reserved += patterns.len;
        store.mutex.unlock(store.io);

        const persisted = store.persistEvent(payload);
        store.mutex.lockUncancelable(store.io);
        if (persisted) |_| {
            if (store.closed) {
                flight.failure = error.StoreClosed;
            } else {
                const rules = if (envelope.scope == .run) &store.envelopes else &store.remembered;
                for (patterns) |pattern| rules.appendAssumeCapacity(.{ .effect = .allow, .pattern = pattern });
                store.owned.appendAssumeCapacity(arena);
                transferred = true;
                store.granted.putAssumeCapacity(signature, {});
                store.resolveCovered();
            }
        } else |err| flight.failure = err;
        _ = store.granting.remove(signature);
        store.reserved -= patterns.len;
        flight.completed = true;
        flight.done.set(store.io);
        const has_waiters = flight.waiters != 0;
        store.mutex.unlock(store.io);
        if (has_waiters) {
            flight.drained.waitUncancelable(store.io);
            store.mutex.lockUncancelable(store.io);
            store.mutex.unlock(store.io);
        }
        if (flight.failure) |err| return err;
    }

    fn awaitEnvelope(store: *Store, flight: *EnvelopeFlight) Error!void {
        defer {
            store.mutex.lockUncancelable(store.io);
            flight.waiters -= 1;
            if (flight.completed and flight.waiters == 0) flight.drained.set(store.io);
            store.mutex.unlock(store.io);
        }
        try flight.done.wait(store.io);
        if (flight.failure) |err| return err;
    }
};

const EnvelopeFlight = struct {
    waiters: usize = 0,
    completed: bool = false,
    done: std.Io.Event = .unset,
    drained: std.Io.Event = .unset,
    failure: ?Error = null,
};

pub const PendingRequests = struct {
    allocator: Allocator,
    entries: std.ArrayList(Entry) = .empty,

    pub const Entry = struct { id: u64, failure: Failure };

    pub fn deinit(requests: *PendingRequests) void {
        for (requests.entries.items) |*entry| entry.failure.deinit();
        requests.entries.deinit(requests.allocator);
        requests.* = undefined;
    }

    fn lessThan(_: void, lhs: Entry, rhs: Entry) bool {
        return lhs.id < rhs.id;
    }
};

pub const Policy = struct {
    arena: *std.heap.ArenaAllocator,
    ceiling: Ceiling,
    groups: [4][]const CapturedRule,

    pub fn deinit(policy: *Policy) void {
        destroyArena(policy.arena);
        policy.* = undefined;
    }
};

pub const Attenuated = struct {
    store: *Store,
    ceiling: Ceiling,

    pub fn deinit(attenuated: *Attenuated) void {
        attenuated.ceiling.deinit();
        attenuated.* = undefined;
    }

    pub fn view(attenuated: *const Attenuated) View {
        return .{ .store = attenuated.store, .ceiling = &attenuated.ceiling };
    }
};

pub const HostView = struct {
    view: View,
    ambient: *const Ceiling,

    pub fn service(host: *HostView) kernel.GrantStore {
        return .{ .context = host, .check = check };
    }

    fn check(context: ?*anyopaque, allocator: Allocator, _: std.Io, request: cap.Capability, metadata: std.json.Value) kernel.HostError!void {
        const host: *HostView = @ptrCast(@alignCast(context.?));
        const meta: std.json.ObjectMap = switch (metadata) {
            .object => |map| map,
            .null => .{},
            else => return error.GrantStoreError,
        };
        if (host.view.check(allocator, request, meta, host.ambient) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.Canceled => return error.Canceled,
            else => return error.GrantStoreError,
        }) |value| {
            var failure = value;
            defer failure.deinit();
            return switch (failure.value) {
                .permission_required => error.PermissionRequired,
                .permission_denied => error.PermissionDenied,
                .grant_store => error.GrantStoreError,
            };
        }
    }
};

/// The I/O and allocator are shared by servicing tasks and must support concurrent use.
/// Call close before waiting for calling tasks to leave, then deinit with exclusive access.
pub const Store = struct {
    allocator: Allocator,
    io: std.Io,
    digester: crypto.Digest,
    root: *std.heap.ArenaAllocator,
    workspace_root: []const u8,
    ceiling: Ceiling,
    run_id: ?[]const u8,
    plan_digest: ?[]const u8,
    persist: ?Persist,
    attended: bool,
    mutex: std.Io.Mutex = .init,
    closed: bool = false,
    next_id: u64 = 1,
    reserved: usize = 0,
    configured: []const Rule,
    envelopes: std.ArrayList(Rule),
    run_rules: std.ArrayList(CapturedRule),
    remembered: std.ArrayList(Rule),
    owned: std.ArrayList(*std.heap.ArenaAllocator),
    pending: std.AutoHashMapUnmanaged(u64, *Pending) = .empty,
    granting: std.AutoHashMapUnmanaged([32]u8, *EnvelopeFlight) = .empty,
    granted: std.AutoHashMapUnmanaged([32]u8, void) = .empty,

    pub fn init(allocator: Allocator, io: std.Io, digester: crypto.Digest, workspace_root: []const u8, constructor_ceiling: *const Ceiling, options: Options) Error!Store {
        if (!validIdentity(workspace_root) or
            options.configured.len > max_rules or options.run_rules.len > max_rules or options.remembered.len > max_rules or
            options.configured.len + options.run_rules.len + options.remembered.len > max_rules) return error.InvalidResolution;
        if (options.run_id) |id| if (!validIdentity(id)) return error.InvalidResolution;
        if (options.plan_digest) |id| if (!validIdentity(id)) return error.InvalidResolution;
        const root = try createArena(allocator);
        errdefer destroyArena(root);
        const scratch = root.allocator();
        var store: Store = .{
            .allocator = allocator,
            .io = io,
            .digester = digester,
            .root = root,
            .workspace_root = try scratch.dupe(u8, workspace_root),
            .ceiling = Ceiling.fromGroups(scratch, if (options.bind_ceiling) constructor_ceiling.groups else &.{}) catch |err| return validationError(err),
            .run_id = if (options.run_id) |id| try scratch.dupe(u8, id) else null,
            .plan_digest = if (options.plan_digest) |id| try scratch.dupe(u8, id) else null,
            .persist = options.persist,
            .attended = options.attended,
            .configured = try copyRules(scratch, options.configured),
            .envelopes = try std.ArrayList(Rule).initCapacity(scratch, max_rules),
            .run_rules = try std.ArrayList(CapturedRule).initCapacity(scratch, max_rules),
            .remembered = try std.ArrayList(Rule).initCapacity(scratch, max_rules),
            .owned = try std.ArrayList(*std.heap.ArenaAllocator).initCapacity(scratch, max_rules),
        };
        try store.granted.ensureTotalCapacity(scratch, max_rules);
        try store.granting.ensureTotalCapacity(scratch, max_rules);
        for (options.run_rules) |entry| {
            const captured = Ceiling.fromGroups(scratch, entry.groups) catch |err| return validationError(err);
            const narrowed = try intersect(scratch, constructor_ceiling, &captured);
            store.run_rules.appendAssumeCapacity(.{
                .rule = .{ .effect = entry.rule.effect, .pattern = try copyPattern(scratch, entry.rule.pattern) },
                .groups = narrowed.groups,
            });
        }
        store.remembered.appendSliceAssumeCapacity(try copyRules(scratch, options.remembered));
        return store;
    }

    pub fn view(store: *Store) View {
        return .{ .store = store, .ceiling = &store.ceiling };
    }

    pub fn attenuate(parent: View, allocator: Allocator, ceiling: *const Ceiling) Error!Attenuated {
        return .{ .store = parent.store, .ceiling = try intersect(allocator, parent.ceiling, ceiling) };
    }

    pub fn policy(view_value: View, allocator: Allocator, ambient: *const Ceiling) Error!Policy {
        const store = view_value.store;
        try store.mutex.lock(store.io);
        defer store.mutex.unlock(store.io);
        if (store.closed) return error.StoreClosed;
        const arena = try createArena(allocator);
        errdefer destroyArena(arena);
        const scratch = arena.allocator();
        const captured = try scratch.alloc(CapturedRule, store.run_rules.items.len);
        for (store.run_rules.items, captured) |entry, *copy| {
            copy.* = .{
                .rule = .{ .effect = entry.rule.effect, .pattern = try copyPattern(scratch, entry.rule.pattern) },
                .groups = try copyGroups(scratch, entry.groups),
            };
        }
        return .{
            .arena = arena,
            .ceiling = try intersect(scratch, view_value.ceiling, ambient),
            .groups = .{
                try captureRules(scratch, store.configured),
                try captureRules(scratch, store.envelopes.items),
                captured,
                try captureRules(scratch, store.remembered.items),
            },
        };
    }

    pub fn close(store: *Store) void {
        store.mutex.lockUncancelable(store.io);
        defer store.mutex.unlock(store.io);
        store.closed = true;
        var entries = store.pending.valueIterator();
        while (entries.next()) |entry| {
            entry.*.outcome = .closed;
            entry.*.event.set(store.io);
        }
        store.pending.clearRetainingCapacity();
    }

    pub fn deinit(store: *Store) void {
        for (store.owned.items) |arena| destroyArena(arena);
        store.pending.deinit(store.allocator);
        destroyArena(store.root);
        store.* = undefined;
    }

    fn ruleCount(store: *const Store) usize {
        return store.configured.len + store.envelopes.items.len + store.run_rules.items.len + store.remembered.items.len;
    }

    fn evaluate(store: *const Store, request: cap.Capability) permission.RuleEffect {
        var usable: [max_rules]Rule = undefined;
        var count: usize = 0;
        for (store.run_rules.items) |entry| {
            if (!groupsAllow(entry.groups, request)) continue;
            usable[count] = entry.rule;
            count += 1;
        }
        return permission.evaluate(&.{ store.configured, store.envelopes.items, usable[0..count], store.remembered.items }, request);
    }

    fn resolveCovered(store: *Store) void {
        // AutoHashMap iterators permit removing the current entry.
        var requests = store.pending.iterator();
        while (requests.next()) |item| {
            const request = item.value_ptr.*;
            if (store.evaluate(request.request().capability) != .allow) continue;
            const id = item.key_ptr.*;
            _ = store.pending.remove(id);
            request.outcome = .allowed;
            request.event.set(store.io);
        }
    }

    fn persistEvent(store: *Store, payload: []const u8) Error!void {
        const persist = store.persist orelse return;
        return persist.write(persist.context, store.io, payload, .{
            .duration = .{ .clock = .awake, .raw = max_persist_duration },
        }) catch |err| switch (err) {
            error.Canceled => error.Canceled,
            else => error.JournalFailed,
        };
    }
};

fn validationError(err: anyerror) Error {
    return if (err == error.OutOfMemory) error.OutOfMemory else error.InvalidResolution;
}

fn deny(allocator: Allocator, request: cap.Capability, reason: []const u8) Error!Failure {
    return permission.permissionDenied(allocator, .{ .capability = request, .reason = reason }) catch |err| return validationError(err);
}

fn groupsAllow(groups: []const Ceiling.Group, request: cap.Capability) bool {
    for (groups) |group| {
        for (group) |pattern| {
            if (cap.matches(pattern, request)) break;
        } else return false;
    }
    return true;
}

fn copyPattern(allocator: Allocator, pattern: Pattern) Error!Pattern {
    _ = Pattern.init(pattern.action, pattern.resource) catch return error.InvalidResolution;
    return .{ .action = pattern.action, .resource = try allocator.dupe(u8, pattern.resource) };
}

fn copyRules(allocator: Allocator, rules: []const Rule) Error![]const Rule {
    const copies = try allocator.alloc(Rule, rules.len);
    for (rules, copies) |rule, *copy| copy.* = .{ .effect = rule.effect, .pattern = try copyPattern(allocator, rule.pattern) };
    return copies;
}

fn captureRules(allocator: Allocator, rules: []const Rule) Error![]const CapturedRule {
    const copies = try allocator.alloc(CapturedRule, rules.len);
    for (rules, copies) |rule, *copy| copy.* = .{ .rule = .{ .effect = rule.effect, .pattern = try copyPattern(allocator, rule.pattern) } };
    return copies;
}

fn copyGroups(allocator: Allocator, groups: []const Ceiling.Group) Error![]const Ceiling.Group {
    const copies = try allocator.alloc(Ceiling.Group, groups.len);
    for (groups, copies) |group, *copy| {
        const patterns = try allocator.alloc(Pattern, group.len);
        for (group, patterns) |pattern, *entry| entry.* = try copyPattern(allocator, pattern);
        copy.* = patterns;
    }
    return copies;
}

fn intersect(allocator: Allocator, first: *const Ceiling, second: *const Ceiling) Error!Ceiling {
    return Ceiling.intersect(allocator, first, second) catch |err| return validationError(err);
}

fn createArena(allocator: Allocator) Allocator.Error!*std.heap.ArenaAllocator {
    const arena = try allocator.create(std.heap.ArenaAllocator);
    arena.* = .init(allocator);
    return arena;
}

fn destroyArena(arena: *std.heap.ArenaAllocator) void {
    const allocator = arena.child_allocator;
    arena.deinit();
    allocator.destroy(arena);
}

fn validIdentity(text: []const u8) bool {
    const length = resource.utf16Length(text) orelse return false;
    return length > 0 and length <= max_identity_length and std.mem.findScalar(u8, text, 0) == null;
}

fn parseRequestId(text: []const u8) ?u64 {
    const prefix = "permission-";
    if (!std.mem.startsWith(u8, text, prefix)) return null;
    const suffix = text[prefix.len..];
    if (suffix.len == 0 or suffix.len > 20 or suffix[0] == '0') return null;
    for (suffix) |byte| if (!std.ascii.isDigit(byte)) return null;
    return std.fmt.parseInt(u64, suffix, 10) catch |err| switch (err) {
        error.Overflow, error.InvalidCharacter => null,
    };
}

fn fitsCeiling(ceiling: *const Ceiling, pattern: Pattern) bool {
    for (ceiling.groups) |group| {
        for (group) |allow| {
            if (cap.subsumes(allow, pattern)) break;
        } else return false;
    }
    return true;
}

pub fn validGrantPattern(allocator: Allocator, pattern: Pattern, request: cap.Capability, tier: cap.EffectTier, workspace: []const u8) Error!bool {
    if (pattern.action != cap.PatternAction.exact(request.action) or !cap.matches(pattern, request)) return false;
    if (!cap.isLiteralResource(pattern.resource) and std.mem.eql(u8, pattern.resource, request.resource)) return false;
    const actual = cap.tierOf(allocator, request, .{ .workspace_root = workspace }) catch |err| return validationError(err);
    if (actual != tier) return false;
    if (request.action != .@"fs:write") return true;
    if (tier == .irreversible) return cap.isLiteralResource(pattern.resource);
    return std.mem.eql(u8, pattern.resource, workspace) or try withinWorkspace(allocator, pattern, workspace);
}

pub fn validEnvelopePattern(allocator: Allocator, pattern: Pattern, workspace: []const u8) Error!bool {
    if (std.mem.endsWith(u8, @tagName(pattern.action), "*")) return false;
    if (pattern.action != .@"fs:write" or cap.isLiteralResource(pattern.resource)) return true;
    return withinWorkspace(allocator, pattern, workspace);
}

fn withinWorkspace(allocator: Allocator, pattern: Pattern, workspace: []const u8) Error!bool {
    const root = try std.mem.concat(allocator, u8, &.{ std.mem.trimEnd(u8, workspace, "/\\"), "/**" });
    defer allocator.free(root);
    const within = Pattern.init(.@"fs:write", root) catch return error.InvalidResolution;
    return cap.subsumes(within, pattern);
}

fn canonicalPatterns(allocator: Allocator, patterns: []const Pattern) Error![]const Pattern {
    if (patterns.len > max_envelope_patterns) return error.InvalidResolution;
    const copy = try allocator.alloc(Pattern, patterns.len);
    for (patterns, copy) |pattern, *entry| entry.* = try copyPattern(allocator, pattern);
    std.mem.sortUnstable(Pattern, copy, {}, lessPattern);
    var unique: usize = 0;
    for (copy) |pattern| {
        if (unique > 0 and !lessPattern({}, copy[unique - 1], pattern)) continue;
        copy[unique] = pattern;
        unique += 1;
    }
    return copy[0..unique];
}

fn lessPattern(_: void, left: Pattern, right: Pattern) bool {
    const order = std.mem.order(u8, @tagName(left.action), @tagName(right.action));
    if (order != .eq) return order == .lt;
    return resource.utf16Order(left.resource, right.resource) == .lt;
}

pub fn envelopeSignature(allocator: Allocator, digester: crypto.Digest, envelope: Envelope) Error![71]u8 {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const patterns = try canonicalPatterns(scratch, envelope.patterns);
    const signature = try signatureOf(scratch, digester, envelope.plan_digest, envelope.scope, patterns);
    return "sha256:".* ++ std.fmt.bytesToHex(signature, .lower);
}

fn signatureOf(allocator: Allocator, digester: crypto.Digest, plan_digest: []const u8, scope: EnvelopeScope, patterns: []const Pattern) Error![32]u8 {
    const formatted = try allocator.alloc([]const u8, patterns.len);
    for (patterns, formatted) |pattern, *text| text.* = try std.fmt.allocPrint(allocator, "{s}:{s}", .{ @tagName(pattern.action), pattern.resource });
    const bytes = try encode(allocator, .{ .planDigest = plan_digest, .scope = scope, .patterns = formatted });
    return digester.hash(bytes) catch return error.JournalFailed;
}

fn envelopeEvent(allocator: Allocator, store: *const Store, plan_digest: []const u8, scope: EnvelopeScope, patterns: []const Pattern) Error![]u8 {
    return encode(allocator, .{
        ._tag = "@smthrs/kernel/GrantEvent/EnvelopeGrant",
        .eventType = "flows.kernel.grant.envelope.v1",
        .runId = store.run_id orelse "",
        .planDigest = plan_digest,
        .patterns = patterns,
        .scope = scope,
    });
}

fn replyEvent(allocator: Allocator, store: *const Store, request: permission.PermissionRequired, resolution: Resolution, pattern: Pattern, groups: []const Ceiling.Group) Error![]u8 {
    var out = std.Io.Writer.Allocating.init(allocator);
    defer out.deinit();
    var stream: std.json.Stringify = .{ .writer = &out.writer };
    encodeReply(&stream, store, request, resolution, pattern, groups) catch return error.OutOfMemory;
    if (out.written().len > max_event_bytes) return error.InvalidResolution;
    return out.toOwnedSlice();
}

fn encodeReply(stream: *std.json.Stringify, store: *const Store, request: permission.PermissionRequired, resolution: Resolution, pattern: Pattern, groups: []const Ceiling.Group) std.Io.Writer.Error!void {
    const names: struct { tag: []const u8, event: []const u8 } = switch (resolution) {
        .once => .{ .tag = "OnceGrant", .event = "flows.kernel.grant.once.v1" },
        .run => .{ .tag = "RunGrant", .event = "flows.kernel.grant.run.v2" },
        .remembered => .{ .tag = "RememberedGrant", .event = "flows.kernel.grant.remembered.v1" },
        .deny => .{ .tag = "DeniedGrant", .event = "flows.kernel.grant.denied.v1" },
    };
    var tag_buffer: [64]u8 = undefined;
    const tag = std.fmt.bufPrint(&tag_buffer, "@smthrs/kernel/GrantEvent/{s}", .{names.tag}) catch return error.WriteFailed;
    try stream.beginObject();
    try field(stream, "_tag", tag);
    try field(stream, "eventType", names.event);
    try field(stream, "requestId", request.request_id);
    try field(stream, "runId", store.run_id orelse "");
    if (store.plan_digest) |digest| try field(stream, "planDigest", digest);
    try field(stream, "capability", request.capability);
    try field(stream, "pattern", pattern);
    if (resolution == .run) try field(stream, "ceiling", groups);
    try field(stream, "scope", if (resolution == .deny) "once" else @tagName(resolution));
    try field(stream, "tier", request.tier);
    try stream.endObject();
}

fn field(stream: *std.json.Stringify, key: []const u8, value: anytype) std.Io.Writer.Error!void {
    try stream.objectField(key);
    try stream.write(value);
}

fn encode(allocator: Allocator, value: anytype) Error![]u8 {
    var out = std.Io.Writer.Allocating.init(allocator);
    defer out.deinit();
    std.json.Stringify.value(value, .{}, &out.writer) catch return error.OutOfMemory;
    if (out.written().len > max_event_bytes) return error.InvalidResolution;
    return out.toOwnedSlice();
}

test "unattended grants preserve hard denies, snapshots, and detached ceilings" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var unrestricted = try Ceiling.fromGroups(allocator, &.{});
    defer unrestricted.deinit();
    var limited = try Ceiling.fromPatterns(allocator, &.{try cap.parsePattern("fs:read:/repo/**")});
    defer limited.deinit();
    var store = try Store.init(allocator, io, .standard, "/repo", &unrestricted, .{
        .run_id = "run",
        .configured = &.{
            .{ .effect = .deny, .pattern = try cap.parsePattern("fs:read:/repo/private") },
        },
        .remembered = &.{
            .{ .effect = .allow, .pattern = try cap.parsePattern("fs:read:/repo/private") },
        },
    });
    defer store.deinit();
    var narrowed = try Store.attenuate(store.view(), allocator, &limited);
    defer narrowed.deinit();
    var denied = (try narrowed.view().check(allocator, try cap.parse("fs:read:/outside"), .{}, &unrestricted)).?;
    defer denied.deinit();
    try std.testing.expectEqualStrings("outside capability ceiling", denied.value.permission_denied.reason);
    var blocked = (try narrowed.view().check(allocator, try cap.parse("fs:read:/repo/private"), .{}, &unrestricted)).?;
    defer blocked.deinit();
    try std.testing.expectEqualStrings("denied by permission policy", blocked.value.permission_denied.reason);
    var request = (try narrowed.view().check(allocator, try cap.parse("fs:read:/repo/ordinary"), .{}, &unrestricted)).?;
    defer request.deinit();
    try std.testing.expectEqualStrings("permission-1", request.value.permission_required.request_id);
    try std.testing.expectEqualStrings("run", request.value.permission_required.run_id.?);
    var policy = try Store.policy(narrowed.view(), allocator, &unrestricted);
    defer policy.deinit();
    try std.testing.expectEqual(@as(usize, 1), policy.groups[0].len);
    try std.testing.expect(!policy.ceiling.allows(try cap.parse("fs:read:/outside")));
    var platform: HostView = .{ .view = narrowed.view(), .ambient = &unrestricted };
    const service = platform.service();
    try std.testing.expectError(error.PermissionRequired, service.check(
        service.context,
        allocator,
        io,
        try cap.parse("fs:read:/repo/ordinary"),
        .null,
    ));
}

test "attended run grant survives persistence retry and captures the request's ceiling" {
    const Probe = struct {
        writes: usize = 0,

        fn persist(context: ?*anyopaque, _: std.Io, payload: []const u8, timeout: std.Io.Timeout) Error!void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.writes += 1;
            if (timeout != .duration or timeout.duration.raw.nanoseconds != max_persist_duration.nanoseconds)
                return error.InvalidResolution;
            if (std.mem.find(u8, payload, "\"eventType\":\"flows.kernel.grant.run.v2\"") == null or
                std.mem.find(u8, payload, "\"ceiling\":[[{\"action\":\"fs:read\",\"resource\":\"/repo/file\"}]]") == null)
                return error.InvalidResolution;
            if (self.writes == 1) return error.JournalFailed;
        }

        fn wait(store: *Store, allocator: Allocator, ambient: *const Ceiling) Error!?Failure {
            const request = cap.Capability.init(.@"fs:read", "/repo/file") catch return error.InvalidResolution;
            return store.view().check(allocator, request, .{}, ambient);
        }
    };

    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var unrestricted = try Ceiling.fromGroups(allocator, &.{});
    defer unrestricted.deinit();
    var limited = try Ceiling.fromPatterns(allocator, &.{try cap.parsePattern("fs:read:/repo/file")});
    defer limited.deinit();
    var probe: Probe = .{};
    var store = try Store.init(allocator, io, .standard, "/repo", &unrestricted, .{
        .run_id = "r",
        .plan_digest = "p",
        .attended = true,
        .persist = .{ .context = &probe, .write = Probe.persist },
    });
    defer store.deinit();
    var future = try io.concurrent(Probe.wait, .{ &store, allocator, &limited });
    var awaited = false;
    defer if (!awaited) {
        store.close();
        if (future.await(io)) |result| {
            if (result) |value| {
                var owned = value;
                owned.deinit();
            }
        } else |err| std.log.err("grant request cleanup failed: {}", .{err});
    };

    for (0..1000) |_| {
        var requests = try store.view().list(allocator);
        defer requests.deinit();
        if (requests.entries.items.len == 1) break;
        try std.Io.sleep(io, .fromMilliseconds(1), .awake);
    } else return error.TestUnexpectedResult;

    const pattern = try cap.parsePattern("fs:read:/repo/**");
    try std.testing.expectError(error.JournalFailed, store.view().reply("permission-1", .run, pattern));
    try store.view().reply("permission-1", .run, pattern);
    const result = future.await(io);
    awaited = true;
    try std.testing.expect((try result) == null);
    try std.testing.expectEqual(@as(usize, 2), probe.writes);
    try std.testing.expectEqual(permission.RuleEffect.allow, store.evaluate(try cap.parse("fs:read:/repo/file")));
    try std.testing.expectEqual(permission.RuleEffect.ask, store.evaluate(try cap.parse("fs:read:/repo/other")));
}

test "envelopes bind their plan, canonicalize sets, and avoid duplicate persistence" {
    const Probe = struct {
        writes: usize = 0,

        fn persist(context: ?*anyopaque, _: std.Io, event: []const u8, _: std.Io.Timeout) Error!void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            if (std.mem.find(u8, event, "\"eventType\":\"flows.kernel.grant.envelope.v1\"") == null) return error.InvalidResolution;
            self.writes += 1;
        }
    };

    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var unrestricted = try Ceiling.fromGroups(allocator, &.{});
    defer unrestricted.deinit();
    var probe: Probe = .{};
    var store = try Store.init(allocator, io, .standard, "/repo", &unrestricted, .{
        .run_id = "r",
        .plan_digest = "p",
        .persist = .{ .context = &probe, .write = Probe.persist },
    });
    defer store.deinit();
    const read = try cap.parsePattern("fs:read:/repo/**");
    const write = try cap.parsePattern("fs:write:/repo/**");
    const broad = try cap.parsePattern("fs:write:/**");
    const invalid_scope = try cap.parsePattern("fs:*:/repo/**");
    try std.testing.expectError(error.InvalidResolution, store.view().grantEnvelope(.{ .plan_digest = "p", .patterns = &.{broad} }));
    try std.testing.expectError(error.InvalidResolution, store.view().grantEnvelope(.{ .plan_digest = "p", .patterns = &.{invalid_scope} }));
    try std.testing.expectError(error.InvalidResolution, store.view().grantEnvelope(.{ .plan_digest = "other", .patterns = &.{read} }));
    const first: Envelope = .{ .plan_digest = "p", .patterns = &.{ write, read, write } };
    const second: Envelope = .{ .plan_digest = "p", .patterns = &.{ read, write } };
    try std.testing.expectEqual(
        try envelopeSignature(allocator, .standard, first),
        try envelopeSignature(allocator, .standard, second),
    );
    try store.view().grantEnvelope(first);
    try store.view().grantEnvelope(second);
    try std.testing.expectEqual(@as(usize, 1), probe.writes);
    try std.testing.expectEqual(permission.RuleEffect.allow, store.evaluate(try cap.parse("fs:write:/repo/out.txt")));
    try std.testing.expectEqual(permission.RuleEffect.ask, store.evaluate(try cap.parse("fs:write:/outside")));
}
