//! Private recovery of graph observers for one independently admitted catalog pair.
const std = @import("std");
const bridge = @import("engine_projection.zig");
const evidence = @import("engine_supervisor_evidence.zig");
const projection = @import("engine_projection_graph.zig");
const graph = @import("engine_supervisor_graph.zig");
const ordering = @import("engine_supervisor_ordering.zig");
const journal = @import("model.zig");
const runs = @import("../run_store.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const Error = ordering.Error || error{ CatalogAlias, RegistryFull };
pub const page_size = 100;
pub const sql = @import("engine_supervisor_recovery_sql.zig");
pub const testing = @import("engine_supervisor_recovery_conformance.zig");

/// Physical identities supplied by the host that holds the two scoped database
/// handles. The admission service attests those same handles on each decision.
pub const Identity = struct { device: u64, inode: u64 };
pub const CatalogPair = struct {
    control: Identity,
    engine: Identity,

    pub fn validate(pair: CatalogPair) Error!void {
        if (pair.control.inode == 0 or pair.engine.inode == 0) return error.InvalidEvent;
        if (std.meta.eql(pair.control, pair.engine)) return error.CatalogAlias;
    }
};

pub const Admission = struct {
    context: ?*const anyopaque,
    /// Verifies committed authorization for this exact Control/engine pair and
    /// root. A privileged inventory read alone confers no observer custody.
    verify: *const fn (?*const anyopaque, Allocator, Io, CatalogPair, []const u8) bridge.Error!bool,
};

pub const Cursor = union(enum) {
    first,
    next: struct { after: u53, through: u53 },
    done,
};

pub const Candidate = struct { key: u53, id: []const u8 };
pub const Page = struct {
    entries: []const Candidate,
    through: ?u53,
    has_more: bool,
};

pub const Inventory = struct {
    context: ?*const anyopaque,
    page: *const fn (?*const anyopaque, Allocator, Io, Cursor, usize) bridge.Error!Page,
};

pub const Options = struct {
    pair: CatalogPair,
    admission: Admission,
    inventory: Inventory,
    control: evidence.ControlCatalog,
    native: evidence.NativeCatalog,
    topology: projection.Catalog,
    source: bridge.Source,
    markers: evidence.Store,
    on_record: ?bridge.OnRecord = null,
    capacity: usize = 256,
    grace: Io.Duration = ordering.default_grace,
    timer: ordering.Timer = .{},
};

pub const Registration = enum { registered, already_registered, denied, missing, closed };
pub const PageResult = struct { next: Cursor, registered: usize = 0, skipped: usize = 0 };
pub const Observation = struct { status: ?runs.RunStatus, ordering: ?ordering.Result = null };

/// An opt-in host drives registered roots with tick or follows each with run.
/// Stop admission, close the registry, and join borrowed operations before deinit.
pub const Registry = struct {
    allocator: Allocator,
    options: Options,
    mutex: Io.Mutex = .init,
    entries: std.StringHashMapUnmanaged(*Entry) = .empty,
    closed: bool = false,

    pub fn init(allocator: Allocator, options: Options) Error!Registry {
        try options.pair.validate();
        if (options.capacity == 0 or options.capacity > 4096) return error.InvalidEvent;
        return .{ .allocator = allocator, .options = options };
    }

    pub fn deinit(registry: *Registry) void {
        var entries = registry.entries.valueIterator();
        while (entries.next()) |entry| entry.*.destroy();
        registry.entries.deinit(registry.allocator);
        registry.* = undefined;
    }

    pub fn close(registry: *Registry, io: Io) void {
        registry.mutex.lockUncancelable(io);
        defer registry.mutex.unlock(io);
        registry.closed = true;
        var entries = registry.entries.valueIterator();
        while (entries.next()) |entry| entry.*.host.close(io);
    }

    /// Hands off a committed launch receipt. The admission port must validate
    /// that receipt even when the independent native writer has yet to appear.
    pub fn registerAccepted(registry: *Registry, io: Io, id: []const u8) Error!Registration {
        return registry.register(io, id, true);
    }

    /// Recovers only independently proven native wrappers. A run disappearing
    /// between phases is skipped. The bound is inherited by the next page.
    pub fn recoverPage(registry: *Registry, io: Io, cursor: Cursor, limit: usize) Error!PageResult {
        if (cursor == .done) return .{ .next = .done };
        if (limit == 0 or limit > page_size) return error.InvalidEvent;
        if (cursor == .next and cursor.next.after >= cursor.next.through) return error.InvalidEvent;
        var arena: std.heap.ArenaAllocator = .init(registry.allocator);
        defer arena.deinit();
        const batch = try registry.options.inventory.page(registry.options.inventory.context, arena.allocator(), io, cursor, limit);
        if (batch.entries.len > limit or (batch.has_more and batch.entries.len == 0)) return error.DecodeFailed;
        if (cursor == .next and batch.through != cursor.next.through) return error.DecodeFailed;
        var previous: ?u53 = if (cursor == .next) cursor.next.after else null;
        for (batch.entries) |row| {
            _ = try journal.identifierLength(row.id);
            if (batch.through == null or row.key > batch.through.? or (previous != null and row.key <= previous.?))
                return error.DecodeFailed;
            previous = row.key;
        }
        if (batch.has_more and previous.? >= batch.through.?) return error.DecodeFailed;
        var result: PageResult = .{ .next = if (batch.has_more) .{
            .next = .{ .after = previous.?, .through = batch.through.? },
        } else .done };
        for (batch.entries) |row| {
            switch (try registry.register(io, row.id, false)) {
                .registered => result.registered += 1,
                .already_registered, .denied, .missing => result.skipped += 1,
                .closed => return .{ .next = .done, .registered = result.registered, .skipped = result.skipped },
            }
        }
        return result;
    }

    /// Borrowed registered root identifiers for scheduler composition.
    /// Returned identifiers are owned by the caller's arena.
    pub fn activeIds(registry: *Registry, allocator: Allocator, io: Io) Error![]const []const u8 {
        try registry.mutex.lock(io);
        defer registry.mutex.unlock(io);
        if (registry.closed) return &.{};
        const result = try allocator.alloc([]const u8, registry.entries.count());
        errdefer allocator.free(result);
        var keys = registry.entries.keyIterator();
        var len: usize = 0;
        errdefer for (result[0..len]) |id| allocator.free(id);
        while (keys.next()) |key| : (len += 1) result[len] = try allocator.dupe(u8, key.*);
        return result;
    }

    pub fn tick(registry: *Registry, io: Io, id: []const u8) Error!?graph.Tick {
        const entry = (try registry.acquire(io, id)) orelse return null;
        defer registry.release(io, entry);
        try entry.refreshGeneration(io);
        return try entry.host.tick(io);
    }

    pub fn run(registry: *Registry, io: Io, id: []const u8) Error!?graph.Tick {
        const entry = (try registry.acquire(io, id)) orelse return null;
        defer registry.release(io, entry);
        try entry.refreshGeneration(io);
        return try entry.host.run(io);
    }

    /// Releases an observer's hold. The retained entry is reclaimed after any
    /// reader or follower borrowing it finishes.
    pub fn retire(registry: *Registry, io: Io, id: []const u8) void {
        registry.mutex.lockUncancelable(io);
        defer registry.mutex.unlock(io);
        const removed = registry.entries.fetchRemove(id) orelse return;
        removed.value.host.close(io);
        removed.value.release();
    }

    /// Preserves the host's authorized ordinary reader. Only a terminal read
    /// for a registered root outside a mutation waits for projected evidence.
    pub fn readExecution(registry: *Registry, io: Io, id: []const u8, scope: graph.CallScope, reader: graph.ExecutionRead) Error!Observation {
        const first = try reader.read(reader.context, io, id);
        if (first == null or !runs.terminal(first.?) or scope != .outside) return .{ .status = first };
        const entry = (try registry.acquire(io, id)) orelse return .{ .status = first };
        defer registry.release(io, entry);
        const guard: ordering.Ordering = .{
            .custody = entry.custody(),
            .destination = registry.options.markers.destination,
            .digest = registry.options.markers.digest,
            .grace = registry.options.grace,
            .timer = registry.options.timer,
        };
        const outcome = try guard.wait(registry.allocator, io, id, scope, .{
            .context = entry,
            .wait = Entry.awaitRoot,
            .generation = Entry.observedGeneration,
        });
        return .{ .status = try reader.read(reader.context, io, id), .ordering = outcome };
    }

    fn register(registry: *Registry, io: Io, id: []const u8, allow_missing: bool) Error!Registration {
        _ = try journal.identifierLength(id);
        var arena: std.heap.ArenaAllocator = .init(registry.allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const options = registry.options;
        if (!try options.admission.verify(options.admission.context, scratch, io, options.pair, id)) return .denied;
        const entry = try registry.allocator.create(Entry);
        var retained = false;
        defer if (!retained) registry.allocator.destroy(entry);
        const owned_id = try registry.allocator.dupe(u8, id);
        defer if (!retained) registry.allocator.free(owned_id);
        entry.* = .{
            .allocator = registry.allocator,
            .pair = options.pair,
            .admission = options.admission,
            .source = options.source,
            .id = owned_id,
        };
        const root: evidence.Root = .{ .run_id = entry.id, .custody = entry.custody(), .control = options.control, .native = options.native };
        const state = root.probe(scratch, io) catch |err| switch (err) {
            error.FenceLost => return .denied,
            else => return err,
        };
        if (state == .control_missing or (state == .native_missing and !allow_missing)) return .missing;
        try registry.mutex.lock(io);
        defer registry.mutex.unlock(io);
        if (registry.closed) return .closed;
        if (registry.entries.contains(id)) return .already_registered;
        if (registry.entries.count() >= options.capacity) return error.RegistryFull;
        try entry.host.init(registry.allocator, .{
            .root = root,
            .catalog = options.topology,
            .source = entry.journalSource(),
            .markers = options.markers,
            .on_record = options.on_record,
        });
        errdefer entry.host.deinit();
        try registry.entries.put(registry.allocator, entry.id, entry);
        retained = true;
        return .registered;
    }

    fn acquire(registry: *Registry, io: Io, id: []const u8) Error!?*Entry {
        try registry.mutex.lock(io);
        defer registry.mutex.unlock(io);
        if (registry.closed) return null;
        const entry = registry.entries.get(id) orelse return null;
        entry.references += 1;
        return entry;
    }

    fn release(registry: *Registry, io: Io, entry: *Entry) void {
        registry.mutex.lockUncancelable(io);
        defer registry.mutex.unlock(io);
        entry.release();
    }
};

const Entry = struct {
    allocator: Allocator,
    pair: CatalogPair,
    admission: Admission,
    source: bridge.Source,
    id: []const u8,
    host: graph.Host = undefined,
    generation: std.atomic.Value(u64) = .init(0),
    references: usize = 1,

    fn custody(entry: *const Entry) bridge.RootAuthority {
        return .{ .context = entry, .verify = verify };
    }

    fn verify(context: ?*const anyopaque, arena: Allocator, io: Io, binding: bridge.Binding) bridge.Error!bool {
        const entry: *const Entry = @ptrCast(@alignCast(context orelse return error.FenceLost));
        if (!same(binding.control_run_id, entry.id) or !same(binding.execution_id, entry.id)) return false;
        return entry.admission.verify(entry.admission.context, arena, io, entry.pair, entry.id);
    }

    fn journalSource(entry: *const Entry) bridge.Source {
        return .{
            .context = entry,
            .generations = switch (entry.source.generations) {
                .versioned => .{ .versioned = nativeGeneration },
                .unrewindable => .unrewindable,
            },
            .entries = nativeEntries,
            .max_entry_bytes = entry.source.max_entry_bytes,
        };
    }

    fn nativeGeneration(context: ?*const anyopaque, io: Io, id: []const u8) bridge.Error!bridge.Generation {
        const entry: *Entry = @ptrCast(@alignCast(@constCast(context orelse return error.ReadFailed)));
        const generation = try entry.source.generations.versioned(entry.source.context, io, id);
        try generation.validate();
        if (same(id, entry.id)) entry.observe(generation.value);
        return generation;
    }

    fn nativeEntries(context: ?*const anyopaque, allocator: Allocator, io: Io, options: journal.EntriesOptions, detail: *journal.ErrorDetail) bridge.Error!journal.EntriesPage {
        const entry: *const Entry = @ptrCast(@alignCast(context orelse return error.ReadFailed));
        return entry.source.entries(entry.source.context, allocator, io, options, detail);
    }

    fn observe(entry: *Entry, generation: u53) void {
        _ = entry.generation.fetchMax(@as(u64, generation) + 1, .monotonic);
    }

    fn refreshGeneration(entry: *Entry, io: Io) Error!void {
        var arena: std.heap.ArenaAllocator = .init(entry.allocator);
        defer arena.deinit();
        const state = try entry.host.options.root.probe(arena.allocator(), io);
        if (state == .ready) entry.observe(state.ready.generation.value);
    }

    fn observedGeneration(context: ?*const anyopaque, io: Io) Io.Cancelable!?u53 {
        const entry: *const Entry = @ptrCast(@alignCast(context orelse return null));
        try io.checkCancel();
        const observed = entry.generation.load(.monotonic);
        return if (observed == 0) null else @intCast(observed - 1);
    }

    fn awaitRoot(context: ?*const anyopaque, io: Io) graph.Error!graph.Wait {
        const entry: *Entry = @ptrCast(@alignCast(@constCast(context orelse return error.ReadFailed)));
        return entry.host.awaitRoot(io, .outside, .none);
    }

    fn release(entry: *Entry) void {
        entry.references -= 1;
        if (entry.references == 0) entry.destroy();
    }

    fn destroy(entry: *Entry) void {
        entry.host.deinit();
        const allocator = entry.allocator;
        allocator.free(entry.id);
        allocator.destroy(entry);
    }
};

fn same(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}
