//! Ordered, scoped on-demand snapshot requests over the transactional Electric store.
const std = @import("std");
const sqlite = @import("sqlite.zig");
const tracker = @import("snapshot_tracker.zig");
const progressive = @import("progressive.zig");
const compiler = @import("demand_compiler.zig");
const request = @import("subset_request.zig");
const http = @import("http.zig");
const retry = @import("retry.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const Error = request.Error;

pub const Services = struct {
    store: *const sqlite.Store,
    transport: http.Transport,
    decode: request.Decode = .native,
    clock: retry.Clock = .standard,
};

pub const Receipt = struct {
    first: tracker.Outcome,
    following: ?tracker.Outcome = null,
};

/// One owner per on-demand shape. The gate covers both pages of a cursor
/// demand, so a second demand cannot overtake the first demand's successor.
pub const Coordinator = struct {
    allocator: Allocator,
    io: Io,
    services: Services,
    settings: request.Settings,
    gate: Io.Mutex = .init,
    closed: std.atomic.Value(bool) = .init(false),

    pub fn init(allocator: Allocator, io: Io, services: Services, settings: request.Settings) Coordinator {
        var snapshot = settings;
        snapshot.shape.log = .changes_only;
        snapshot.initial_offset = "now";
        return .{ .allocator = allocator, .io = io, .services = services, .settings = snapshot };
    }

    /// Stop admission and join any already accepted operation. The caller
    /// may first cancel its transport workers through the injected I/O scope.
    pub fn close(self: *Coordinator) void {
        self.closed.store(true, .release);
        self.gate.lockUncancelable(self.io);
        self.gate.unlock(self.io);
    }

    /// Use the same stable operation ID when retrying an interrupted demand.
    /// A receipt replay needs no HTTP request. A reset closes the generation
    /// before a request can publish its next page.
    pub fn load(self: *Coordinator, plan: *const compiler.Compiled, id: tracker.Digest, correlation_id: []const u8) Error!Receipt {
        try self.io.checkCancel();
        if (self.closed.load(.acquire)) return error.Closed;
        try self.gate.lock(self.io);
        defer self.gate.unlock(self.io);
        if (self.closed.load(.acquire)) return error.Closed;
        var arena: std.heap.ArenaAllocator = .init(self.allocator);
        defer arena.deinit();
        const allocator = arena.allocator();
        const start = try self.services.store.captureOnDemand(allocator, self.io);
        const first = try self.page(allocator, start, plan.first, id, 0, correlation_id);
        const following = plan.following orelse return .{ .first = first };
        if (first == .stale) return .{ .first = first };
        try self.io.checkCancel();
        const next = try self.services.store.captureOnDemand(allocator, self.io);
        if (!sameGeneration(start.ticket, next.ticket)) return .{ .first = first, .following = .stale };
        return .{ .first = first, .following = try self.page(allocator, next, following, id, 1, correlation_id) };
    }

    fn page(self: *Coordinator, allocator: Allocator, anchor: tracker.Anchor, demand: request.Demand, id: tracker.Digest, index: u8, correlation: []const u8) Error!tracker.Outcome {
        if (self.closed.load(.acquire)) return error.Closed;
        const semantic = demand.semantic_key orelse return error.InvalidDemand;
        var hash = std.crypto.hash.sha2.Sha256.init(.{});
        hash.update("electric:on-demand-receipt");
        hash.update(&id);
        hash.update(&semantic);
        hash.update(&.{index});
        const receipt_id = hash.finalResult();
        if (try self.services.store.replayOnDemand(self.io, anchor.ticket, receipt_id)) |saved|
            return .{ .replay = saved };

        var worker: Page = .{ .owner = self, .anchor = anchor, .id = receipt_id };
        var scheduler = try request.Scheduler.init(allocator, self.io, .{
            .transport = self.services.transport,
            .decode = self.services.decode,
            .clock = self.services.clock,
            .store = .{ .context = &worker, .capture = Page.capture, .install = Page.install },
        }, self.settings);
        defer scheduler.deinit() catch |err| std.log.err("closing Electric snapshot request: {t}", .{err});
        _ = try scheduler.load(demand, .{ .request_id = correlation, .independent = true });
        return worker.outcome;
    }
};

const Page = struct {
    owner: *Coordinator,
    anchor: tracker.Anchor,
    id: tracker.Digest,
    outcome: tracker.Outcome = .stale,

    fn capture(context: ?*const anyopaque, allocator: Allocator, io: Io) Error!?progressive.Start {
        const page: *const Page = @ptrCast(@alignCast(context orelse return error.InvalidConfiguration));
        if (page.owner.closed.load(.acquire)) return error.Closed;
        const current = try page.owner.services.store.captureOnDemand(allocator, io);
        if (current.revision != page.anchor.revision or !sameGeneration(current.ticket, page.anchor.ticket)) return null;
        return .{ .ticket = current.ticket, .frontier = current.frontier };
    }

    fn install(context: ?*const anyopaque, io: Io, ticket: progressive.Ticket, subset: progressive.Subset) Error!progressive.SubsetReceipt {
        const page: *Page = @ptrCast(@alignCast(@constCast(context orelse return error.InvalidConfiguration)));
        if (page.owner.closed.load(.acquire)) return error.Closed;
        if (!sameGeneration(ticket, page.anchor.ticket)) return .stale;
        page.outcome = try page.owner.services.store.injectOnDemand(io, page.anchor, page.id, subset);
        return switch (page.outcome) {
            .installed, .replay => |receipt| .{ .installed = receipt.rows },
            .stale => .stale,
        };
    }
};

fn sameGeneration(left: progressive.Ticket, right: progressive.Ticket) bool {
    return left.schema_version == right.schema_version and left.generation == right.generation and
        http.equal(left.shape_id, right.shape_id);
}
