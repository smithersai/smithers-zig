//! Semantic recall projected against the current authoritative memory text.
const std = @import("std");
const crypto = @import("../crypto.zig");
const scope = @import("namespace.zig");
const model = @import("model.zig");
const search = @import("search.zig");
const recall_model = @import("recall.zig");
const embeddings = @import("embedding.zig");
const vectors = @import("vectors.zig");
const scoring = @import("vector_bytes.zig");

const Error = model.Error;
const Io = std.Io;
const Allocator = std.mem.Allocator;
pub const default_projection_timeout_ms = 5 * std.time.ms_per_s;
pub const default_half_life_ms = 7 * std.time.ms_per_day;
pub const default_model = embeddings.in_process_model;

pub const ProjectionInput = struct {
    bank: []const u8,
    record_kind: search.Kind,
    record_id: []const u8,
    text: []const u8,
    updated_at_ms: i64,
};

pub const Service = struct {
    rows: search.Reader,
    embedding: embeddings.Service,
    vectors: vectors.Service,
    clock: model.Clock,
    digest: crypto.Digest,
    model: ?[]const u8 = null,
    half_life_ms: f64 = default_half_life_ms,

    pub fn recallService(store: *const Service) recall_model.Service {
        return .{ .context = store, .recall = invoke };
    }

    fn invoke(context: ?*const anyopaque, allocator: Allocator, io: Io, input: recall_model.Input) Error!recall_model.Output {
        const store: *const Service = @ptrCast(@alignCast(context orelse return error.Store));
        return store.recall(allocator, io, input);
    }

    pub fn recall(store: Service, allocator: Allocator, io: Io, input: recall_model.Input) Error!recall_model.Output {
        const budget = try recall_model.validate(input);
        const name = try store.resolveModel();
        var memory: std.heap.ArenaAllocator = .init(allocator);
        defer memory.deinit();
        const scratch = memory.allocator();
        const banks = try scope.resolveBanks(scratch, input.banks);
        const spellings = try scratch.alloc([]const u8, banks.len);
        for (banks, spellings) |bank, *spelling| spelling.* = bank.bank;
        var query = try store.embedding.embed(allocator, io, input.query);
        defer query.deinit();
        const now = try store.clock.now_ms(store.clock.context, io);
        if (!std.math.isFinite(store.half_life_ms) or store.half_life_ms <= 0) return error.EmbeddingUnavailable;
        const limit: usize = switch (input.budget orelse .mid) {
            .low => 3,
            .mid => 8,
            .high => 20,
        };
        var request: Recall = .{
            .allocator = allocator,
            .service = store,
            .banks = banks,
            .model = name,
            .query = query.value,
            .now = now,
            .filter = input.tag_groups,
            .limit = limit,
        };
        defer request.deinit();
        try store.vectors.scan(store.vectors.context, allocator, io, spellings, name, .{ .context = &request, .receive = Recall.page });
        var selected: [20]recall_model.Result = undefined;
        for (request.rank.items, selected[0..request.rank.items.len]) |item, *row| row.* = item.row;
        return recall_model.capRecallResults(allocator, selected[0..request.rank.items.len], budget);
    }

    pub fn projectOnce(store: Service, allocator: Allocator, io: Io, row: ProjectionInput) Error!void {
        const name = try store.resolveModel();
        var embedding = try store.embedding.embed(allocator, io, row.text);
        defer embedding.deinit();
        const digest = try store.contentDigest(row.text);
        try store.vectors.upsert(store.vectors.context, allocator, io, .{
            .bank = row.bank,
            .record_kind = row.record_kind,
            .record_id = row.record_id,
            .model = name,
            .content_digest = &digest,
            .text = row.text,
            .dimensions = embedding.value.len,
            .vector = embedding.value,
            .updated_at_ms = row.updated_at_ms,
        });
    }

    pub fn resolveModel(store: Service) Error![]const u8 {
        if (store.model) |hint| {
            if (store.embedding.model) |name| if (!std.mem.eql(u8, hint, name)) return error.VectorModelMismatch;
        }
        const name = store.model orelse store.embedding.model orelse default_model;
        try model.requireId(name);
        return name;
    }

    pub fn contentDigest(store: Service, text: []const u8) Error![64]u8 {
        return store.digest.digestText(text) catch |err| switch (err) {
            error.InvalidText => error.InvalidArgument,
            else => error.Store,
        };
    }
};

const Recall = struct {
    allocator: Allocator,
    service: Service,
    banks: []const scope.Resolved,
    model: []const u8,
    query: []const f64,
    now: i64,
    filter: []const scope.TagGroup,
    limit: usize,
    rank: std.ArrayList(Ranked) = .empty,

    fn deinit(state: *Recall) void {
        for (state.rank.items) |item| model.release(item.arena);
        state.rank.deinit(state.allocator);
    }

    fn page(context: ?*anyopaque, io: Io, records: []const vectors.Vector) Error!void {
        const state: *Recall = @ptrCast(@alignCast(context orelse return error.Store));
        if (records.len > vectors.page_size) return error.InvalidArgument;
        try io.checkCancel();
        for (state.banks) |bank| {
            var items: [vectors.page_size]vectors.Vector = undefined;
            var keys: [vectors.page_size]search.Record = undefined;
            var count: usize = 0;
            for (records) |record| {
                if (!std.mem.eql(u8, record.bank, bank.bank) or !std.mem.eql(u8, record.model, state.model)) continue;
                if (record.dimensions != state.query.len or record.vector.len != state.query.len) return error.VectorModelMismatch;
                keys[count] = .{ .kind = record.record_kind, .id = record.record_id };
                items[count] = record;
                count += 1;
            }
            if (count == 0) continue;
            var authoritative = try state.service.rows.read(state.service.rows.context, state.allocator, io, .{
                .namespace = .{ .namespace = bank.namespace },
                .records = keys[0..count],
            });
            defer authoritative.deinit();
            for (items[0..count]) |item| {
                const row = findRow(authoritative.value, bank.namespace, item) orelse continue;
                if (row.status != null and row.status.? != .accepted) continue;
                if (!search.matchesTags(state.filter, row.tags)) continue;
                const digest = try state.service.contentDigest(row.text);
                if (!std.mem.eql(u8, &digest, item.content_digest)) continue;
                const score = scoring.cosine(state.query, item.vector) *
                    scoring.recency(item.updated_at_ms, state.now, state.service.half_life_ms);
                if (score > 0) try state.add(.{
                    .bank = bank.bank,
                    .key = row.key,
                    .text = row.text,
                    .score = score,
                    .updated_at_ms = row.updated_at_ms,
                });
            }
        }
    }

    fn add(state: *Recall, row: recall_model.Result) Error!void {
        const full = state.rank.items.len == state.limit;
        if (full and recall_model.compareResults(row, state.rank.items[state.limit - 1].row) != .lt) return;
        const arena = try model.newArena(state.allocator);
        errdefer model.release(arena);
        const owner = arena.allocator();
        const retained: Ranked = .{ .arena = arena, .row = .{
            .bank = try owner.dupe(u8, row.bank),
            .key = try owner.dupe(u8, row.key),
            .text = try owner.dupe(u8, row.text),
            .score = row.score,
            .updated_at_ms = row.updated_at_ms,
        } };
        if (full) {
            model.release(state.rank.items[state.limit - 1].arena);
            state.rank.items[state.limit - 1] = retained;
        } else {
            try state.rank.append(state.allocator, retained);
        }
        std.mem.sort(Ranked, state.rank.items, {}, Ranked.preferred);
    }
};

const Ranked = struct {
    arena: *std.heap.ArenaAllocator,
    row: recall_model.Result,

    fn preferred(_: void, lhs: Ranked, rhs: Ranked) bool {
        return recall_model.compareResults(lhs.row, rhs.row) == .lt;
    }
};

fn findRow(rows: []const search.Row, namespace: scope.Namespace, item: vectors.Vector) ?search.Row {
    for (rows) |row| {
        if (row.kind == item.record_kind and namespace.eql(row.namespace) and std.mem.eql(u8, row.id, item.record_id)) return row;
    }
    return null;
}
