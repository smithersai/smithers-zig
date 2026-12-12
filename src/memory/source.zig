//! Timed opening-memory retrieval through injected note and recall readers.
const std = @import("std");
const crypto = @import("../crypto.zig");
const namespace = @import("namespace.zig");
const search = @import("search.zig");
const recall = @import("recall.zig");
const snapshot = @import("snapshot.zig");
const model = @import("model.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
pub const Error = model.Error || error{TimeoutError};
pub const default_timeout_ms = 2 * std.time.ms_per_s;
const max_concurrent_primers = 4;

pub const Input = struct {
    identity: snapshot.Identity,
    recall: recall.Input,
    primer_banks: ?[]const []const u8 = null,
    max_bytes: usize = snapshot.default_max_bytes,
};

pub const Reader = struct {
    notes: search.Reader,
    recall_service: recall.Service,
    digest: crypto.Digest,
    timeout_ms: i64 = default_timeout_ms,

    /// Services and the operation allocator may be used by concurrent primer
    /// reads. Timed operations must honor I/O cancellation before returning.
    pub fn readRows(reader: Reader, allocator: Allocator, io: Io, input: Input) Error!snapshot.Snapshot {
        if (!model.validTime(reader.timeout_ms) or input.max_bytes > model.max_safe_integer) return error.InvalidArgument;
        if (reader.timeout_ms == 0) return error.TimeoutError;
        var work: Read = .{ .reader = reader, .allocator = allocator, .io = io, .input = input };
        defer if (work.result) |*value| value.deinit();
        const Outcome = union(enum) { deadline: Io.Cancelable!void, read: model.Error!void };
        var slots: [2]Outcome = undefined;
        var select: Io.Select(Outcome) = .init(io, &slots);
        defer select.cancelDiscard();
        select.concurrent(.deadline, delay, .{ io, reader.timeout_ms }) catch return error.Store;
        select.concurrent(.read, Read.run, .{&work}) catch return error.Store;
        switch (try select.await()) {
            .read => |result| try result,
            .deadline => |result| {
                try result;
                return error.TimeoutError;
            },
        }
        const result = work.result orelse return error.Store;
        work.result = null;
        return result;
    }
};

fn delay(io: Io, timeout_ms: i64) Io.Cancelable!void {
    return io.sleep(.fromMilliseconds(timeout_ms), .awake);
}

const Read = struct {
    reader: Reader,
    allocator: Allocator,
    io: Io,
    input: Input,
    result: ?snapshot.Snapshot = null,

    fn run(work: *Read) model.Error!void {
        _ = try recall.validate(work.input.recall);
        var scratch: std.heap.ArenaAllocator = .init(work.allocator);
        defer scratch.deinit();
        var builder = try snapshot.Builder.init(work.allocator, work.input.max_bytes);
        defer builder.deinit();
        const banks = try namespace.resolveBanks(scratch.allocator(), work.input.primer_banks orelse work.input.recall.banks);
        var offset: usize = 0;
        while (offset < banks.len) {
            const batch = banks[offset..][0..@min(banks.len - offset, max_concurrent_primers)];
            try work.primers(batch, &builder);
            offset += batch.len;
        }
        var recalled = try work.reader.recall_service.recall(work.reader.recall_service.context, work.allocator, work.io, work.input.recall);
        defer recalled.deinit();
        for (recalled.value) |row| {
            if (!includes(work.input.recall.banks, row.bank)) return error.InvalidNamespace;
            if (!try builder.offer(.{ .origin = .recall, .bank = row.bank, .key = row.key, .text = row.text })) break;
        }
        work.result = try builder.finish();
    }

    fn primers(work: *Read, banks: []const namespace.Resolved, builder: *snapshot.Builder) model.Error!void {
        var jobs: [max_concurrent_primers]Primer = undefined;
        for (banks, jobs[0..banks.len]) |bank, *job| job.* = .{ .bank = bank };
        defer for (jobs[0..banks.len]) |*job| if (job.rows) |*page| page.deinit();
        const Outcome = union(enum) { primer: model.Error!void };
        var slots: [max_concurrent_primers]Outcome = undefined;
        var select: Io.Select(Outcome) = .init(work.io, &slots);
        defer select.cancelDiscard();
        for (jobs[0..banks.len]) |*job|
            select.async(.primer, Primer.read, .{ job, work.reader.notes, work.allocator, work.io, work.input.max_bytes });
        for (banks) |_| try (try select.await()).primer;
        for (jobs[0..banks.len]) |job| {
            const page = job.rows orelse return error.Store;
            for (page.value) |row| {
                if (!row.namespace.eql(job.bank.namespace)) return error.InvalidNamespace;
                if (row.kind != .note or (row.status != null and row.status.? != .accepted)) continue;
                var hash: [64]u8 = undefined;
                const key = if (row.id.len != 0) row.id else digest: {
                    hash = work.reader.digest.digestText(row.text) catch return error.Store;
                    break :digest &hash;
                };
                if (!try builder.offer(.{ .origin = .primer, .bank = job.bank.bank, .key = key, .text = row.text })) break;
            }
        }
    }
};

const Primer = struct {
    bank: namespace.Resolved,
    rows: ?search.OwnedRows = null,

    fn read(primer: *Primer, notes: search.Reader, allocator: Allocator, io: Io, max_bytes: usize) model.Error!void {
        const line_bytes = (try snapshot.labelBytes(.{ .origin = .primer, .bank = primer.bank.bank, .key = "", .text = "" })) + 1;
        const available = max_bytes -| snapshot.shell_bytes;
        const limit = @max(1, std.math.divCeil(usize, available + 1, line_bytes) catch return error.InvalidArgument);
        var page = try notes.read(notes.context, allocator, io, .{
            .namespace = .{ .namespace = primer.bank.namespace },
            .status = .{ .one = .accepted },
            .kinds = &.{.note},
            .limit = limit,
        });
        errdefer page.deinit();
        if (page.value.len > limit) return error.Store;
        primer.rows = page;
    }
};

pub fn includes(banks: []const []const u8, name: []const u8) bool {
    for (banks) |bank| if (std.mem.eql(u8, bank, name)) return true;
    return false;
}

test "source reads accepted primer notes in bank order and clips the complete fence" {
    const Fixture = struct {
        fn read(_: ?*const anyopaque, allocator: Allocator, _: Io, input: search.Input) model.Error!search.OwnedRows {
            const bank = input.namespace.namespace;
            if (input.kinds.?[0] != .note or input.status.one != .accepted) return error.Store;
            const arena = try model.newArena(allocator);
            errdefer model.release(arena);
            const rows = try arena.allocator().alloc(search.Row, 1);
            rows[0] = .{
                .namespace = bank,
                .bank = bank.id,
                .id = "primer",
                .kind = .note,
                .key = "primer",
                .text = if (std.mem.eql(u8, bank.id, "first")) "one" else "two",
                .tags = &.{},
                .updated_at_ms = 1,
                .status = .accepted,
            };
            return .{ .arena = arena, .value = rows };
        }

        fn getRecall(_: ?*const anyopaque, allocator: Allocator, _: Io, _: recall.Input) model.Error!recall.Output {
            return recall.capRecallResults(allocator, &.{.{ .bank = "recalled", .key = "result", .text = "x🧋y", .score = 1 }}, 1024);
        }
    };
    const allocator = std.testing.allocator;
    const reader: Reader = .{
        .notes = .{ .context = null, .read = Fixture.read },
        .recall_service = .{ .context = null, .recall = Fixture.getRecall },
        .digest = .standard,
    };
    var result = try reader.readRows(allocator, std.testing.io, .{
        .identity = .{ .lineage_id = "synthetic", .iteration = 0 },
        .recall = .{ .banks = &.{"recalled"}, .query = "hello" },
        .primer_banks = &.{ "first", "flow-first", "second" },
        .max_bytes = snapshot.shell_bytes + "[primer:first] one\n[primer:second] two\n[recalled/result] x🧋".len,
    });
    defer result.deinit();
    try std.testing.expectEqual(@as(usize, 3), result.value.len);
    try std.testing.expectEqualStrings("first", result.value[0].bank);
    try std.testing.expectEqualStrings("second", result.value[1].bank);
    try std.testing.expectEqualStrings("x🧋", result.value[2].text);
}
