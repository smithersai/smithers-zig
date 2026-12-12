//! Finite maintenance operations for host-driven durable memory schedules.
const std = @import("std");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");
const model = @import("model.zig");
const facts = @import("facts.zig");
const threads = @import("threads.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = model.Error;
const page_size = 256;
pub const default_max_messages_per_summary = 1024;
pub const default_ttl_interval_ms = 10 * std.time.ms_per_min;

pub const TtlGcResult = struct { deleted_facts: u64 };
pub const TokenLimiterOptions = struct { max_tokens: f64, chars_per_token: f64 = 4 };
pub const TokenLimiterResult = struct { deleted_messages: u64 };
pub const CompactionResult = struct { compacted_threads: u64 = 0, deleted_messages: u64 = 0 };

pub const TtlEvent = union(enum) { deleted: u64, failed: Error };
pub const TtlObserver = struct {
    context: ?*anyopaque,
    report: *const fn (?*anyopaque, TtlEvent) void,
};

/// Compatibility collector. The caller owns this lifetime and joins it before
/// closing the writer. Durable hosts can schedule Service.ttlGc directly.
pub const TtlCollector = struct {
    io: Io,
    worker: Io.Future(void),

    pub fn start(service: Service, interval_ms: i64, observer: TtlObserver) Error!TtlCollector {
        if (!model.validTime(interval_ms) or interval_ms == 0) return error.InvalidArgument;
        const io = service.facts.writer.io;
        try pass(service, observer);
        const duration: Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(interval_ms), .clock = .awake } };
        const first = duration.toDeadline(io);
        const worker = io.concurrent(loop, .{ service, observer, io, duration, first }) catch return error.Store;
        return .{ .io = io, .worker = worker };
    }

    pub fn deinit(collector: *TtlCollector) void {
        collector.worker.cancel(collector.io);
    }

    fn pass(service: Service, observer: TtlObserver) Io.Cancelable!void {
        const result = service.ttlGc() catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => {
                observer.report(observer.context, .{ .failed = err });
                return;
            },
        };
        if (result.deleted_facts != 0) observer.report(observer.context, .{ .deleted = result.deleted_facts });
    }

    fn loop(service: Service, observer: TtlObserver, io: Io, duration: Io.Timeout, first: Io.Timeout) void {
        var next = first;
        while (true) : (next = duration.toDeadline(io)) {
            next.sleep(io) catch |err| switch (err) {
                error.Canceled => return,
            };
            pass(service, observer) catch |err| switch (err) {
                error.Canceled => return,
            };
        }
    }
};

pub const SummarizerInput = struct {
    thread_id: []const u8,
    messages: []const threads.Message,
    rendered: []const u8,
};

pub const Summarizer = struct {
    context: ?*anyopaque,
    /// Return text from the supplied operation allocator or a longer-lived view.
    summarize: *const fn (?*anyopaque, Allocator, Io, SummarizerInput) anyerror![]const u8,
};

pub const SummaryId = struct {
    context: ?*anyopaque,
    make: *const fn (?*anyopaque, Allocator, []const u8, []const threads.Message) anyerror![]const u8,
};

pub const CompactionOptions = struct {
    summarizer: Summarizer,
    thread: ?threads.GetThreadInput = null,
    keep_recent: usize = 2,
    max_messages_per_summary: usize = default_max_messages_per_summary,
    make_summary_id: ?SummaryId = null,
};

pub const Service = struct {
    facts: facts.Store,
    threads: threads.Store,
    digest: crypto.Digest,

    pub fn ttlGc(service: Service) Error!TtlGcResult {
        return .{ .deleted_facts = try service.facts.deleteExpiredFacts() };
    }

    pub fn limitHistory(service: Service, allocator: Allocator, options: TokenLimiterOptions) Error!TokenLimiterResult {
        if (!std.math.isFinite(options.max_tokens) or options.max_tokens < 0) return error.InvalidArgument;
        if (!std.math.isFinite(options.chars_per_token) or options.chars_per_token <= 0) return error.InvalidArgument;
        const budget = options.max_tokens * options.chars_per_token;
        var selected = try service.threads.listThreadRefs(allocator);
        defer selected.deinit();
        var deleted: u64 = 0;
        for (selected.value) |thread| {
            const removed = try service.limitThread(allocator, inputFor(thread), budget);
            deleted = std.math.add(u64, deleted, removed) catch return error.Store;
        }
        return .{ .deleted_messages = deleted };
    }

    fn limitThread(service: Service, allocator: Allocator, thread: threads.GetThreadInput, budget: f64) Error!u64 {
        const stats = try service.threads.messageStats(allocator, thread);
        if (@as(f64, @floatFromInt(stats.bytes)) <= budget) return 0;
        var chars = if (stats.code_points == stats.bytes) stats.bytes else try service.countChars(allocator, thread);
        if (@as(f64, @floatFromInt(chars)) <= budget) return 0;
        var pages: Pages = .{ .store = service.threads, .allocator = allocator, .thread = thread };
        defer pages.deinit();
        var deleted: u64 = 0;
        while (try pages.next()) |messages| {
            var ids: [page_size][]const u8 = undefined;
            var count: usize = 0;
            for (messages) |message| {
                if (@as(f64, @floatFromInt(chars)) <= budget) break;
                ids[count] = message.id;
                count += 1;
                chars -|= try utf16Length(message.text);
            }
            const removed = try service.threads.deleteMessages(allocator, .{ .thread = thread, .ids = ids[0..count] });
            deleted = std.math.add(u64, deleted, removed) catch return error.Store;
            if (@as(f64, @floatFromInt(chars)) <= budget) break;
        }
        return deleted;
    }

    fn countChars(service: Service, allocator: Allocator, thread: threads.GetThreadInput) Error!u64 {
        var pages: Pages = .{ .store = service.threads, .allocator = allocator, .thread = thread };
        defer pages.deinit();
        var count: u64 = 0;
        while (try pages.next()) |messages| {
            for (messages) |message|
                count = std.math.add(u64, count, try utf16Length(message.text)) catch return error.Store;
        }
        return count;
    }

    pub fn compact(service: Service, allocator: Allocator, options: CompactionOptions) anyerror!CompactionResult {
        if (options.keep_recent > model.max_safe_integer or options.max_messages_per_summary < 2 or
            options.max_messages_per_summary > model.max_safe_integer) return error.InvalidArgument;
        if (options.thread) |thread| return service.compactThread(allocator, thread, options);
        var selected = try service.threads.listThreadRefs(allocator);
        defer selected.deinit();
        var result: CompactionResult = .{};
        for (selected.value) |thread| {
            const compacted = try service.compactThread(allocator, inputFor(thread), options);
            result.compacted_threads = std.math.add(u64, result.compacted_threads, compacted.compacted_threads) catch return error.Store;
            result.deleted_messages = std.math.add(u64, result.deleted_messages, compacted.deleted_messages) catch return error.Store;
        }
        return result;
    }

    fn compactThread(service: Service, allocator: Allocator, thread: threads.GetThreadInput, options: CompactionOptions) anyerror!CompactionResult {
        const io = service.threads.writer.io;
        var remaining = (try service.threads.countMessages(allocator, thread)) -| options.keep_recent;
        var carried: ?threads.OwnedMessage = null;
        defer if (carried) |*previous| previous.deinit();
        var result: CompactionResult = .{};
        while (remaining != 0) {
            try io.checkCancel();
            const carry: usize = @intFromBool(carried != null);
            const take: usize = @intCast(@min(remaining, options.max_messages_per_summary - carry));
            var page = try service.threads.listMessages(allocator, .{ .thread = thread, .limit = take + carry });
            defer page.deinit();
            const arena = try model.newArena(allocator);
            var transferred = false;
            defer if (!transferred) model.release(arena);
            const scratch = arena.allocator();
            const messages = try scratch.alloc(threads.Message, page.value.len + carry);
            if (carried) |previous| messages[0] = previous.value;
            var sources: usize = 0;
            for (page.value) |message| {
                if (carried) |previous| if (std.mem.eql(u8, previous.value.id, message.id)) continue;
                messages[carry + sources] = message;
                sources += 1;
                if (sources == take) break;
            }
            if (sources == 0 or (carry == 0 and sources == 1 and std.mem.eql(u8, messages[0].role, "system"))) break;
            const old = messages[0 .. carry + sources];
            const text = try options.summarizer.summarize(options.summarizer.context, scratch, io, .{
                .thread_id = thread.thread_id,
                .messages = old,
                .rendered = try render(scratch, old),
            });
            try io.checkCancel();
            const id = if (options.make_summary_id) |maker|
                try maker.make(maker.context, scratch, thread.thread_id, old)
            else
                try defaultSummaryId(scratch, service.digest, thread.thread_id, old);
            const summary: threads.Message = .{
                .thread_id = thread.thread_id,
                .id = try scratch.dupe(u8, id),
                .role = "system",
                .text = try scratch.dupe(u8, text),
                .at = old[0].at,
            };
            const deleted = try service.threads.compactMessages(allocator, .{ .thread = thread, .summary = summary, .source_messages = old });
            result.deleted_messages = std.math.add(u64, result.deleted_messages, deleted) catch return error.Store;
            result.compacted_threads = 1;
            remaining -= sources;
            if (carried) |*previous| previous.deinit();
            carried = .{ .arena = arena, .value = summary };
            transferred = true;
        }
        return result;
    }
};

fn inputFor(thread: threads.ThreadRef) threads.GetThreadInput {
    return .{ .thread_id = thread.thread_id, .namespace = .{ .namespace = thread.namespace } };
}

const Pages = struct {
    store: threads.Store,
    allocator: Allocator,
    thread: threads.GetThreadInput,
    prior: ?threads.OwnedMessages = null,

    fn deinit(pages: *Pages) void {
        if (pages.prior) |*old| old.deinit();
    }

    fn next(pages: *Pages) Error!?[]const threads.Message {
        var cursor: ?threads.MessageCursor = null;
        if (pages.prior) |old| {
            if (old.value.len < page_size) return null;
            const last = old.value[old.value.len - 1];
            cursor = .{ .at = last.at, .id = last.id };
        }
        const page = try pages.store.listMessages(pages.allocator, .{ .thread = pages.thread, .limit = page_size, .cursor = cursor });
        if (pages.prior) |*old| old.deinit();
        pages.prior = page;
        return if (page.value.len == 0) null else page.value;
    }
};

fn utf16Length(bytes: []const u8) Error!u64 {
    const view = std.unicode.Utf8View.init(bytes) catch return error.Store;
    var iter = view.iterator();
    var length: u64 = 0;
    while (iter.nextCodepoint()) |point| length += if (point > 0xffff) @as(u64, 2) else 1;
    return length;
}

fn render(allocator: Allocator, messages: []const threads.Message) Error![]const u8 {
    var output: std.Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    for (messages, 0..) |message, index| {
        if (index != 0) output.writer.writeByte('\n') catch return error.OutOfMemory;
        output.writer.print("{s}: {s}", .{ message.role, message.text }) catch return error.OutOfMemory;
    }
    return output.toOwnedSlice();
}

fn defaultSummaryId(allocator: Allocator, digest: crypto.Digest, thread: []const u8, messages: []const threads.Message) Error![]const u8 {
    var ids: std.array_list.AlignedManaged(std.json.Value, null) = .init(allocator);
    defer ids.deinit();
    try ids.ensureTotalCapacity(messages.len);
    for (messages) |message| ids.appendAssumeCapacity(.{ .string = message.id });
    var shape: std.json.ObjectMap = .empty;
    defer shape.deinit(allocator);
    try shape.put(allocator, "threadId", .{ .string = thread });
    try shape.put(allocator, "messageIds", .{ .array = ids });
    const bytes = canonical.serialize(allocator, .{ .object = shape }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidArgument,
    };
    defer allocator.free(bytes);
    const hash = digest.digestText(bytes) catch return error.Store;
    return std.fmt.allocPrint(allocator, "\x01summary-{s}", .{hash});
}

test "default summary id hashes the pinned canonical thread and source id tuple" {
    const allocator = std.testing.allocator;
    const id = try defaultSummaryId(allocator, .standard, "compact-history", &.{
        .{ .thread_id = "compact-history", .id = "a", .role = "user", .text = "a", .at = 1 },
        .{ .thread_id = "compact-history", .id = "b", .role = "user", .text = "b", .at = 1 },
    });
    defer allocator.free(id);
    try std.testing.expectEqualStrings("\x01summary-ea0459e506dd3acd4f8d9fbe78a83699e7cfffd5b76d69b40089ab2c6a7f0a0a", id);
}
