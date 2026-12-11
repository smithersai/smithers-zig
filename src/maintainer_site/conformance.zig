const std = @import("std");
const site = @import("../maintainer_site.zig");
const wire = @import("wire.zig");

const files = site.files;
const queue = site.queue;
const attach = site.attachment;
const Allocator = std.mem.Allocator;
const expect = std.testing.expect;
const equal = std.testing.expectEqual;
const strings = std.testing.expectEqualStrings;

const commit = "0000000000000000000000000000000000000001";
const time = "2026-10-20T15:00:00.000Z";

const Fixture = struct {
    opened: ?[]const u8 = null,
    path_after_open: []const u8 = "/repo/docs/demo.md",
    content: []const u8 = "synthetic file\n",
    changed_inode: bool = false,
    opens: usize = 0,
    closes: usize = 0,
    reads: usize = 0,
    history_calls: usize = 0,
    mode: ?files.OpenMode = null,
    capture_calls: usize = 0,
    generation: u64 = 1,
    data: ?[]const u8 = "{\"version\":2,\"generatedAt\":\"2026-10-20T12:00:00Z\",\"items\":[" ++
        "{\"id\":\"verify\",\"kind\":\"verify\",\"answerRef\":\"old\",\"priority\":20}," ++
        "{\"id\":\"snoozed\",\"kind\":\"decision\",\"priority\":100}," ++
        "{\"id\":\"code\",\"kind\":\"code\",\"files\":[\"src/demo.ts:2-3\"],\"priority\":50}," ++
        "{\"id\":\"design\",\"kind\":\"design\",\"links\":[{\"path\":\"docs/demo.md\"}],\"context\":\"fixture\",\"priority\":20}]}",
    tape: []const u8 =
        \\{"itemId":"old","action":"changes","at":"2026-10-20T14:00:00Z"}
        \\{"itemId":"old","action":"approve","answerId":"old-second","text":"verified answer","at":"2026-10-20T14:03:00Z"}
        \\{"itemId":"old","action":"undo","undoes":"wrong","at":"2026-10-20T14:04:00Z"}
        \\{"itemId":"old","action":"undo","undoes":"old-second","at":"2026-10-20T14:05:00Z"}
        \\{"itemId":"snoozed","action":"later","answerId":"snoozed-first","at":"2026-10-20T14:00:00Z"}
        \\{"itemId":"design","action":"approve","digest":"stale-digest","answerId":"old-design","at":"2026-10-20T14:10:00Z"}
        \\{"itemId":
    ,
    stamp: i64,

    const roots: []const files.Root = &.{
        .{ .path = "/repo", .real = "/repo" },
        .{ .path = "/before", .real = "/before" },
    };
    const coverage = "{\"slices\":{\"code\":{\"commit\":\"" ++ commit ++ "\",\"lines\":300,\"status\":\"reviewed\"},\"design\":{\"lines\":\"100\",\"status\":\"approved\"},\"later\":{\"lines\":600,\"status\":\"stale\"}}}";

    fn capture(context: ?*anyopaque, _: Allocator, _: std.Io, limits: queue.CaptureLimits) queue.Error!queue.Input {
        const self: *Fixture = @ptrCast(@alignCast(context.?));
        self.capture_calls += 1;
        if (limits.answers_bytes < self.tape.len) return error.ResourceLimit;
        return .{
            .queue_json = self.data,
            .queue_identity = .{ .device = 1, .inode = self.generation, .size = if (self.data) |raw| raw.len else 0, .modified_ns = 489, .changed_ns = 503 },
            .answers_jsonl = self.tape,
            .coverage_json = coverage,
        };
    }

    fn now(context: ?*anyopaque, _: std.Io) std.Io.Cancelable!i64 {
        const self: *Fixture = @ptrCast(@alignCast(context.?));
        return self.stamp;
    }

    fn render(_: ?*const anyopaque, allocator: Allocator, value: []const u8) queue.Error![]const u8 {
        if (!same(value, "fixture")) return error.InvalidData;
        return allocator.dupe(u8, "<p>fixture</p>");
    }

    fn resolver(self: *Fixture, platform: files.Platform) files.Resolver {
        return .{
            .roots = roots,
            .home = "/repo",
            .driver = .{
                .context = self,
                .platform = platform,
                .realpath = realpath,
                .lstat = lstat,
                .open = open,
                .fstat = fstat,
                .opened_path = openedPath,
                .pread = read,
                .close = close,
            },
        };
    }

    fn realpath(_: ?*anyopaque, allocator: Allocator, _: std.Io, path: []const u8) files.IoError![]const u8 {
        const actual = if (same(path, "/repo/link.md")) "/repo/docs/demo.md" else if (same(path, "/repo/escape.md")) "/outside/demo.md" else if (same(path, "/repo/env-link.md")) "/repo/.env" else path;
        return allocator.dupe(u8, actual);
    }

    fn lstat(context: ?*anyopaque, _: std.Io, path: []const u8) files.IoError!files.Identity {
        const self: *Fixture = @ptrCast(@alignCast(context.?));
        if (same(path, "/repo/docs")) return .{ .kind = .directory, .device = 2, .inode = 8, .size = 0 };
        if (same(path, "/repo/large")) return .{ .kind = .regular, .device = 2, .inode = 8, .size = files.maximum_bytes + 1 };
        if (!same(path, "/repo/docs/demo.md")) return error.NotFound;
        return .{ .kind = .regular, .device = 2, .inode = 3, .size = self.content.len };
    }

    fn open(context: ?*anyopaque, _: std.Io, path: []const u8, mode: files.OpenMode) files.IoError!files.Handle {
        const self: *Fixture = @ptrCast(@alignCast(context.?));
        if (!same(path, "/repo/docs/demo.md") or self.opened != null) return error.Unreadable;
        self.mode = mode;
        self.opened = self.content;
        self.opens += 1;
        return 13;
    }

    fn fstat(context: ?*anyopaque, _: std.Io, handle: files.Handle) files.IoError!files.Identity {
        const self: *Fixture = @ptrCast(@alignCast(context.?));
        const bytes = self.opened orelse return error.Unreadable;
        if (handle != 13) return error.Unreadable;
        return .{ .kind = .regular, .device = 2, .inode = if (self.changed_inode) 4 else 3, .size = bytes.len };
    }

    fn openedPath(context: ?*anyopaque, allocator: Allocator, _: std.Io, handle: files.Handle) files.IoError![]const u8 {
        const self: *Fixture = @ptrCast(@alignCast(context.?));
        if (handle != 13) return error.Unreadable;
        return allocator.dupe(u8, self.path_after_open);
    }

    fn read(context: ?*anyopaque, _: std.Io, handle: files.Handle, offset: u64, buffer: []u8) files.IoError!usize {
        const self: *Fixture = @ptrCast(@alignCast(context.?));
        const bytes = self.opened orelse return error.Unreadable;
        if (handle != 13 or offset > bytes.len) return error.Unreadable;
        const n = @min(3, buffer.len, bytes.len - offset);
        @memcpy(buffer[0..n], bytes[@intCast(offset)..][0..n]);
        self.reads += 1;
        return n;
    }

    fn close(context: ?*anyopaque, _: std.Io, _: files.Handle) void {
        const self: *Fixture = @ptrCast(@alignCast(context.?));
        self.closes += 1;
        self.opened = null;
    }

    fn history(context: ?*anyopaque, allocator: Allocator, _: std.Io, revision: []const u8, path: []const u8, limit: usize) queue.Error!?[]const u8 {
        const self: *Fixture = @ptrCast(@alignCast(context.?));
        self.history_calls += 1;
        if (!same(revision, commit) or !same(path, "src/demo.ts") or limit != files.maximum_bytes) return null;
        return try allocator.dupe(u8, "recorded demo");
    }

    fn reader(self: *Fixture) queue.Reader {
        return .{
            .allocator = std.testing.allocator,
            .source = .{ .context = self, .capture = capture },
            .clock = .{ .context = self, .now_ms = now },
            .digester = .standard,
            .context = .{ .render = render },
            .attachments = self.resolver(.linux),
        };
    }
};

test "maintainer queue projects ordered reviews, pins, snoozes and standing receipts" {
    const now = site.dates.Clock.utc.parsed(time).?;
    var fixture: Fixture = .{ .stamp = now };
    var reader = fixture.reader();
    defer reader.deinit();
    var output: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer output.deinit();
    const snapshot = try reader.snapshot(&output, std.testing.io);
    try equal(@as(usize, 1), fixture.capture_calls);
    try equal(@as(usize, 4), snapshot.stats.all);
    try equal(@as(usize, 3), snapshot.stats.total);
    try equal(@as(usize, 2), snapshot.stats.doneToday);
    try equal(@as(?f64, 40), snapshot.stats.coverage);
    try equal(@as(?i64, now + 23 * 60 * 60 * 1000), snapshot.next_snooze_expiry);
    try strings("code", wire.text(snapshot.queue.items[0], "id").?);
    try strings("verify", wire.text(snapshot.queue.items[1], "id").?);
    try strings("design", wire.text(snapshot.queue.items[2], "id").?);
    try strings("old-design", snapshot.queue.last.?.answerId);
    const code = snapshot.item("code").?;
    try strings(commit, wire.text(code, "commit").?);
    try strings("ad48ec5d078caca927be9a806ee3af69f10ff7ae0826cdbdad86e34c4945fa2c", wire.text(code, "digest").?);
    try equal(@as(usize, 0), wire.field(code, "assets").object.count());
    const design = snapshot.item("design").?;
    try strings("<p>fixture</p>", wire.text(design, "contextHtml").?);
    const verifies = wire.field(snapshot.item("verify").?, "verifies");
    try strings("old", wire.text(verifies, "itemId").?);
    try strings("verified answer", wire.text(verifies, "text").?);
    try equal(@as(usize, 1), fixture.opens);
    try equal(fixture.opens, fixture.closes);
    const replay = try site.receipts.Replay.fromText(output.allocator(), .standard, fixture.tape);
    try strings("legacy-62aaf32893443153bc16af4769f57f0529ac5326df4d90feda5667ec68807cc8", replay.answers[0].answerId);
    fixture.stamp = snapshot.next_snooze_expiry.?;
    const later = try reader.snapshot(&output, std.testing.io);
    try strings("snoozed", wire.text(later.queue.items[0], "id").?);
    try expect(later.next_snooze_expiry == null);
    try equal(@as(usize, 2), fixture.capture_calls);
}

test "maintainer queue keeps the last good snapshot and uses exact legacy generations" {
    var fixture: Fixture = .{ .stamp = site.dates.Clock.utc.parsed(time).? };
    var reader = fixture.reader();
    defer reader.deinit();
    var output: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer output.deinit();
    const normal = try reader.snapshot(&output, std.testing.io);
    fixture.data = "{torn";
    fixture.generation += 1;
    const stale = try reader.snapshot(&output, std.testing.io);
    try equal(normal.stats.all, stale.stats.all);
    try strings("invalid queue JSON", stale.queue.@"error".?);
    fixture.data = null;
    const empty = try reader.snapshot(&output, std.testing.io);
    try expect(empty.queue.missing);
    try equal(@as(usize, 0), empty.stats.all);
    fixture.data = "{\"items\":[{\"id\":\"old\",\"addedAt\":\"2026-10-20T14:01:00+00:00\"}]}";
    fixture.generation += 1;
    const readded = try reader.snapshot(&output, std.testing.io);
    try expect(readded.queue.@"error" == null);
    try equal(@as(usize, 1), readded.stats.total);
    fixture.tape = "{\"itemId\":\"old\",\"action\":\"approve\",\"at\":\"2026-10-20T13:59:00Z\",\"addedAt\":\"2026-10-20T14:01:00+00:00\"}";
    const same_generation = try reader.snapshot(&output, std.testing.io);
    try equal(@as(usize, 0), same_generation.stats.total);
    try equal(@as(?i64, -1), site.dates.Clock.utc.parsed("1969-12-31T18:59:59.999-05:00"));
    try equal(@as(?i64, null), site.dates.Clock.utc.parsed("broken"));
}

test "maintainer file admission reuses the held inode and closes every refusal" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = .{ .stamp = 0 };
    const resolver = fixture.resolver(.linux);
    const io = std.testing.io;
    try equal(.path_required, (try resolver.resolve(allocator, io, "")).refused.reason);
    try equal(.outside_roots, (try resolver.resolve(allocator, io, "../outside/a")).refused.reason);
    try equal(.outside_roots, (try resolver.resolve(allocator, io, "/repository/docs/demo.md")).refused.reason);
    try equal(.outside_roots, (try resolver.resolve(allocator, io, "escape.md")).refused.reason);
    try equal(.secret_name, (try resolver.resolve(allocator, io, "env-link.md")).refused.reason);
    try equal(.secret_name, (try resolver.resolve(allocator, io, "secret.json")).refused.reason);
    try equal(.not_file, (try resolver.resolve(allocator, io, "docs")).refused.reason);
    try equal(.too_large, (try resolver.resolve(allocator, io, "large")).refused.reason);
    try strings(".jj", (try resolver.resolve(allocator, io, ".jj/repo/store")).refused.segment.?);
    try expect(files.refusalFor("docs/Secret.ts") == null);
    try expect(files.refusalFor("videos/token-expired.chapters.json") == null);
    try equal(.secret_name, files.refusalFor("config/prod.tfstate.backup").?.reason);
    try equal(@as(usize, 0), fixture.opens);
    {
        var held = (try resolver.resolve(allocator, io, "link.md")).ok;
        defer held.deinit();
        fixture.content = "replacement";
        const bytes = try held.readAll(allocator);
        defer allocator.free(bytes);
        try strings("synthetic file\n", bytes);
        try equal(.no_follow_leaf, fixture.mode.?);
    }
    try equal(fixture.opens, fixture.closes);
    fixture.path_after_open = "/outside/demo.md";
    try equal(.outside_roots, (try resolver.resolve(allocator, io, "~/docs/demo.md")).refused.reason);
    fixture.path_after_open = "/repo/.env";
    try equal(.secret_name, (try resolver.resolve(allocator, io, "docs/demo.md")).refused.reason);
    fixture.path_after_open = "/repo/docs/demo.md (deleted)";
    try equal(.changed, (try resolver.resolve(allocator, io, "docs/demo.md")).refused.reason);
    fixture.changed_inode = true;
    try equal(.changed, (try resolver.resolve(allocator, io, "docs/demo.md")).refused.reason);
    fixture.changed_inode = false;
    {
        var held = (try fixture.resolver(.darwin).resolve(allocator, io, "docs/demo.md")).ok;
        defer held.deinit();
        try equal(.no_follow_any, fixture.mode.?);
    }
    try equal(fixture.opens, fixture.closes);
    try equal(.unsupported, (try fixture.resolver(.unsupported).resolve(allocator, io, "docs/demo.md")).refused.reason);
}

test "maintainer attachment reads honor review digests and never open arbitrary history" {
    var fixture: Fixture = .{ .stamp = site.dates.Clock.utc.parsed(time).? };
    var queue_reader = fixture.reader();
    defer queue_reader.deinit();
    var output: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer output.deinit();
    const snapshot = try queue_reader.snapshot(&output, std.testing.io);
    const reader: attach.Reader = .{ .resolver = fixture.resolver(.linux), .digester = .standard, .history = .{ .context = &fixture, .read = Fixture.history } };
    const approval = wire.text(snapshot.item("design").?, "digest").?;
    const file_request: attach.Request = .{ .path = "docs/demo.md", .slice = "design", .digest = approval, .range = "bytes=3-8" };
    const body = (try reader.read(&output, std.testing.io, snapshot, file_request)).ok;
    try equal(@as(u16, 206), body.range.status_code);
    try strings("thetic", body.bytes);
    try strings("bytes 3-8/15", (try body.range.contentRange(output.allocator())).?);
    fixture.content = "different file around the same path";
    try equal(.asset_changed, (try reader.read(&output, std.testing.io, snapshot, file_request)).refused);
    var stale = file_request;
    stale.digest = "outdated";
    try equal(.review_changed, (try reader.read(&output, std.testing.io, snapshot, stale)).refused);
    const pinned: attach.Request = .{ .path = "src/demo.ts", .slice = "code", .digest = wire.text(snapshot.item("code").?, "digest"), .range = "bytes=1-2" };
    const blob = (try reader.read(&output, std.testing.io, snapshot, pinned)).ok;
    try strings("recorded demo", blob.bytes);
    try expect(!blob.accept_ranges);
    try equal(@as(usize, 1), fixture.history_calls);
    var unrelated = pinned;
    unrelated.path = "src/other.ts";
    try equal(.file_not_in_slice, (try reader.read(&output, std.testing.io, snapshot, unrelated)).refused);
    try equal(@as(usize, 1), fixture.history_calls);
    const previous_reads = fixture.reads;
    const head = (try reader.read(&output, std.testing.io, snapshot, .{ .path = "docs/demo.md", .head = true, .range = "bytes=-4" })).ok;
    try equal(@as(u64, 4), head.range.len);
    try equal(@as(usize, 0), head.bytes.len);
    try equal(previous_reads, fixture.reads);
    try equal(fixture.opens, fixture.closes);
    try equal(@as(u16, 416), files.chooseRange(4, "bytes=5-9").status_code);
    try equal(@as(u16, 416), files.chooseRange(4, "bytes=-0").status_code);
    try equal(@as(u16, 200), files.chooseRange(4, "bytes=2-3,4-5").status_code);
    try strings("image/png", files.contentType("file.PNG"));
}

fn same(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}
