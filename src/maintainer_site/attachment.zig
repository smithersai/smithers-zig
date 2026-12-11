//! Read-only queue attachments, digest fences and recorded-slice admission.
const std = @import("std");
const files = @import("files.zig");
const queue = @import("queue.zig");
const wire = @import("wire.zig");
const crypto = @import("../crypto.zig");

const Allocator = std.mem.Allocator;
const Json = wire.Json;
pub const History = struct {
    context: ?*anyopaque,
    /// Reads an exact repository blob. A missing revision or path returns null.
    read: *const fn (?*anyopaque, Allocator, std.Io, []const u8, []const u8, usize) queue.Error!?[]const u8,
};
pub const Request = struct {
    path: []const u8,
    slice: ?[]const u8 = null,
    digest: ?[]const u8 = null,
    expectedCommit: ?[]const u8 = null,
    range: ?[]const u8 = null,
    head: bool = false,
};
pub const Body = struct {
    content_type: []const u8,
    range: files.Range,
    bytes: []const u8,
    accept_ranges: bool = true,
};
pub const Refusal = union(enum) {
    file: files.Refusal,
    review_changed,
    asset_changed,
    file_outside_review,
    file_not_in_slice,
    immutable_commit_required,
    refused_path,
    recorded_file_unavailable,

    pub fn status(failure: Refusal) u16 {
        return switch (failure) {
            .file => |reason| reason.status(),
            .review_changed, .asset_changed, .immutable_commit_required => 409,
            .recorded_file_unavailable => 404,
            else => 403,
        };
    }
};
pub const Result = union(enum) { ok: Body, refused: Refusal };

pub const Reader = struct {
    resolver: files.Resolver,
    digester: crypto.Digest,
    history: ?History = null,

    /// Returned bytes and range metadata live in the caller's result arena.
    pub fn read(reader: Reader, arena: *std.heap.ArenaAllocator, io: std.Io, snapshot: queue.Snapshot, request: Request) queue.Error!Result {
        const item = if (request.slice) |id| snapshot.item(id) orelse .null else .null;
        const coverage = if (request.slice) |id| wire.field(wire.field(snapshot.coverage_document, "slices"), id) else .null;
        const commit = nonempty(wire.text(item, "commit")) orelse nonempty(wire.text(coverage, "commit"));
        const own_files = wire.field(item, "files");
        const candidates = if (own_files != .null) own_files else wire.field(coverage, "files");
        const is_recorded = commit != null and inSlice(candidates, request.path);
        if (request.digest) |digest| {
            if (item == .null or snapshot.queue.@"error" != null or !equal(wire.text(item, "digest") orelse "", digest)) return refuse(.review_changed);
            if (!is_recorded) {
                const assets = wire.field(item, "assets");
                if (assets == .object) {
                    if (assets.object.get(request.path)) |approved| return reader.working(arena, io, request, approved);
                }
                if (commit == null) return refuse(.file_outside_review);
            }
            if (!immutable(commit.?)) return refuse(.immutable_commit_required);
        }
        if (request.expectedCommit) |expected| {
            if (item == .null or commit == null or !equal(commit.?, expected)) return refuse(.review_changed);
        }
        if (commit) |revision| {
            if (!is_recorded) return refuse(.file_not_in_slice);
            return reader.recorded(arena.allocator(), io, request, revision);
        }
        return reader.working(arena, io, request, null);
    }

    fn recorded(reader: Reader, output: Allocator, io: std.Io, request: Request, commit: []const u8) queue.Error!Result {
        if (!validRelative(request.path)) return refuse(.refused_path);
        if (files.refusalFor(request.path)) |failure| return refuse(.{ .file = failure });
        const history = reader.history orelse return refuse(.recorded_file_unavailable);
        const bytes = (try history.read(history.context, output, io, commit, request.path, files.maximum_bytes)) orelse return refuse(.recorded_file_unavailable);
        if (bytes.len > files.maximum_bytes) return refuse(.recorded_file_unavailable);
        return .{ .ok = .{
            .content_type = files.contentType(request.path),
            .range = files.chooseRange(bytes.len, null),
            .bytes = if (request.head) &.{} else bytes,
            .accept_ranges = false,
        } };
    }

    fn working(reader: Reader, arena: *std.heap.ArenaAllocator, io: std.Io, request: Request, approved: ?Json) queue.Error!Result {
        const resolved = try reader.resolver.resolve(arena.child_allocator, io, request.path);
        var file = switch (resolved) {
            .ok => |value| value,
            .refused => |failure| return refuse(.{ .file = failure }),
        };
        defer file.deinit();
        const range = files.chooseRange(file.stat.size, request.range);
        const content_type = files.contentType(file.real);
        const output = arena.allocator();
        if (approved) |accepted| {
            if (accepted != .string) return refuse(.asset_changed);
            const bytes = file.readAll(arena.child_allocator) catch |err| return queue.ioFailure(err);
            defer arena.child_allocator.free(bytes);
            const hash = try reader.digester.digest(bytes);
            if (!equal(&hash, accepted.string)) return refuse(.asset_changed);
            const selected = if (request.head or range.status_code == 416) &.{} else bytes[@intCast(range.start)..][0..@intCast(range.len)];
            return .{ .ok = .{ .content_type = content_type, .range = range, .bytes = try output.dupe(u8, selected) } };
        }
        if (range.len == 0 or request.head) return .{ .ok = .{ .content_type = content_type, .range = range, .bytes = &.{} } };
        const body = try output.alloc(u8, @intCast(range.len));
        var offset: usize = 0;
        while (offset < body.len) {
            const count = file.read(range.start + offset, body[offset..]) catch |err| return queue.ioFailure(err);
            if (count == 0) return error.ReadFailed;
            offset += count;
        }
        return .{ .ok = .{ .content_type = content_type, .range = range, .bytes = body } };
    }
};

fn inSlice(list: Json, path: []const u8) bool {
    if (list != .array) return false;
    for (list.array.items) |entry| if (equal(queue.filePath(entry) orelse continue, path)) return true;
    return false;
}

fn validRelative(path: []const u8) bool {
    if (path.len == 0 or path[0] == '/' or !std.unicode.utf8ValidateSlice(path)) return false;
    if (std.mem.indexOfAny(u8, path, "\x00\\") != null) return false;
    var components = std.mem.splitScalar(u8, path, '/');
    while (components.next()) |component| {
        if (component.len == 0 or equal(component, ".") or equal(component, "..")) return false;
    }
    return true;
}

fn immutable(commit: []const u8) bool {
    if (commit.len < 40 or commit.len > 64) return false;
    for (commit) |byte| if (!std.ascii.isHex(byte)) return false;
    return true;
}

fn nonempty(value: ?[]const u8) ?[]const u8 {
    const found = value orelse return null;
    return if (found.len != 0) found else null;
}

fn refuse(failure: Refusal) Result {
    return .{ .refused = failure };
}

fn equal(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}
