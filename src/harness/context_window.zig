//! Immutable provider-neutral context, with independently owned shared segments.
const std = @import("std");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");
const names = @import("../canonical/js_case.zig");
const wire = @import("../model/responses/request_wire.zig");
const tokens = @import("tokens.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
pub const TypeId = "~flows/harness/ContextWindow";
pub const Digest = [64]u8;
pub const SegmentKind = enum { system, instructions, registry, tools, transcript, summary, steering };
pub const SegmentZone = tokens.Zone;
pub const Mark = enum { keep, squash, remove };
pub const ContextWindowError = error{ invalid_compaction_prefix, invalid_compaction_marks };
pub const Error = ContextWindowError || canonical.CanonicalError || crypto.DigestError || tokens.Error ||
    error{ InvalidContextContent, CanonicalMalformed };

pub const Services = struct {
    digest: crypto.Digest,
    estimator: ?tokens.Estimator = null,
};

pub const SegmentInput = struct {
    kind: SegmentKind,
    zone: SegmentZone,
    content: []const Json,
    declared_digest: ?[]const u8 = null,
    tokens: ?tokens.Count = null,
};

const StoredSegment = struct {
    refs: std.atomic.Value(usize) = .init(1),
    arena: std.heap.ArenaAllocator,
    value: Segment,

    fn retain(segment: *const StoredSegment) *const StoredSegment {
        _ = @constCast(&segment.refs).fetchAdd(1, .monotonic);
        return segment;
    }

    fn release(value: *const StoredSegment) void {
        const segment = @constCast(value);
        if (segment.refs.fetchSub(1, .acq_rel) != 1) return;
        const owner = segment.arena.child_allocator;
        segment.arena.deinit();
        owner.destroy(segment);
    }
};

pub const Segment = struct {
    kind: SegmentKind,
    zone: SegmentZone,
    digest: Digest,
    tokens: tokens.Count,
    /// Canonical provider-neutral SystemPart, Message, and ToolDefinition values.
    content_json: []const u8,
    exchanges: []const ToolOccurrence,

    /// Detaches nested JSON for a caller-owned arena. Editing the returned
    /// values cannot change this segment, a sibling window or its identity.
    pub fn items(segment: *const Segment, arena: Allocator) Error![]Json {
        const document = try canonical.parseDocumentWith(arena, segment.content_json, .{ .lone_surrogates = .escape });
        return document.value.array.items;
    }

    pub fn isCompactable(segment: *const Segment) bool {
        return switch (segment.kind) {
            .transcript, .summary, .steering => true,
            else => false,
        };
    }
};

pub const ToolOccurrence = struct {
    role: enum { call, result },
    id: []const u8,
};

const Candidate = union(enum) { fresh: SegmentInput, retained: *const StoredSegment };
const WindowAllocation = struct {
    refs: std.atomic.Value(usize) = .init(1),
    arena: std.heap.ArenaAllocator,
};

pub const MakeOptions = struct {
    model_id: []const u8,
    segments: []const SegmentInput = &.{},
    active_tools: []const []const u8 = &.{},
    replaced: ?[]const u8 = null,
};

pub const ContextWindow = struct {
    allocation: *const WindowAllocation,
    stored: []const *const StoredSegment,
    model_id: []const u8,
    segments: []const *const Segment,
    active_tools: []const []const u8,
    replaced: ?[]const u8,
    digest: Digest,
    tokens: tokens.Accounting,

    pub fn deinit(window: *ContextWindow) void {
        const allocation = @constCast(window.allocation);
        if (allocation.refs.fetchSub(1, .acq_rel) == 1) {
            for (window.stored) |segment| segment.release();
            const allocator = allocation.arena.child_allocator;
            allocation.arena.deinit();
            allocator.destroy(allocation);
        }
        window.* = undefined;
    }

    pub fn retain(window: *const ContextWindow) ContextWindow {
        _ = @constCast(&window.allocation.refs).fetchAdd(1, .monotonic);
        return window.*;
    }

    pub fn make(allocator: Allocator, services: Services, options: MakeOptions) Error!ContextWindow {
        const candidates = try allocator.alloc(Candidate, options.segments.len);
        defer allocator.free(candidates);
        for (options.segments, candidates) |segment, *candidate| candidate.* = .{ .fresh = segment };
        return construct(allocator, services, options.model_id, candidates, options.active_tools, options.replaced);
    }

    pub fn empty(allocator: Allocator, services: Services, model_id: []const u8) Error!ContextWindow {
        return make(allocator, services, .{ .model_id = model_id });
    }

    pub fn appendTurn(window: *const ContextWindow, allocator: Allocator, services: Services, assistant_message: Json) Error!ContextWindow {
        if (role(assistant_message) != .assistant) return error.InvalidContextContent;
        const candidates = try allocator.alloc(Candidate, window.stored.len + 1);
        defer allocator.free(candidates);
        for (window.stored, candidates[0..window.stored.len]) |segment, *candidate| candidate.* = .{ .retained = segment };
        candidates[window.stored.len] = .{ .fresh = .{
            .kind = .transcript,
            .zone = .tail,
            .content = &.{assistant_message},
        } };
        return construct(allocator, services, window.model_id, candidates, window.active_tools, window.replaced);
    }

    pub fn compactable(window: *const ContextWindow, allocator: Allocator) Allocator.Error![]*const Segment {
        var count: usize = 0;
        for (window.segments) |segment| count += @intFromBool(segment.isCompactable());
        const found = try allocator.alloc(*const Segment, count);
        var index: usize = 0;
        for (window.segments) |segment| {
            if (!segment.isCompactable()) continue;
            found[index] = segment;
            index += 1;
        }
        return found;
    }

    pub fn prefixDigest(window: *const ContextWindow, allocator: Allocator, digester: crypto.Digest, length: usize) Error!Digest {
        const segments = try window.compactable(allocator);
        defer allocator.free(segments);
        if (length > segments.len or length > std.math.maxInt(u53)) return error.invalid_compaction_prefix;
        return digestSegments(allocator, digester, segments[0..length]);
    }

    pub fn compactMarked(
        window: *const ContextWindow,
        allocator: Allocator,
        services: Services,
        length: usize,
        marks: []const Mark,
        summary: ?[]const Json,
    ) Error!ContextWindow {
        if (length == 0) {
            if (marks.len != 0 or summary != null) return error.invalid_compaction_marks;
            return window.retain();
        }
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const temporary = scratch.allocator();
        const segments = try window.compactable(temporary);
        if (length > segments.len or length > std.math.maxInt(u53)) return error.invalid_compaction_prefix;
        if (marks.len != length) return error.invalid_compaction_marks;
        if (hasSquash(marks) != (summary != null)) return error.invalid_compaction_marks;
        var result: std.ArrayList(Candidate) = .empty;
        const replaced = try digestSegments(temporary, services.digest, segments[0..length]);
        var first: usize = 0;
        while (!window.segments[first].isCompactable()) : (first += 1)
            try result.append(temporary, .{ .retained = window.stored[first] });
        if (summary) |messages| try result.append(temporary, .{ .fresh = .{
            .kind = .summary,
            .zone = .tail,
            .content = try summaryMessages(temporary, messages),
        } });

        var remaining: usize = 0;
        for (window.stored[first..]) |segment| {
            if (!segment.value.isCompactable()) continue;
            if (remaining == length) break;
            if (marks[remaining] == .keep) try result.append(temporary, .{ .retained = segment });
            remaining += 1;
        }
        remaining = length;
        for (window.stored[first..]) |segment| {
            if (remaining > 0 and segment.value.isCompactable()) {
                remaining -= 1;
                continue;
            }
            try result.append(temporary, .{ .retained = segment });
        }
        return construct(allocator, services, window.model_id, result.items, window.active_tools, &replaced);
    }

    pub fn compactPrefix(window: *const ContextWindow, allocator: Allocator, services: Services, length: usize, summary: []const Json) Error!ContextWindow {
        if (length == 0) return window.retain();
        if (length > window.segments.len or length > std.math.maxInt(u53)) return error.invalid_compaction_prefix;
        const marks = try allocator.alloc(Mark, length);
        defer allocator.free(marks);
        @memset(marks, .squash);
        return window.compactMarked(allocator, services, length, marks, summary);
    }

    pub fn compact(window: *const ContextWindow, allocator: Allocator, services: Services, summary: []const Json) Error!ContextWindow {
        var count: usize = 0;
        for (window.segments) |segment| count += @intFromBool(segment.isCompactable());
        return window.compactPrefix(allocator, services, count -| 1, summary);
    }

    /// Copies the request into the caller's arena. Editing its nested JSON
    /// cannot affect a later render or any window with the same segments.
    pub fn render(window: *const ContextWindow, arena: Allocator) Error!Json {
        var system = std.json.Array.init(arena);
        var messages = std.json.Array.init(arena);
        var tools = std.json.Array.init(arena);
        var definitions: std.StringArrayHashMapUnmanaged(Json) = .empty;
        var active: std.StringHashMapUnmanaged(void) = .empty;
        for (window.active_tools) |name| try active.put(arena, try names.trimLower(arena, name), {});
        for (window.segments) |segment| {
            for (try segment.items(arena)) |item| {
                if (wire.field(item, "role") != null) {
                    try messages.append(item);
                } else if (stringField(item, "name")) |name| {
                    try definitions.put(arena, try names.trimLower(arena, name), item);
                } else {
                    try system.append(item);
                }
            }
        }
        for (definitions.keys(), definitions.values()) |key, definition| {
            const deferred = wire.field(definition, "deferred");
            if ((deferred != null and deferred.? == .bool and deferred.?.bool) or active.contains(key))
                try tools.append(definition);
        }
        return request(arena, try arena.dupe(u8, window.model_id), system, messages, tools, .{ .object = .empty });
    }
};

fn construct(
    allocator: Allocator,
    services: Services,
    model_id: []const u8,
    candidates: []const Candidate,
    active_tools: []const []const u8,
    replaced: ?[]const u8,
) Error!ContextWindow {
    const allocation = try allocator.create(WindowAllocation);
    errdefer allocator.destroy(allocation);
    allocation.* = .{ .arena = .init(allocator) };
    errdefer allocation.arena.deinit();
    const owned = allocation.arena.allocator();
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const temporary = scratch.allocator();
    const stored = try owned.alloc(*const StoredSegment, candidates.len);
    const segments = try owned.alloc(*const Segment, candidates.len);
    const accounting = try owned.alloc(tokens.Segment, candidates.len);
    var acquired: usize = 0;
    errdefer for (stored[0..acquired]) |segment| segment.release();
    for (candidates, stored, segments, accounting) |candidate, *storage, *segment, *token| {
        storage.* = switch (candidate) {
            .fresh => |fresh| try makeSegment(allocator, services, fresh),
            .retained => |existing| existing.retain(),
        };
        acquired += 1;
        segment.* = &storage.*.value;
        token.* = .{ .digest = &segment.*.digest, .zone = segment.*.zone, .tokens = segment.*.tokens };
    }

    var names_seen: std.StringHashMapUnmanaged(void) = .empty;
    var active: std.ArrayList([]const u8) = .empty;
    var active_json = std.json.Array.init(temporary);
    for (active_tools) |name| {
        const normalized = try names.trimLower(temporary, name);
        if (normalized.len == 0) continue;
        const found = try names_seen.getOrPut(temporary, normalized);
        if (found.found_existing) continue;
        try active.append(owned, try owned.dupe(u8, name));
        try active_json.append(.{ .string = name });
    }
    var material = try wire.object(temporary, .{
        .modelId = model_id,
        .segments = Json{ .array = try segmentIdentities(temporary, segments) },
        .activeTools = Json{ .array = active_json },
    });
    if (replaced) |prior| try material.object.put(temporary, "replaced", .{ .string = prior });
    const identity = try digestValue(temporary, services.digest, material);
    const model_id_copy = try owned.dupe(u8, model_id);
    const replaced_copy = if (replaced) |prior| try owned.dupe(u8, prior) else null;
    const totals = try tokens.combine(accounting);
    return .{
        .allocation = allocation,
        .stored = stored,
        .model_id = model_id_copy,
        .segments = segments,
        .active_tools = active.items,
        .replaced = replaced_copy,
        .digest = identity,
        .tokens = totals,
    };
}

fn makeSegment(allocator: Allocator, services: Services, input: SegmentInput) Error!*StoredSegment {
    const segment = try allocator.create(StoredSegment);
    errdefer allocator.destroy(segment);
    segment.* = .{ .arena = .init(allocator), .value = undefined };
    errdefer segment.arena.deinit();
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const temporary = scratch.allocator();
    const owned = segment.arena.allocator();
    var content = std.json.Array.init(temporary);
    var exchanges: std.ArrayList(ToolOccurrence) = .empty;
    for (input.content) |item| {
        if (item != .object) return error.InvalidContextContent;
        if (wire.field(item, "role") != null) {
            const speaker = role(item) orelse return error.InvalidContextContent;
            const parts = wire.field(item, "content") orelse return error.InvalidContextContent;
            if (parts != .array) return error.InvalidContextContent;
            try collectExchanges(owned, &exchanges, speaker, parts.array.items);
        } else if (wire.field(item, "name") != null) {
            if (stringField(item, "name") == null) return error.InvalidContextContent;
        } else if (stringField(item, "text") == null) {
            return error.InvalidContextContent;
        }
        try content.append(item);
    }
    var material = try wire.object(temporary, .{
        .kind = @tagName(input.kind),
        .zone = @tagName(input.zone),
        .content = Json{ .array = content },
    });
    if (input.declared_digest) |declared| try material.object.put(temporary, "declaredDigest", .{ .string = declared });
    const serialized = try encode(temporary, material, null);
    const value = try encode(owned, .{ .array = content }, null);
    const count = input.tokens orelse estimated: {
        const measurable = try encode(temporary, .{ .array = content }, includeMeasuredMember);
        break :estimated try tokens.count(measurable, services.estimator);
    };
    segment.value = .{
        .kind = input.kind,
        .zone = input.zone,
        .digest = try services.digest.digest(serialized),
        .tokens = count,
        .content_json = value,
        .exchanges = exchanges.items,
    };
    return segment;
}

fn collectExchanges(arena: Allocator, found: *std.ArrayList(ToolOccurrence), speaker: Role, parts: []const Json) Error!void {
    if (speaker == .user) return;
    for (parts) |part| {
        if (speaker == .assistant) {
            const kind = stringField(part, "type") orelse continue;
            if (!std.mem.eql(u8, kind, "tool-call")) continue;
        }
        const id = stringField(part, if (speaker == .assistant) "id" else "toolCallId") orelse return error.InvalidContextContent;
        try found.append(arena, .{
            .role = if (speaker == .assistant) .call else .result,
            .id = try arena.dupe(u8, id),
        });
    }
}

fn includeMeasuredMember(record: std.json.ObjectMap, key: []const u8) bool {
    if (!std.mem.eql(u8, key, "signature")) return true;
    const part = record.get("type") orelse return true;
    return part != .string or !std.mem.eql(u8, part.string, "thinking");
}

fn encode(
    arena: Allocator,
    value: Json,
    include: ?*const fn (std.json.ObjectMap, []const u8) bool,
) Error![]u8 {
    var output: std.Io.Writer.Allocating = .init(arena);
    defer output.deinit();
    canonical.writeWith(arena, &output.writer, value, .{
        .lone_surrogates = .escape,
        .object_order = .javascript,
        .include_member = include,
    }) catch |err| switch (err) {
        error.WriteFailed => return error.OutOfMemory,
        else => return err,
    };
    return output.toOwnedSlice();
}

pub fn digestValue(arena: Allocator, digester: crypto.Digest, value: Json) Error!Digest {
    const encoded = try encode(arena, value, null);
    defer arena.free(encoded);
    return digester.digest(encoded);
}

fn segmentIdentities(allocator: Allocator, segments: []const *const Segment) Allocator.Error!std.json.Array {
    var material = try std.json.Array.initCapacity(allocator, segments.len);
    for (segments) |segment| material.appendAssumeCapacity(.{ .string = &segment.digest });
    return material;
}

pub fn digestSegments(allocator: Allocator, digester: crypto.Digest, segments: []const *const Segment) Error!Digest {
    var identities = try segmentIdentities(allocator, segments);
    defer identities.deinit();
    return digestValue(allocator, digester, .{ .array = identities });
}

pub fn hasSquash(marks: []const Mark) bool {
    return std.mem.indexOfScalar(Mark, marks, .squash) != null;
}

pub const Role = enum { user, assistant, tool };

pub fn role(value: Json) ?Role {
    return std.meta.stringToEnum(Role, stringField(value, "role") orelse return null);
}

pub fn stringField(value: Json, field: []const u8) ?[]const u8 {
    const found = wire.field(value, field) orelse return null;
    return if (found == .string) found.string else null;
}

fn summaryMessages(arena: Allocator, input: []const Json) Error![]const Json {
    var result = try std.json.Array.initCapacity(arena, input.len);
    for (input) |message| {
        const speaker = role(message) orelse return error.InvalidContextContent;
        if (speaker == .user) {
            result.appendAssumeCapacity(message);
            continue;
        }
        const parts = wire.field(message, "content") orelse return error.InvalidContextContent;
        if (parts != .array) return error.InvalidContextContent;
        var text = std.json.Array.init(arena);
        for (parts.array.items) |part| {
            const kind = stringField(part, "type") orelse continue;
            if (std.mem.eql(u8, kind, "text")) try text.append(part);
        }
        result.appendAssumeCapacity(try wire.object(arena, .{ .role = "user", .content = Json{ .array = text } }));
    }
    return result.items;
}

pub fn request(
    arena: Allocator,
    model_id: []const u8,
    system: std.json.Array,
    messages: std.json.Array,
    tools: std.json.Array,
    params: Json,
) Allocator.Error!Json {
    return wire.object(arena, .{
        .modelId = model_id,
        .system = Json{ .array = system },
        .messages = Json{ .array = messages },
        .tools = Json{ .array = tools },
        .params = params,
    });
}
