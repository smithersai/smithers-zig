//! Lossless action-cache publication and content-addressed request bodies.
const std = @import("std");
const bounded = @import("../bounded_json.zig");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");
const admission = @import("admission.zig");
const policy = @import("policy.zig");

const Allocator = std.mem.Allocator;
const Text = []const u8;
const Json = std.json.Value;

pub const max_action_body_bytes = 1024 * 1024;
pub const max_row_bytes = 2_000_000 - 1024;
pub const max_find_missing_body_bytes = 256 * 1024;
pub const max_find_missing_digests = 1000;
pub const max_referenced_digests = 1000;
pub const max_artifact_body_bytes = 16 * 1024 * 1024;
pub const max_canonical_bytes = 2 * 1024 * 1024;
pub const max_json_depth = 64;
pub const max_members = 100_000;
pub const max_body_chunks = 16_384;
pub const body_idle_ms = 10_000;
pub const body_total_ms = 60_000;

pub const Error = Allocator.Error || error{
    UnsupportedContentType,
    UnsupportedContentRange,
    BodyTooLarge,
    InvalidContentLength,
    InvalidUtf8,
    InvalidJson,
    DuplicateMember,
    LossyNumber,
    InvalidKey,
    KeyMismatch,
    InvalidMetadata,
    InvalidCreatedAt,
    RowTooLarge,
    InvalidProvenance,
    IncompleteProvenance,
    UnsupportedProvenance,
    InvalidDigest,
    DigestMismatch,
    UnrequestedDigest,
    DependencyFailed,
};

pub const Body = struct {
    bytes: Text,
    content_type: ?Text,
    content_length: ?Text = null,
};

pub const Publication = struct {
    arena: std.heap.ArenaAllocator,
    body: Text,
    result_json: Text,
    created_at_ms: ?u64,
    references: []const [64]u8 = &.{},

    pub fn deinit(value: *Publication) void {
        value.arena.deinit();
        value.* = undefined;
    }
};

pub const PublicationResult = enum { inserted, identical, conflict };

/// The hosted tier arbitrates by result alone and preserves the first body.
pub fn arbitrate(existing_result: ?Text, candidate: Publication) PublicationResult {
    const existing = existing_result orelse return .inserted;
    return if (policy.equal(existing, candidate.result_json)) .identical else .conflict;
}

pub const Profile = enum { strict, hosted };

pub fn parseAction(allocator: Allocator, key: Text, request: Body) Error!Publication {
    return parseActionWith(allocator, key, request, .strict);
}

/// The hosted contract permits escaped lone UTF-16 units in ordinary JSON data.
pub fn parseActionWith(allocator: Allocator, key: Text, request: Body, profile: Profile) Error!Publication {
    if (!admission.validKey(key)) return error.InvalidKey;
    var owned = std.heap.ArenaAllocator.init(allocator);
    errdefer owned.deinit();
    const result = owned.allocator();
    var scratch = std.heap.ArenaAllocator.init(allocator);
    defer scratch.deinit();
    const work = scratch.allocator();

    const decoded = try parseRequest(work, request, max_action_body_bytes, true, profile);
    const value = decoded.value;
    const key_field = field(value, "keyDigest");
    if (key_field) |input| {
        if (input != .string or !policy.equal(input.string, key)) return error.KeyMismatch;
    }
    const result_field = field(value, "result");
    const enveloped = key_field != null and result_field != null;
    try bound(work, value, profile);
    const references = if (enveloped) try validateReferences(work, result, value) else &.{};
    const canonical_result = try serializeResult(result, if (enveloped) result_field.? else value, profile);
    if (key.len + decoded.text.len + canonical_result.len > max_row_bytes) return error.RowTooLarge;

    var created: ?u64 = null;
    if (enveloped) {
        if (field(value, "createdAtMs")) |timestamp| {
            created = safeNumber(timestamp) orelse return if (profile == .hosted) error.InvalidCreatedAt else error.InvalidMetadata;
        }
        const run = field(value, "recordedRunId");
        const sequence = field(value, "recordedEventSeq");
        if ((run == null) != (sequence == null))
            return if (profile == .hosted) error.IncompleteProvenance else error.InvalidProvenance;
        if (run) |run_id| {
            if (run_id != .string or !admission.validRunId(run_id.string) or safeNumber(sequence.?) == null)
                return error.InvalidProvenance;
            return error.UnsupportedProvenance;
        }
    }

    const raw = try result.dupe(u8, decoded.text);
    return .{ .arena = owned, .body = raw, .result_json = canonical_result, .created_at_ms = created, .references = references };
}

pub fn validateStoredBody(allocator: Allocator, key: Text, bytes: Text) Error!void {
    return validateStoredBodyWith(allocator, key, bytes, .strict);
}

pub fn validateStoredBodyWith(allocator: Allocator, key: Text, bytes: Text, profile: Profile) Error!void {
    const text = try textBody(.{ .bytes = bytes, .content_type = null }, max_action_body_bytes);
    if (profile == .hosted and text.len != bytes.len) return error.InvalidJson;
    var scratch = std.heap.ArenaAllocator.init(allocator);
    defer scratch.deinit();
    const work = scratch.allocator();
    const parsed = try parseJson(work, text, false, profile);
    try verifyNumbers(work, parsed, false);
    try bound(work, parsed, profile);
    if (field(parsed, "keyDigest")) |value| {
        if (value != .string or !policy.equal(value.string, key)) return error.KeyMismatch;
    }
}

fn validateReferences(allocator: Allocator, result: Allocator, root: Json) Error![]const [64]u8 {
    const meta = field(root, "meta") orelse return &.{};
    const boundary = field(meta, "boundary") orelse return &.{};
    const declared = field(boundary, "declaredOutputs") orelse return &.{};
    const outputs = field(declared, "outputs") orelse return &.{};
    if (outputs != .array) return error.InvalidMetadata;
    var references: std.AutoArrayHashMapUnmanaged([64]u8, void) = .empty;
    defer references.deinit(allocator);
    for (outputs.array.items) |entry| {
        if (entry != .object) return error.InvalidMetadata;
        const digest = field(entry, "digest") orelse continue;
        if (digest == .null or field(entry, "content") != null) continue;
        if (digest != .string or !policy.isDigest(digest.string)) return error.InvalidMetadata;
        try references.put(allocator, digest.string[0..64].*, {});
        if (references.count() > max_referenced_digests) return error.InvalidMetadata;
    }
    return result.dupe([64]u8, references.keys());
}

fn safeNumber(value: Json) ?u64 {
    if (value != .number_string) return null;
    const lexeme = value.number_string;
    for (lexeme) |byte| if (!std.ascii.isDigit(byte)) return null;
    const number = std.fmt.parseInt(u64, lexeme, 10) catch return null;
    return if (number <= admission.safe_integer) number else null;
}

fn field(root: Json, key: Text) ?Json {
    return if (root == .object) root.object.get(key) else null;
}

fn bound(allocator: Allocator, value: Json, profile: Profile) Error!void {
    if (profile == .hosted) {
        var members: usize = 0;
        try boundHostedShape(value, 0, &members);
        var discard: std.Io.Writer.Discarding = .init(&.{});
        try writeCanonical(allocator, &discard.writer, value, .hosted);
        if (discard.fullCount() > max_canonical_bytes) return error.InvalidMetadata;
        return;
    }
    var checked = try bounded.admit(allocator, value, .{
        .max_bytes = max_canonical_bytes,
        .max_depth = max_json_depth,
        .max_members = max_members,
        .max_total_members = max_members,
        .max_nodes = max_members + 1,
    }, .{});
    defer checked.deinit();
    if (checked != .ok) return error.InvalidMetadata;
}

fn boundHostedShape(value: Json, depth: usize, members: *usize) Error!void {
    if (depth > max_json_depth) return error.InvalidMetadata;
    const children = switch (value) {
        .array => |array| array.items,
        .object => |object| object.values(),
        else => return,
    };
    if (children.len > max_members - members.*) return error.InvalidMetadata;
    members.* += children.len;
    for (children) |child| try boundHostedShape(child, depth + 1, members);
}

fn serializeResult(allocator: Allocator, value: Json, profile: Profile) Error!Text {
    var output: std.Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    try writeCanonical(allocator, &output.writer, value, profile);
    return output.toOwnedSlice();
}

fn writeCanonical(allocator: Allocator, writer: *std.Io.Writer, value: Json, profile: Profile) Error!void {
    canonical.writeWith(allocator, writer, value, .{ .lone_surrogates = if (profile == .hosted) .escape else .reject }) catch |failure|
        switch (failure) {
            error.OutOfMemory, error.WriteFailed => return error.OutOfMemory,
            else => return error.InvalidMetadata,
        };
}

const Parsed = struct { text: Text, value: Json };

fn parseRequest(allocator: Allocator, request: Body, maximum: usize, lossless: bool, profile: Profile) Error!Parsed {
    if (!jsonType(media(request.content_type))) return error.UnsupportedContentType;
    const text = try textBody(request, maximum);
    const value = try parseJson(allocator, text, lossless, profile);
    if (lossless) try verifyNumbers(allocator, value, true);
    return .{ .text = text, .value = value };
}

fn parseJson(allocator: Allocator, text: Text, lossless: bool, profile: Profile) Error!Json {
    if (profile == .hosted) {
        // The surrounding request arena owns the parser arena and its value.
        const parsed = canonical.parseLegacyDocument(allocator, text, .{
            .max_bytes = max_action_body_bytes,
            .duplicate_members = if (lossless) .reject else .use_last,
            .preserve_number_lexemes = true,
        }) catch |failure| switch (failure) {
            error.OutOfMemory => return error.OutOfMemory,
            error.CanonicalDocumentTooLarge => return error.BodyTooLarge,
            error.CanonicalDuplicateMember => return error.DuplicateMember,
            error.CanonicalMalformed => return error.InvalidJson,
        };
        return parsed.value;
    }
    return std.json.parseFromSliceLeaky(Json, allocator, text, .{
        .parse_numbers = false,
        .duplicate_field_behavior = if (lossless) .@"error" else .use_last,
        .max_value_len = text.len,
    }) catch |failure| switch (failure) {
        error.OutOfMemory => error.OutOfMemory,
        error.DuplicateField => error.DuplicateMember,
        else => error.InvalidJson,
    };
}

fn verifyNumbers(allocator: Allocator, root: Json, require_exact: bool) Error!void {
    var pending: std.ArrayList(Json) = .empty;
    defer pending.deinit(allocator);
    try pending.append(allocator, root);
    while (pending.pop()) |value| {
        switch (value) {
            .array => |array| try pending.appendSlice(allocator, array.items),
            .object => |object| try pending.appendSlice(allocator, object.values()),
            .number_string => |lexeme| {
                var buffer: [64]u8 = undefined;
                var writer = std.Io.Writer.fixed(&buffer);
                canonical.write(allocator, &writer, value) catch |failure| switch (failure) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return error.LossyNumber,
                };
                const rendered = writer.buffered();
                if ((require_exact and !policy.equal(rendered, lexeme)) or
                    (std.mem.startsWith(u8, lexeme, "-") and policy.equal(rendered, "0"))) return error.LossyNumber;
            },
            else => {},
        }
    }
}

fn textBody(request: Body, maximum: usize) Error!Text {
    try validateLength(request.content_length, request.bytes.len, maximum);
    if (!std.unicode.utf8ValidateSlice(request.bytes)) return error.InvalidUtf8;
    const bom = "\xef\xbb\xbf";
    return if (std.mem.startsWith(u8, request.bytes, bom)) request.bytes[bom.len..] else request.bytes;
}

pub fn validateLength(claimed: ?Text, actual: usize, maximum: usize) Error!void {
    if (claimed) |length| {
        if (length.len == 0) return error.InvalidContentLength;
        for (length) |byte| if (!std.ascii.isDigit(byte)) return error.InvalidContentLength;
        const declared = std.fmt.parseInt(usize, length, 10) catch return error.BodyTooLarge;
        if (declared > maximum) return error.BodyTooLarge;
        if (actual > maximum) return error.BodyTooLarge;
        if (actual != declared) return error.InvalidContentLength;
    } else if (actual > maximum) return error.BodyTooLarge;
}

fn media(raw: ?Text) Text {
    const header = raw orelse return "";
    const end = std.mem.findScalar(u8, header, ';') orelse header.len;
    return std.mem.trim(u8, header[0..end], " \t");
}

fn jsonType(kind: Text) bool {
    if (std.ascii.eqlIgnoreCase(kind, "application/json")) return true;
    const prefix = "application/";
    const suffix = "+json";
    if (kind.len <= prefix.len + suffix.len or !std.ascii.eqlIgnoreCase(kind[0..prefix.len], prefix) or
        !std.ascii.eqlIgnoreCase(kind[kind.len - suffix.len ..], suffix)) return false;
    for (kind[prefix.len .. kind.len - suffix.len]) |byte| {
        if (!std.ascii.isAlphanumeric(byte) and std.mem.findScalar(u8, "!#$&^_.+-", byte) == null) return false;
    }
    return true;
}

pub fn validateArtifact(
    digest: crypto.Digest,
    expected: [64]u8,
    request: Body,
    has_content_range: bool,
    maximum: usize,
) Error!void {
    if (has_content_range) return error.UnsupportedContentRange;
    if (!std.ascii.eqlIgnoreCase(media(request.content_type), "application/octet-stream")) return error.UnsupportedContentType;
    if (maximum == 0 or maximum > max_artifact_body_bytes) return error.BodyTooLarge;
    try validateLength(request.content_length, request.bytes.len, maximum);
    const actual = digest.digest(request.bytes) catch return error.DependencyFailed;
    if (!std.mem.eql(u8, &actual, &expected)) return error.DigestMismatch;
}

pub const DigestList = [][64]u8;

/// The caller owns the returned list. Unique keys keep their first positions.
pub fn parseFindMissing(allocator: Allocator, request: Body) Error!DigestList {
    var scratch = std.heap.ArenaAllocator.init(allocator);
    defer scratch.deinit();
    const work = scratch.allocator();
    const parsed = try parseRequest(work, request, max_find_missing_body_bytes, true, .strict);
    const digests = field(parsed.value, "digests") orelse return error.InvalidMetadata;
    if (parsed.value.object.count() != 1 or digests != .array) return error.InvalidMetadata;
    if (digests.array.items.len > max_find_missing_digests) return error.BodyTooLarge;
    var unique: std.StringHashMapUnmanaged(void) = .empty;
    var ordered: std.ArrayList([64]u8) = .empty;
    defer ordered.deinit(allocator);
    for (digests.array.items) |value| {
        if (value != .string) return error.InvalidDigest;
        const digest = crypto.parseDigest(value.string) catch return error.InvalidDigest;
        const seen = try unique.getOrPut(work, value.string);
        if (!seen.found_existing) try ordered.append(allocator, digest);
    }
    return ordered.toOwnedSlice(allocator);
}

/// Refuse a store reply that includes keys outside the original request.
pub fn missing(allocator: Allocator, requested: []const [64]u8, present: []const [64]u8) Error!DigestList {
    var membership: std.AutoHashMapUnmanaged([64]u8, bool) = .empty;
    defer membership.deinit(allocator);
    for (requested) |digest| try membership.put(allocator, digest, false);
    for (present) |digest| {
        const found = membership.getPtr(digest) orelse return error.UnrequestedDigest;
        found.* = true;
    }
    var result: std.ArrayList([64]u8) = .empty;
    defer result.deinit(allocator);
    for (requested) |digest| {
        const seen = membership.getPtr(digest) orelse return error.UnrequestedDigest;
        if (seen.*) continue;
        seen.* = true;
        try result.append(allocator, digest);
    }
    return result.toOwnedSlice(allocator);
}
