//! Bounded intake of current and legacy reports and canonical demo forms.
const std = @import("std");
const bounded = @import("../bounded_json.zig");
const redaction = @import("../journal/redaction.zig");
const text = @import("../scorers/text.zig");
const Allocator = std.mem.Allocator;
const Json = std.json.Value;

pub const bug_bytes = 256 * 1024;
pub const demo_bytes = 16 * 1024;
const report_depth = 80;

pub const Field = enum { body, summary, title, version, node, platform, runs, firstName, lastName, workEmail, message, submissionId };
pub const Code = enum { payload_too_large, body_must_be_json, invalid_bug_report, invalid_demo_request, body_unavailable };
pub const Refusal = struct {
    code: Code,
    fields: std.EnumSet(Field) = .empty,

    pub fn status(refusal: Refusal) u16 {
        return switch (refusal.code) {
            .payload_too_large => 413,
            .body_unavailable => 503,
            else => 400,
        };
    }
};

pub fn Result(comptime T: type) type {
    return union(enum) { ok: T, refused: Refusal };
}

pub const Body = struct {
    declared_length: ?u64 = null,
    reader: *std.Io.Reader,

    /// Bytes belong to the supplied allocator. The caller owns the reader and
    /// closes or aborts its transport when intake returns.
    pub fn read(body: Body, allocator: Allocator, max: usize) Allocator.Error!Result([]const u8) {
        if (body.declared_length) |length| {
            if (length > max) return .{ .refused = reject(.payload_too_large, .empty) };
        }
        const bytes = body.reader.allocRemaining(allocator, .limited(max)) catch |failure| switch (failure) {
            error.OutOfMemory => return error.OutOfMemory,
            error.StreamTooLong => return .{ .refused = reject(.payload_too_large, .empty) },
            error.ReadFailed => return .{ .refused = reject(.body_unavailable, .empty) },
        };
        return .{ .ok = bytes };
    }
};

/// Parse with an arena owned by the caller. Refusals contain only known fields.
pub fn parseBug(arena: Allocator, raw: []const u8) Allocator.Error!Result(Json) {
    if (raw.len > bug_bytes) return .{ .refused = reject(.payload_too_large, .empty) };
    const value = (try readJson(arena, raw)) orelse return .{ .refused = reject(.body_must_be_json, .empty) };
    if (value != .object) return .{ .refused = reject(.invalid_bug_report, .initOne(.body)) };
    var failures: std.EnumSet(Field) = .empty;
    const report = value.object;
    const summary = report.get("summary") orelse .null;
    const title = report.get("title") orelse .null;
    if (!validHeadline(summary)) failures.insert(.summary);
    if (!validHeadline(title)) failures.insert(.title);
    for ([_]Field{ .version, .node, .platform, .runs }) |field| {
        const item = report.get(@tagName(field)) orelse .null;
        const valid = switch (field) {
            .version, .node => item == .null or item == .string,
            .platform => item == .null or item == .string or item == .object,
            .runs => item == .null or item == .array,
            else => false,
        };
        if (!valid) failures.insert(field);
    }
    if (!nonblank(summary) and !nonblank(title)) failures.insert(.summary);
    if (failures.count() != 0) return .{ .refused = reject(.invalid_bug_report, failures) };
    return .{ .ok = value };
}

/// The pinned client uses the journal's diagnostic rules and additionally
/// suppresses every value under a DSN or connection key. Apply this to native
/// stored reports as well. The caller supplies an arena for the detached tree.
pub fn scrubBug(arena: Allocator, value: Json, redactor: redaction.Redactor) (Allocator.Error || std.Io.Cancelable || error{UnsafeReport})!Json {
    var admitted = try bounded.admit(arena, value, .{
        .max_bytes = bug_bytes,
        .max_depth = report_depth,
        .max_members = 32_000,
        .max_total_members = 32_000,
        .max_nodes = 32_001,
        .max_key_bytes = bug_bytes,
        .max_string_bytes = bug_bytes,
    }, .{});
    defer admitted.deinit();
    if (admitted != .ok) return error.UnsafeReport;
    const sanitized = redactor.apply(arena, admitted.ok.value, bug_bytes * 2) catch |failure| switch (failure) {
        error.OutOfMemory, error.Canceled => |err| return err,
        else => return error.UnsafeReport,
    };
    var checked = try bounded.admit(arena, sanitized, .{
        .max_bytes = bug_bytes * 2,
        .max_depth = report_depth,
        .max_members = 32_000,
        .max_total_members = 32_000,
        .max_nodes = 32_001,
    }, .{});
    defer checked.deinit();
    if (checked != .ok or checked.ok.value != .object) return error.UnsafeReport;
    return try copyReport(arena, checked.ok.value);
}

// Parsed and independently admitted values have bounded non-cyclic depth.
// Copy all strings and keys before the two intermediate admissions are freed.
fn copyReport(arena: Allocator, value: Json) Allocator.Error!Json {
    return switch (value) {
        .string => |source| .{ .string = try arena.dupe(u8, source) },
        .number_string => |source| .{ .number_string = try arena.dupe(u8, source) },
        .array => |items| blk: {
            var array = try std.json.Array.initCapacity(arena, items.items.len);
            for (items.items) |item| array.appendAssumeCapacity(try copyReport(arena, item));
            break :blk .{ .array = array };
        },
        .object => |items| blk: {
            var object: std.json.ObjectMap = .empty;
            try object.ensureTotalCapacity(arena, items.count());
            for (items.keys(), items.values()) |key, item| {
                const secret = std.ascii.findIgnoreCase(key, "dsn") != null or std.ascii.findIgnoreCase(key, "connection") != null;
                const result = if (secret) Json{ .string = redaction.placeholder } else try copyReport(arena, item);
                object.putAssumeCapacity(try arena.dupe(u8, key), result);
            }
            break :blk .{ .object = object };
        },
        else => value,
    };
}

pub const Form = struct { firstName: []const u8, lastName: []const u8, workEmail: []const u8, message: []const u8 };
pub const Demo = struct { submission_id: []const u8, form: Form };

pub fn parseDemo(arena: Allocator, raw: []const u8) Allocator.Error!Result(Demo) {
    if (raw.len > demo_bytes) return .{ .refused = reject(.payload_too_large, .empty) };
    const value = (try readJson(arena, raw)) orelse return .{ .refused = reject(.body_must_be_json, .empty) };
    if (value != .object) return .{ .refused = reject(.invalid_demo_request, .initOne(.body)) };
    const first = line(value, "firstName", 200);
    const last = line(value, "lastName", 200);
    const address = value.object.get("workEmail") orelse .null;
    const message = line(value, "message", 5000);
    const id = value.object.get("submissionId") orelse .null;
    var failures: std.EnumSet(Field) = .empty;
    if (first == null) failures.insert(.firstName);
    if (last == null) failures.insert(.lastName);
    if (address != .string or address.string.len > 320 or !email(address.string)) failures.insert(.workEmail);
    if (message == null) failures.insert(.message);
    if (id != .string or !opaqueKey(id.string)) failures.insert(.submissionId);
    if (failures.count() != 0) return .{ .refused = reject(.invalid_demo_request, failures) };
    return .{ .ok = .{
        .submission_id = id.string,
        .form = .{ .firstName = first.?, .lastName = last.?, .workEmail = address.string, .message = message.? },
    } };
}

fn readJson(arena: Allocator, raw: []const u8) Allocator.Error!?Json {
    return std.json.parseFromSliceLeaky(Json, arena, raw, .{ .duplicate_field_behavior = .@"error" }) catch |failure| switch (failure) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
}

fn reject(code: Code, fields: std.EnumSet(Field)) Refusal {
    return .{ .code = code, .fields = fields };
}

fn validHeadline(value: Json) bool {
    if (value == .null) return true;
    if (value != .string) return false;
    const len = text.utf16Len(value.string) orelse return false;
    return len != 0 and len <= 500;
}

fn nonblank(value: Json) bool {
    if (value != .string) return false;
    return (text.trim(value.string) orelse return false).len != 0;
}

fn line(value: Json, key: []const u8, maximum: usize) ?[]const u8 {
    const field = value.object.get(key) orelse return null;
    if (field != .string) return null;
    const trimmed = text.trim(field.string) orelse return null;
    const len = text.utf16Len(trimmed) orelse return null;
    return if (len != 0 and len <= maximum) trimmed else null;
}

fn opaqueKey(key: []const u8) bool {
    if (key.len < 16 or key.len > 128) return false;
    for (key) |byte| {
        if (!std.ascii.isAlphanumeric(byte) and byte != '-' and byte != '_') return false;
    }
    return true;
}

fn email(value: []const u8) bool {
    const at = std.mem.findScalar(u8, value, '@') orelse return false;
    if (at == 0 or value[0] == '.' or value[at - 1] == '.' or std.mem.find(u8, value[0..at], "..") != null) return false;
    for (value[0..at]) |byte| {
        if (!std.ascii.isAlphanumeric(byte) and std.mem.findScalar(u8, "_'+-.", byte) == null) return false;
    }
    var domains = std.mem.splitScalar(u8, value[at + 1 ..], '.');
    var count: usize = 0;
    var last: []const u8 = "";
    while (domains.next()) |label| {
        if (label.len == 0 or !std.ascii.isAlphanumeric(label[0])) return false;
        for (label) |byte| if (!std.ascii.isAlphanumeric(byte) and byte != '-') return false;
        last = label;
        count += 1;
    }
    if (count < 2 or last.len < 2) return false;
    for (last) |byte| if (!std.ascii.isAlphabetic(byte)) return false;
    return true;
}
