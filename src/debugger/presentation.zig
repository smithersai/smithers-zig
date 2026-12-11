//! Bounded journal labels and redacted previews for debugger reads.
const std = @import("std");
const model = @import("model.zig");
const journal = @import("../journal.zig");
const json = @import("../rpc/json.zig");

const Allocator = std.mem.Allocator;
pub const Json = json.Json;
pub const withheld = "\"<withheld>\"";
pub const node_scheduled = "flows.engine.node-scheduled";
pub const node_settled = "flows.engine.node-settled";
pub const attempt_started = "flows.engine.attempt-started";
pub const attempt_finished = "flows.engine.attempt-finished";
const run_decision = "flows.engine.run-decision";
const effect_boundary = "flows.time-travel.effect-boundary";
const native_attempt = journal.engine_event.attempt_event_type;
const native_state = journal.engine_event.state_event_type;

pub fn parse(allocator: Allocator, raw: []const u8) Allocator.Error!?std.json.Parsed(Json) {
    return json.parse(allocator, raw, .{ .max_frame = model.maximum_document_bytes, .max_depth = 64, .max_tokens = 250_000 }) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => null,
    };
}

pub fn field(object: Json, key: []const u8) Json {
    return if (object == .object) object.object.get(key) orelse .null else .null;
}

pub fn text(object: Json, key: []const u8) ?[]const u8 {
    const value = field(object, key);
    return if (value == .string) value.string else null;
}

pub fn quantity(object: Json, key: []const u8) ?u64 {
    const n = json.integer(field(object, key)) catch return null;
    return std.math.cast(u64, n);
}

pub fn code(value: Json) []const u8 {
    return failureCode(value) orelse "failed";
}

fn failureCode(value: Json) ?[]const u8 {
    if (value == .array) {
        for (value.array.items) |entry| if (failureCode(entry)) |tag| return tag;
        return null;
    }
    if (value != .object) return null;
    if (text(value, "_tag")) |tag| {
        if (eql(tag, "Die")) return "defect";
        if (eql(tag, "Interrupt")) return "interrupted";
        const wrappers = [_][]const u8{ "Fail", "Failure", "Cause", "Sequential", "Parallel", "Then", "Both", "Empty" };
        for (wrappers) |wrapper| {
            if (eql(tag, wrapper)) break;
        } else return if (validCode(tag)) tag else "failed";
    }
    for (value.object.values()) |entry| if (failureCode(entry)) |tag| return tag;
    return null;
}

fn scrub(allocator: Allocator, value: Json) Allocator.Error!Json {
    switch (value) {
        .object => |fields| {
            if (text(value, "_tag")) |tag| {
                const reduced: ?[]const u8 = if (eql(tag, "Failure") and fields.contains("cause"))
                    code(field(value, "cause"))
                else if (eql(tag, "Fail") and fields.contains("error"))
                    code(value)
                else if (eql(tag, "Die")) @as([]const u8, "defect") else null;
                if (reduced) |label| {
                    var record: json.Object = .{};
                    try record.put(allocator, "_tag", .{ .string = tag });
                    try record.put(allocator, "failure", .{ .string = label });
                    return .{ .object = record };
                }
            }
            var object: json.Object = .{};
            try object.ensureTotalCapacity(allocator, fields.count());
            for (fields.keys(), fields.values()) |key, member| object.putAssumeCapacityNoClobber(key, try scrub(allocator, member));
            return .{ .object = object };
        },
        .array => |source| {
            var array: std.json.Array = .init(allocator);
            try array.ensureTotalCapacity(source.items.len);
            for (source.items) |member| array.appendAssumeCapacity(try scrub(allocator, member));
            return .{ .array = array };
        },
        else => return value,
    }
}

pub fn preview(output: Allocator, scratch: Allocator, redactor: journal.Redactor, value: Json) model.HostError![]const u8 {
    const reduced = try scrub(scratch, value);
    const safe = redactor.apply(scratch, reduced, model.maximum_document_bytes) catch |err| switch (err) {
        error.OutOfMemory, error.Canceled => |host| return host,
        else => return withheld,
    };
    const encoded = try std.json.Stringify.valueAlloc(scratch, safe, .{});
    return clip(output, encoded);
}

fn safeText(output: Allocator, scratch: Allocator, redactor: journal.Redactor, text_value: []const u8) model.HostError![]const u8 {
    const safe = redactor.apply(scratch, .{ .string = text_value }, model.maximum_document_bytes) catch |err| switch (err) {
        error.OutOfMemory, error.Canceled => |host| return host,
        else => return withheld,
    };
    if (safe != .string) return withheld;
    if (!std.unicode.utf8ValidateSlice(safe.string)) return withheld;
    return clip(output, safe.string);
}

pub fn event(output: Allocator, scratch: Allocator, redactor: journal.Redactor, row: journal.Entry) model.HostError!model.Event {
    const prefix = "flows.engine.";
    const time_travel = "flows.time-travel.";
    const event_type = row.event_type;
    const event_name = if (std.mem.startsWith(u8, event_type, prefix))
        event_type[prefix.len..]
    else if (std.mem.startsWith(u8, event_type, time_travel)) event_type[time_travel.len..] else event_type;
    var result: model.Event = .{ .seq = row.seq, .type = try output.dupe(u8, event_name), .atMs = row.emitted_at_ms, .text = "" };
    const recognized = eql(event_type, "telemetry.log") or
        eql(event_type, node_scheduled) or eql(event_type, node_settled) or
        eql(event_type, attempt_started) or eql(event_type, attempt_finished) or eql(event_type, native_attempt) or
        eql(event_type, native_state) or eql(event_type, run_decision) or eql(event_type, effect_boundary);
    if (!recognized) return result;
    const parsed = (try parse(scratch, row.payload_json)) orelse return result;
    defer parsed.deinit();
    const body = parsed.value;
    const flat = if (eql(event_type, "telemetry.log")) blk: {
        const level = text(body, "level") orelse "";
        const message = field(body, "message");
        const shown = if (message == .string) try safeText(scratch, scratch, redactor, message.string) else try preview(scratch, scratch, redactor, message);
        break :blk try pieces(scratch, &.{ if (validCode(level)) level else "", shown });
    } else if (eql(event_type, node_scheduled) or eql(event_type, node_settled)) blk: {
        const tag = text(body, "action") orelse text(body, "kind") orelse text(body, "nodeId") orelse "";
        const out = text(body, "outcome") orelse "";
        const attempt = if (quantity(body, "attempt")) |n| try std.fmt.allocPrint(scratch, "attempt {d}", .{n}) else "";
        break :blk try pieces(scratch, &.{ if (validCode(tag)) tag else "", if (validCode(out)) out else "", attempt });
    } else if (eql(event_type, attempt_started) or eql(event_type, attempt_finished) or eql(event_type, native_attempt)) blk: {
        const n = quantity(body, "attempt") orelse break :blk "";
        const state = text(if (eql(event_type, native_attempt)) field(body, "lifecycle") else body, "state") orelse "";
        const number = try std.fmt.allocPrint(scratch, "attempt {d}", .{n});
        break :blk try pieces(scratch, &.{ number, if (validCode(state)) state else "" });
    } else if (eql(event_type, run_decision)) blk: {
        const decision = text(body, "decision") orelse "";
        break :blk if (validCode(decision)) decision else "";
    } else if (eql(event_type, native_state)) blk: {
        const item = field(body, "event");
        const state = text(field(item, "lifecycle"), "state") orelse text(item, "_tag") orelse "";
        break :blk if (validCode(state)) state else "";
    } else blk: {
        const name = text(field(field(body, "effect"), "output"), "flowName") orelse "";
        break :blk try pieces(scratch, &.{ "child", if (validCode(name)) name else "" });
    };
    result.text = try safeText(output, scratch, redactor, flat);
    return result;
}

pub fn failure(output: Allocator, scratch: Allocator, redactor: journal.Redactor, value: Json, attempt: ?u64) model.HostError!?model.Failure {
    if (value == .null) return null;
    const label = (try closedCode(output, scratch, redactor, code(value))) orelse "failed";
    const message = text(value, "message") orelse label;
    const safe_message = if (eql(label, "defect") or eql(label, "interrupted")) label else try safeText(output, scratch, redactor, message);
    const step = text(value, "action");
    return .{
        .code = label,
        .message = safe_message,
        .step = if (step) |tag| try closedCode(output, scratch, redactor, tag) else null,
        .attempts = quantity(value, "attempts") orelse attempt,
    };
}

pub fn closedCode(output: Allocator, scratch: Allocator, redactor: journal.Redactor, candidate: []const u8) model.HostError!?[]const u8 {
    if (!validCode(candidate)) return null;
    const shown = try safeText(output, scratch, redactor, candidate);
    return if (validCode(shown)) shown else null;
}

fn pieces(allocator: Allocator, parts: []const []const u8) Allocator.Error![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    for (parts) |part| {
        if (part.len == 0) continue;
        if (out.items.len != 0) try out.append(allocator, ' ');
        try out.appendSlice(allocator, part);
    }
    return out.toOwnedSlice(allocator);
}

fn clip(allocator: Allocator, value: []const u8) Allocator.Error![]const u8 {
    if (value.len <= model.maximum_value_bytes) return allocator.dupe(u8, value);
    var end: usize = model.maximum_value_bytes;
    while ((value[end] & 0xc0) == 0x80) end -= 1;
    return allocator.dupe(u8, value[0..end]);
}

pub fn validCode(label: []const u8) bool {
    if (label.len == 0 or label.len > 200) return false;
    for (label) |char| {
        if (!std.ascii.isAlphanumeric(char) and std.mem.indexOfScalar(u8, "_@$./:-", char) == null) return false;
    }
    return true;
}

fn eql(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}
