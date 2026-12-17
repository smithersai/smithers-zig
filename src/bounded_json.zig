//! Detached admission of native JSON under explicit structural and byte limits.
const std = @import("std");
const canonical = @import("canonical.zig");
const encoding = @import("bounded_json/encoding.zig");
const path = @import("bounded_json/path.zig");
const object_order = @import("bounded_json/object_order.zig");

pub const Json = std.json.Value;
pub const encodedStringBytes = encoding.encodedStringBytes;

/// Writes already-admitted finite JSON in its native object iteration order.
pub fn writeAdmitted(writer: *std.Io.Writer, value: Json) canonical.CanonicalError!void {
    switch (value) {
        .object => |object| {
            try writer.writeByte('{');
            var iter = object.iterator();
            while (iter.next()) |entry| {
                if (iter.index > 1) try writer.writeByte(',');
                try std.json.Stringify.encodeJsonString(entry.key_ptr.*, .{}, writer);
                try writer.writeByte(':');
                try writeAdmitted(writer, entry.value_ptr.*);
            }
            try writer.writeByte('}');
        },
        .array => |array| {
            try writer.writeByte('[');
            for (array.items, 0..) |item, index| {
                if (index != 0) try writer.writeByte(',');
                try writeAdmitted(writer, item);
            }
            try writer.writeByte(']');
        },
        .float, .integer, .number_string => {
            const n: f64 = switch (value) {
                .float => |n| n,
                .integer => |n| @floatFromInt(n),
                .number_string => |n| std.fmt.parseFloat(f64, n) catch return error.CanonicalUnsupportedValue,
                else => return error.CanonicalUnsupportedValue,
            };
            try canonical.writeNumber(writer, n);
        },
        .string => |string| try std.json.Stringify.encodeJsonString(string, .{}, writer),
        .bool => |flag| try writer.writeAll(if (flag) "true" else "false"),
        .null => try writer.writeAll("null"),
    }
}

pub const Limits = struct {
    max_bytes: ?usize = null,
    max_depth: usize,
    max_members: usize,
    max_total_members: ?usize = null,
    max_nodes: usize,
    max_string_bytes: ?usize = null,
    max_key_bytes: ?usize = null,
};

pub const StrictLimits = struct {
    max_bytes: usize,
    max_depth: usize,
    max_members: usize,
    max_nodes: usize,
    max_string_bytes: usize,
    max_key_bytes: usize,

    fn normalized(limits: StrictLimits) Limits {
        return .{
            .max_bytes = limits.max_bytes,
            .max_depth = limits.max_depth,
            .max_members = limits.max_members,
            .max_total_members = limits.max_members,
            .max_nodes = limits.max_nodes,
            .max_string_bytes = limits.max_string_bytes,
            .max_key_bytes = limits.max_key_bytes,
        };
    }
};

pub const Options = struct {
    preflight_objects: bool = true,
    lossless_numbers: bool = false,
    stringify_non_finite: bool = false,
    path_format: enum { json, bounded_dot, redacted_segments } = .json,
};

pub const StrictOptions = struct {
    bounded_text: bool = false,
    on_container: ?ContainerObserver = null,
};

pub const ContainerObserver = struct {
    context: ?*anyopaque,
    /// Receives detached, read-only values. The input must stay unchanged
    /// during the walk. Observed values borrow the admission's lifetime.
    on_container: *const fn (?*anyopaque, Json) anyerror!void,
};

pub const IssueCode = enum { depth, nodes, bytes, number, string, cycle, array_length, members, key, inspection };

pub const Admitted = struct {
    arena: *std.heap.ArenaAllocator,
    value: Json,
    bytes: usize,
};

pub const Refusal = struct {
    arena: *std.heap.ArenaAllocator,
    code: IssueCode,
    path: []const u8,
    complaint: []const u8,
};

pub const Result = union(enum) {
    ok: Admitted,
    refused: Refusal,

    pub fn deinit(result: *Result) void {
        destroyArena(switch (result.*) {
            inline else => |result_value| result_value.arena,
        });
        result.* = undefined;
    }
};

/// Copies each reference occurrence. Only ancestor cycles are refused.
pub fn admit(
    allocator: std.mem.Allocator,
    input: Json,
    limits: Limits,
    options: Options,
) std.mem.Allocator.Error!Result {
    return admitWith(allocator, input, limits, .{ .ordinary = options });
}

/// Counts container depth from zero, refuses reserved keys and repeated
/// references, and applies the member budget across all containers.
pub fn admitStrict(
    allocator: std.mem.Allocator,
    input: Json,
    limits: StrictLimits,
    options: StrictOptions,
) std.mem.Allocator.Error!Result {
    return admitWith(allocator, input, limits.normalized(), .{ .strict = options });
}

const Policy = union(enum) { ordinary: Options, strict: StrictOptions };

fn admitWith(
    allocator: std.mem.Allocator,
    input: Json,
    limits: Limits,
    policy: Policy,
) std.mem.Allocator.Error!Result {
    // Native JSON arrays contain a managed allocator that must remain stable
    // as the admission's result moves back to the caller.
    const arena = try allocator.create(std.heap.ArenaAllocator);
    arena.* = .init(allocator);
    errdefer destroyArena(arena);
    var walker = Walker{ .allocator = allocator, .arena = arena, .limits = limits, .policy = policy };
    defer walker.deinit();
    const value = walker.copy(input) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Refused => {
            const refusal = walker.refusal orelse return error.OutOfMemory;
            return .{ .refused = refusal };
        },
    };
    return .{ .ok = .{ .arena = arena, .value = value, .bytes = walker.bytes } };
}

fn destroyArena(arena: *std.heap.ArenaAllocator) void {
    const allocator = arena.child_allocator;
    arena.deinit();
    allocator.destroy(arena);
}

const Frame = struct {
    source: Json,
    result: Json,
    edge: ?path.Segment,
    identity: ?Identity,
    order: ?[]const usize = null,
    next: usize = 0,

    fn sourceIndex(frame: *const Frame) usize {
        return if (frame.order) |order| order[frame.next] else frame.next;
    }
};

const Node = struct { value: Json, edge: ?path.Segment = null };

const Identity = struct {
    address: usize,
    tag: enum { array, object },

    fn of(value: Json) ?Identity {
        // Empty containers without backing storage have value semantics.
        return switch (value) {
            .array => |array| if (array.capacity == 0) null else .{
                .address = @intFromPtr(array.items.ptr),
                .tag = .array,
            },
            .object => |object| if (object.capacity() == 0) null else .{
                .address = @intFromPtr(object.keys().ptr),
                .tag = .object,
            },
            else => null,
        };
    }
};

const WalkError = std.mem.Allocator.Error || error{Refused};
const Step = union(enum) { container: Frame, scalar: Json };

const Walker = struct {
    allocator: std.mem.Allocator,
    arena: *std.heap.ArenaAllocator,
    limits: Limits,
    policy: Policy,
    stack: std.ArrayList(Frame) = .empty,
    seen: std.AutoHashMapUnmanaged(Identity, void) = .empty,
    bytes: usize = 0,
    nodes: usize = 0,
    total_members: usize = 0,
    refusal: ?Refusal = null,

    fn deinit(walker: *Walker) void {
        walker.seen.deinit(walker.allocator);
        walker.stack.deinit(walker.allocator);
    }

    fn copy(walker: *Walker, input: Json) WalkError!Json {
        var current: ?Node = .{ .value = input };
        while (true) {
            if (current) |node| {
                switch (try walker.enter(node)) {
                    .container => |frame| try walker.stack.append(walker.allocator, frame),
                    .scalar => |value| {
                        if (walker.stack.items.len == 0) return value;
                        try walker.attach(value);
                    },
                }
            }
            current = try walker.nextChild();
            while (current == null) {
                const frame = walker.stack.items[walker.stack.items.len - 1];
                try walker.notify(frame.result);
                walker.stack.items.len -= 1;
                if (walker.policy == .ordinary) {
                    if (frame.identity) |identity| _ = walker.seen.remove(identity);
                }
                if (walker.stack.items.len == 0) return frame.result;
                try walker.attach(frame.result);
                current = try walker.nextChild();
            }
        }
    }

    fn enter(walker: *Walker, node: Node) WalkError!Step {
        const depth = walker.stack.items.len;
        const limits = walker.limits;
        const strict = walker.policy == .strict;
        if (!strict and depth > limits.max_depth) return walker.budgetRefusal(.depth, node.edge);
        if (walker.nodes == limits.max_nodes) return walker.budgetRefusal(.nodes, node.edge);
        walker.nodes += 1;
        if (node.value != .object and node.value != .array) {
            return .{ .scalar = try walker.copyScalar(node) };
        }
        if (strict and depth >= limits.max_depth) return walker.budgetRefusal(.depth, node.edge);
        const identity = Identity.of(node.value);
        if (identity) |key| {
            const entry = try walker.seen.getOrPut(walker.allocator, key);
            if (entry.found_existing) return walker.refuse(.cycle, node.edge, null, if (strict)
                "contains a cycle or repeated object reference"
            else
                "contains a cycle");
        }
        const opened: Opened = if (node.value == .array)
            .{ .value = try walker.openArray(node.value.array.items.len, node.edge) }
        else
            try walker.openObject(node.value.object, node.edge);
        return .{ .container = .{
            .source = node.value,
            .result = opened.value,
            .edge = node.edge,
            .identity = identity,
            .order = opened.order,
        } };
    }

    fn openArray(walker: *Walker, count: usize, edge: ?path.Segment) WalkError!Json {
        if (count > std.math.maxInt(u32))
            return walker.refuse(.array_length, edge, null, "has an invalid array length");
        try walker.addMembers(count, edge);
        const punctuation = std.math.add(usize, 2, count -| 1) catch return walker.budgetRefusal(.bytes, edge);
        try walker.addBytes(punctuation, edge);
        return .{ .array = try std.json.Array.initCapacity(walker.arena.allocator(), count) };
    }

    const Opened = struct { value: Json, order: ?[]const usize = null };

    fn openObject(walker: *Walker, source: std.json.ObjectMap, edge: ?path.Segment) WalkError!Opened {
        const count = source.count();
        if (walker.policy == .ordinary and walker.policy.ordinary.preflight_objects and count != 0) {
            const total = walker.limits.max_total_members orelse std.math.maxInt(usize);
            const available_members = @min(walker.limits.max_members, total - walker.total_members);
            const available_nodes = walker.limits.max_nodes - walker.nodes;
            const available_bytes = (walker.limits.max_bytes orelse std.math.maxInt(usize)) - walker.bytes;
            // Minimum compact encoding per member is four bytes, plus commas
            // and braces. Follow the source's earliest-failing count.
            const minimum_members = (available_bytes -| 1) / 5;
            if (count > available_members and available_members <= @min(available_nodes, minimum_members))
                return walker.budgetRefusal(.members, edge);
            if (count > available_nodes and available_nodes <= minimum_members)
                return walker.budgetRefusal(.nodes, edge);
            if (count > minimum_members) return walker.budgetRefusal(.bytes, edge);
        }
        try walker.addMembers(count, edge);
        const arena = walker.arena.allocator();
        const order = try object_order.indices(arena, source.keys());
        var punctuation = std.math.add(usize, 2, count -| 1) catch return walker.budgetRefusal(.bytes, edge);
        if (walker.policy == .strict) {
            for (0..count) |index| {
                const key = source.keys()[if (order) |sorted| sorted[index] else index];
                const key_bytes = try walker.checkStrictKey(edge, key, index);
                punctuation = std.math.add(usize, punctuation, key_bytes +| 1) catch
                    return walker.budgetRefusal(.bytes, edge);
            }
        }
        try walker.addBytes(punctuation, edge);
        var result: std.json.ObjectMap = .{};
        try result.ensureTotalCapacity(arena, count);
        return .{ .value = .{ .object = result }, .order = order };
    }

    fn checkStrictKey(walker: *Walker, edge: ?path.Segment, key: []const u8, index: usize) WalkError!usize {
        const maximum = walker.limits.max_key_bytes orelse std.math.maxInt(usize);
        const bounded = walker.policy.strict.bounded_text;
        const selected: path.Segment = if (bounded) .{ .key_position = index } else .{ .key = key };
        if (bounded and encoding.exceedsUtf16(key, maximum)) return walker.keyLimit(edge, selected, maximum);
        if (!std.unicode.utf8ValidateSlice(key))
            return walker.refuse(.key, edge, selected, "has an ill-formed property name");
        if (!bounded and reserved(key))
            return walker.refuse(.key, edge, .{ .key = key }, "uses a reserved property name");
        const size = encoding.escapedBytes(key, maximum) orelse return walker.keyLimit(edge, selected, maximum);
        if (reserved(key)) return walker.refuse(.key, edge, .{ .key = key }, "uses a reserved property name");
        return size;
    }

    fn copyScalar(walker: *Walker, node: Node) WalkError!Json {
        const arena = walker.arena.allocator();
        switch (node.value) {
            .string => |text| {
                const maximum = walker.limits.max_string_bytes orelse std.math.maxInt(usize);
                const strict = walker.policy == .strict;
                if (strict and walker.policy.strict.bounded_text and encoding.exceedsUtf16(text, maximum))
                    return walker.stringLimit(node.edge, maximum);
                if (strict and !std.unicode.utf8ValidateSlice(text))
                    return walker.refuse(.string, node.edge, null, "contains an unpaired UTF-16 surrogate");
                const size = encodedStringBytes(text, maximum) orelse return walker.stringLimit(node.edge, maximum);
                try walker.addBytes(size, node.edge);
                return .{ .string = try arena.dupe(u8, text) };
            },
            .integer, .float, .number_string => {
                if (walker.policy == .ordinary and walker.policy.ordinary.lossless_numbers and !losslessNumber(node.value))
                    return walker.refuse(.number, node.edge, null, "contains a number changed by JSON serialization");
                if (walker.policy == .ordinary and walker.policy.ordinary.stringify_non_finite and
                    node.value == .float and !std.math.isFinite(node.value.float))
                {
                    try walker.addBytes(4, node.edge);
                    return .null;
                }
                var buffer: [64]u8 = undefined;
                var writer: std.Io.Writer = .fixed(&buffer);
                canonical.write(walker.allocator, &writer, node.value) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return walker.refuse(.number, node.edge, null, if (walker.policy == .strict)
                        "must be a finite JSON number"
                    else
                        "contains a non-finite number"),
                };
                const bytes = writer.buffered();
                try walker.addBytes(bytes.len, node.edge);
                return if (node.value == .number_string)
                    .{ .number_string = try arena.dupe(u8, bytes) }
                else
                    node.value;
            },
            .null => try walker.addBytes(4, node.edge),
            .bool => |flag| try walker.addBytes(if (flag) 4 else 5, node.edge),
            .array, .object => return walker.refuse(.inspection, node.edge, null, "expected a scalar"),
        }
        return node.value;
    }

    fn nextChild(walker: *Walker) WalkError!?Node {
        const parent = &walker.stack.items[walker.stack.items.len - 1];
        const index = parent.next;
        if (parent.source == .array) {
            const items = parent.source.array.items;
            if (index == items.len) return null;
            return .{ .value = items[index], .edge = .{ .index = index } };
        }
        const source = parent.source.object;
        if (index == source.count()) return null;
        const source_index = parent.sourceIndex();
        const key = source.keys()[source_index];
        const edge: path.Segment = .{ .key = key };
        if (walker.policy == .ordinary) {
            const size = encodedStringBytes(key, walker.limits.max_key_bytes orelse std.math.maxInt(usize)) orelse
                return walker.refuse(.key, edge, null, "contains an unbounded or ill-formed object key");
            const member_bytes = std.math.add(usize, size, 1) catch return walker.budgetRefusal(.bytes, null);
            try walker.addBytes(member_bytes, null);
        }
        return .{ .value = source.values()[source_index], .edge = edge };
    }

    fn attach(walker: *Walker, value: Json) WalkError!void {
        const parent = &walker.stack.items[walker.stack.items.len - 1];
        if (parent.result == .array) {
            parent.result.array.appendAssumeCapacity(value);
        } else {
            const key = parent.source.object.keys()[parent.sourceIndex()];
            parent.result.object.putAssumeCapacity(try walker.arena.allocator().dupe(u8, key), value);
        }
        parent.next += 1;
    }

    fn notify(walker: *Walker, value: Json) WalkError!void {
        if (walker.policy != .strict) return;
        const observer = walker.policy.strict.on_container orelse return;
        observer.on_container(observer.context, value) catch
            return walker.refuse(.inspection, null, null, "could not be inspected without executing user code");
    }

    fn addBytes(walker: *Walker, count: usize, edge: ?path.Segment) WalkError!void {
        const maximum = walker.limits.max_bytes orelse std.math.maxInt(usize);
        if (count > maximum - walker.bytes) return walker.budgetRefusal(.bytes, edge);
        walker.bytes += count;
    }

    fn addMembers(walker: *Walker, count: usize, edge: ?path.Segment) WalkError!void {
        const maximum = walker.limits.max_total_members orelse std.math.maxInt(usize);
        if (count > walker.limits.max_members or count > maximum - walker.total_members)
            return walker.budgetRefusal(.members, edge);
        walker.total_members += count;
    }

    fn budgetRefusal(walker: *Walker, code: IssueCode, edge: ?path.Segment) WalkError {
        const limits = walker.limits;
        const strict = walker.policy == .strict;
        const allocator = walker.arena.allocator();
        const text = switch (code) {
            .depth => if (strict)
                std.fmt.allocPrint(allocator, "exceeds the depth limit of {d}", .{limits.max_depth})
            else
                std.fmt.allocPrint(allocator, "exceeds the maximum JSON depth of {d}", .{limits.max_depth}),
            .nodes => if (strict)
                std.fmt.allocPrint(allocator, "exceeds the {d}-node limit", .{limits.max_nodes})
            else
                std.fmt.allocPrint(allocator, "contains more than {d} JSON values", .{limits.max_nodes}),
            .bytes => if (strict)
                std.fmt.allocPrint(allocator, "exceeds the {d}-byte limit", .{limits.max_bytes orelse 0})
            else
                return walker.refuse(.bytes, edge, null, "exceeds the JSON byte limit"),
            .members => if (strict)
                std.fmt.allocPrint(allocator, "exceeds the {d}-member limit", .{limits.max_members})
            else
                return walker.refuse(.members, edge, null, "exceeds the JSON members limit"),
            else => return walker.refuse(code, edge, null, "exceeds an admission limit"),
        } catch return error.OutOfMemory;
        return walker.refuse(code, edge, null, text);
    }

    fn keyLimit(walker: *Walker, edge: ?path.Segment, selected: path.Segment, maximum: usize) WalkError {
        const text = std.fmt.allocPrint(walker.arena.allocator(), "exceeds the {d}-byte key limit", .{maximum}) catch
            return error.OutOfMemory;
        return walker.refuse(.key, edge, selected, text);
    }

    fn stringLimit(walker: *Walker, edge: ?path.Segment, maximum: usize) WalkError {
        if (walker.policy == .ordinary)
            return walker.refuse(.string, edge, null, "contains unbounded or ill-formed text");
        const text = std.fmt.allocPrint(walker.arena.allocator(), "exceeds the {d}-byte string limit", .{maximum}) catch
            return error.OutOfMemory;
        return walker.refuse(.string, edge, null, text);
    }

    fn refuse(walker: *Walker, code: IssueCode, edge: ?path.Segment, key: ?path.Segment, text: []const u8) WalkError {
        walker.refusal = .{
            .arena = walker.arena,
            .code = code,
            .path = walker.refusalPath(edge, key) catch return error.OutOfMemory,
            .complaint = text,
        };
        return error.Refused;
    }

    fn refusalPath(walker: *Walker, edge: ?path.Segment, key: ?path.Segment) AllocatorError![]const u8 {
        var output: std.Io.Writer.Allocating = .init(walker.arena.allocator());
        defer output.deinit();
        const writer = &output.writer;
        const format = if (walker.policy == .ordinary) walker.policy.ordinary.path_format else .json;
        if (format == .bounded_dot) {
            var first = true;
            for (walker.stack.items) |frame| if (frame.edge) |segment| {
                path.writeBoundedDot(writer, segment, &first) catch return error.OutOfMemory;
            };
            if (edge) |segment| path.writeBoundedDot(writer, segment, &first) catch return error.OutOfMemory;
            if (first) return "the value";
            writer.writeByte('"') catch return error.OutOfMemory;
        } else if (format == .redacted_segments) {
            var depth: usize = 0;
            for (walker.stack.items) |frame| if (frame.edge) |segment| {
                path.writeRedacted(writer, segment, depth) catch return error.OutOfMemory;
                depth += 1;
            };
            if (edge) |segment| {
                path.writeRedacted(writer, segment, depth) catch return error.OutOfMemory;
                depth += 1;
            }
            if (key) |segment| path.writeRedacted(writer, segment, depth) catch return error.OutOfMemory;
        } else {
            writer.writeByte('$') catch return error.OutOfMemory;
            for (walker.stack.items) |frame| if (frame.edge) |segment| {
                path.write(writer, segment) catch return error.OutOfMemory;
            };
            if (edge) |segment| path.write(writer, segment) catch return error.OutOfMemory;
            if (key) |segment| path.write(writer, segment) catch return error.OutOfMemory;
        }
        return output.toOwnedSlice();
    }
};

const AllocatorError = std.mem.Allocator.Error;

fn losslessNumber(input: Json) bool {
    const value: f64 = switch (input) {
        .integer => |integer| {
            const number: f64 = @floatFromInt(integer);
            return @as(i128, @intFromFloat(number)) == integer;
        },
        .float => |number| number,
        .number_string => |text| std.fmt.parseFloat(f64, text) catch return false,
        else => return false,
    };
    return std.math.isFinite(value) and (value != 0 or !std.math.signbit(value));
}

fn reserved(key: []const u8) bool {
    for ([_][]const u8{ "__proto__", "constructor", "prototype" }) |name| {
        if (std.mem.eql(u8, key, name)) return true;
    }
    return false;
}

test {
    _ = @import("bounded_json/test.zig");
}
