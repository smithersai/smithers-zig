//! Inert material for keys whose admission includes non-JSON distinctions.
const std = @import("std");
const canonical = @import("../canonical.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;

pub const Marker = enum {
    undefined,
    symbol,
    function,
    redacted,
    bigint,
    invalidDate,
    unsupported,
    maskedCollection,
    urlWithoutSerializer,
};

/// Explicit markers stand apart from ordinary JSON objects and strings.
pub const Material = union(enum) {
    json: Json,
    array: []const Material,
    object: []const Member,
    marker: Marker,

    pub const Member = struct { name: []const u8, value: Material };
};

pub const Reason = enum {
    canonical,
    nan,
    positive_infinity,
    negative_infinity,
    undefined,
    symbol,
    function,
    redacted,
    invalid_date,
    collection,
    url_without_serializer,

    pub fn message(reason: Reason) []const u8 {
        return switch (reason) {
            .canonical => "Key input could not be canonicalized",
            .nan => "NaN cannot be keyed",
            .positive_infinity => "Infinity cannot be keyed",
            .negative_infinity => "-Infinity cannot be keyed",
            .undefined => "undefined cannot be keyed",
            .symbol => "symbol cannot be keyed",
            .function => "function cannot be keyed",
            .redacted => "redacted value cannot be keyed",
            .invalid_date => "invalid date",
            .collection => "unsupported collection cannot be keyed",
            .url_without_serializer => "URL without a serializer cannot be keyed",
        };
    }
};

pub const CanonicalCause = enum {
    canonical_bigint,
    canonical_circular,
    canonical_depth_exceeded,
    canonical_lone_surrogate,
    canonical_nan,
    canonical_non_finite,
    canonical_unsupported_value,
    material_refused,
};

pub const Refusal = struct {
    reason: Reason = .canonical,
    cause: CanonicalCause,
};

const Encoded = union(enum) { document: []u8, refused: Refusal };
const Position = enum { root, member, element };

pub fn encode(allocator: Allocator, root: Material) Allocator.Error!Encoded {
    var output: std.Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    var frames: std.ArrayList(Frame) = .empty;
    defer {
        for (frames.items) |frame| allocator.free(frame.order);
        frames.deinit(allocator);
    }
    var ancestors: std.AutoHashMapUnmanaged(Identity, void) = .empty;
    defer ancestors.deinit(allocator);
    const writer = &output.writer;

    var next: ?Material = root;
    while (true) {
        if (next) |value| {
            next = null;
            const parent = if (frames.items.len == 0) null else &frames.items[frames.items.len - 1];
            const position: Position = if (parent) |frame| if (frame.branch.isObject()) .member else .element else .root;
            if (check(value, position)) |refusal| return .{ .refused = refusal };
            if (frames.items.len > canonical.max_depth)
                return .{ .refused = .{ .cause = .canonical_depth_exceeded } };

            if (value == .marker) {
                if (markerRefusal(value.marker)) |refusal| return .{ .refused = refusal };
                continue;
            }
            if (parent) |frame| try frame.prefix(writer);
            if (Branch.from(value)) |branch| {
                if (branch.identity()) |identity| {
                    if ((try ancestors.getOrPut(allocator, identity)).found_existing)
                        return .{ .refused = .{ .cause = .canonical_circular } };
                }
                var frame: Frame = .{ .branch = branch };
                errdefer allocator.free(frame.order);
                if (branch.isObject()) {
                    frame.order = try allocator.alloc(usize, branch.len());
                    var refusal: ?Refusal = null;
                    for (frame.order, 0..) |*index, i| {
                        const key = branch.key(i).?;
                        if (!std.unicode.utf8ValidateSlice(key)) {
                            refusal = .{ .cause = .canonical_lone_surrogate };
                            break;
                        }
                        index.* = i;
                    }
                    if (refusal) |failure| {
                        allocator.free(frame.order);
                        return .{ .refused = failure };
                    }
                    std.mem.sortUnstable(usize, frame.order, branch, Branch.less);
                    if (frame.duplicateKey()) {
                        allocator.free(frame.order);
                        return .{ .refused = .{ .cause = .canonical_unsupported_value } };
                    }
                }
                writer.writeByte(if (branch.isObject()) '{' else '[') catch return error.OutOfMemory;
                try frames.append(allocator, frame);
            } else {
                canonical.write(allocator, writer, value.json) catch |err| switch (err) {
                    error.OutOfMemory, error.WriteFailed => return error.OutOfMemory,
                    else => return .{ .refused = scalarRefusal(err, value.json) },
                };
            }
        }

        if (frames.items.len == 0) break;
        const frame = &frames.items[frames.items.len - 1];
        if (frame.index < frame.branch.len()) {
            next = frame.branch.item(frame.selected(frame.index));
            frame.index += 1;
            continue;
        }
        const branch = frame.branch;
        if (branch.identity()) |identity| _ = ancestors.remove(identity);
        allocator.free(frame.order);
        frames.items.len -= 1;
        writer.writeByte(if (branch.isObject()) '}' else ']') catch return error.OutOfMemory;
    }
    return .{ .document = try output.toOwnedSlice() };
}

fn check(value: Material, position: Position) ?Refusal {
    switch (value) {
        .json => |raw| {
            if (raw == .float) {
                if (std.math.isNan(raw.float)) return .{ .reason = .nan, .cause = .canonical_nan };
                if (!std.math.isFinite(raw.float)) return infinity(raw.float < 0);
            }
        },
        .marker => |marked| {
            const reason: Reason = switch (marked) {
                .undefined => if (position == .member) return null else .undefined,
                .symbol => if (position == .member) return null else .symbol,
                .function => if (position == .member) return null else .function,
                .redacted => .redacted,
                .invalidDate => .invalid_date,
                .urlWithoutSerializer => .url_without_serializer,
                else => return null,
            };
            return .{ .reason = reason, .cause = .material_refused };
        },
        .array, .object => {},
    }
    return null;
}

fn markerRefusal(marked: Marker) ?Refusal {
    return switch (marked) {
        .undefined, .symbol, .function => null,
        .bigint => .{ .cause = .canonical_bigint },
        .unsupported => .{ .cause = .canonical_unsupported_value },
        .maskedCollection => .{ .reason = .collection, .cause = .canonical_unsupported_value },
        .redacted => .{ .reason = .redacted, .cause = .material_refused },
        .invalidDate => .{ .reason = .invalid_date, .cause = .material_refused },
        .urlWithoutSerializer => .{ .reason = .url_without_serializer, .cause = .material_refused },
    };
}

fn scalarRefusal(err: canonical.CanonicalError, raw: Json) Refusal {
    return switch (err) {
        error.CanonicalNan => .{ .reason = .nan, .cause = .canonical_nan },
        error.CanonicalNonFinite => infinity(raw == .number_string and std.mem.startsWith(u8, raw.number_string, "-")),
        error.CanonicalCircular => .{ .cause = .canonical_circular },
        error.CanonicalDepthExceeded => .{ .cause = .canonical_depth_exceeded },
        error.CanonicalLoneSurrogate => .{ .cause = .canonical_lone_surrogate },
        else => .{ .cause = .canonical_unsupported_value },
    };
}

fn infinity(negative: bool) Refusal {
    return .{ .reason = if (negative) .negative_infinity else .positive_infinity, .cause = .canonical_non_finite };
}

const Identity = struct { address: usize, count: usize, kind: std.meta.Tag(Branch) };

const Branch = union(enum) {
    json_array: []const Json,
    json_object: std.json.ObjectMap,
    array: []const Material,
    object: []const Material.Member,

    fn from(value: Material) ?Branch {
        return switch (value) {
            .json => |raw| switch (raw) {
                .array => |items| .{ .json_array = items.items },
                .object => |fields| .{ .json_object = fields },
                else => null,
            },
            .array => |items| .{ .array = items },
            .object => |fields| .{ .object = fields },
            .marker => null,
        };
    }

    fn isObject(branch: Branch) bool {
        return branch == .object or branch == .json_object;
    }

    fn len(branch: Branch) usize {
        return switch (branch) {
            .json_object => |fields| fields.count(),
            .json_array => |items| items.len,
            .object => |fields| fields.len,
            .array => |items| items.len,
        };
    }

    fn key(branch: Branch, index: usize) ?[]const u8 {
        return switch (branch) {
            .json_object => |fields| fields.keys()[index],
            .object => |fields| fields[index].name,
            .json_array, .array => null,
        };
    }

    fn item(branch: Branch, index: usize) Material {
        return switch (branch) {
            .json_object => |fields| .{ .json = fields.values()[index] },
            .json_array => |items| .{ .json = items[index] },
            .object => |fields| fields[index].value,
            .array => |items| items[index],
        };
    }

    fn identity(branch: Branch) ?Identity {
        const count = branch.len();
        if (count == 0) return null;
        const address = switch (branch) {
            .json_object => |fields| @intFromPtr(fields.keys().ptr),
            .json_array => |items| @intFromPtr(items.ptr),
            .object => |fields| @intFromPtr(fields.ptr),
            .array => |items| @intFromPtr(items.ptr),
        };
        return .{ .address = address, .count = count, .kind = branch };
    }

    fn less(branch: Branch, left: usize, right: usize) bool {
        return canonical.utf16LessThan(branch.key(left).?, branch.key(right).?);
    }
};

const Frame = struct {
    branch: Branch,
    order: []usize = &.{},
    index: usize = 0,
    emitted: bool = false,

    fn selected(frame: Frame, index: usize) usize {
        return if (frame.branch.isObject()) frame.order[index] else index;
    }

    fn duplicateKey(frame: Frame) bool {
        for (frame.order, 0..) |index, at| {
            if (at != 0 and std.mem.eql(u8, frame.branch.key(frame.order[at - 1]).?, frame.branch.key(index).?))
                return true;
        }
        return false;
    }

    fn prefix(frame: *Frame, writer: *std.Io.Writer) Allocator.Error!void {
        if (frame.emitted) writer.writeByte(',') catch return error.OutOfMemory;
        if (frame.branch.key(frame.selected(frame.index - 1))) |name| {
            std.json.Stringify.encodeJsonString(name, .{}, writer) catch return error.OutOfMemory;
            writer.writeByte(':') catch return error.OutOfMemory;
        }
        frame.emitted = true;
    }
};
