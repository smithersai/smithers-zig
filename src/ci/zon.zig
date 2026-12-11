//! Bounded access to the ZON recorded by `zig build --print-configuration`.
const std = @import("std");
const Allocator = std.mem.Allocator;
const Ast = std.zig.Ast;
const Zoir = std.zig.Zoir;

pub const Limits = struct {
    bytes: usize = 16 * 1024 * 1024,
    tokens: usize = 2_000_000,
    depth: usize = 96,
};

pub const Diagnostic = struct {
    offset: usize,
    reason: enum { invalid_zon, invalid_utf8, byte_limit, token_limit, depth_limit },
};

pub const Parsed = union(enum) {
    ok: Document,
    invalid: Diagnostic,
};

pub const Document = struct {
    allocator: Allocator,
    ir: Zoir,

    pub fn deinit(document: *Document) void {
        document.ir.deinit(document.allocator);
        document.* = undefined;
    }

    /// Keep the document at a stable address while any values borrow it.
    pub fn root(document: *const Document) Value {
        return .{ .ir = &document.ir, .index = .root };
    }
};

pub fn parse(allocator: Allocator, bytes: []const u8, limits: Limits) Allocator.Error!Parsed {
    if (bytes.len > @min(limits.bytes, std.math.maxInt(Ast.ByteOffset) - 1)) {
        return .{ .invalid = .{ .offset = 0, .reason = .byte_limit } };
    }
    if (!std.unicode.utf8ValidateSlice(bytes)) return .{ .invalid = .{ .offset = 0, .reason = .invalid_utf8 } };
    if (std.mem.findScalar(u8, bytes, 0)) |offset| return .{ .invalid = .{ .offset = offset, .reason = .invalid_zon } };
    const source = try allocator.dupeSentinel(u8, bytes, 0);
    defer allocator.free(source);
    if (preflight(source, limits)) |invalid| return .{ .invalid = invalid };
    var tree = try Ast.parse(allocator, source, .{ .mode = .zon, .recover = false });
    defer tree.deinit(allocator);
    const ir = try std.zig.ZonGen.generate(allocator, tree, .{});
    if (ir.compile_errors.len == 0) return .{ .ok = .{ .allocator = allocator, .ir = ir } };
    defer ir.deinit(allocator);
    const first = ir.compile_errors[0];
    const offset: usize = if (first.token.unwrap()) |token|
        @as(usize, tree.tokenStart(token)) + first.node_or_offset
    else
        tree.tokenStart(tree.nodeMainToken(@fromBackingInt(@intCast(first.node_or_offset))));
    return .{ .invalid = .{ .offset = offset, .reason = .invalid_zon } };
}

fn preflight(source: [:0]const u8, limits: Limits) ?Diagnostic {
    var tokenizer: std.zig.Tokenizer = .init(source);
    var count: usize = 0;
    var depth: usize = 0;
    var negated = false;
    while (true) {
        const token = tokenizer.next();
        if (token.tag == .eof) return null;
        count += 1;
        if (count > limits.tokens) return .{ .offset = token.loc.start, .reason = .token_limit };
        if (negated and token.tag != .number_literal and token.tag != .identifier) {
            return .{ .offset = token.loc.start, .reason = .invalid_zon };
        }
        negated = token.tag == .minus;
        switch (token.tag) {
            .l_brace => {
                depth += 1;
                if (depth > @min(limits.depth, 128)) return .{ .offset = token.loc.start, .reason = .depth_limit };
            },
            .r_brace => depth -|= 1,
            .equal, .comma, .period, .minus, .identifier, .number_literal, .char_literal, .string_literal, .multiline_string_literal_line => {},
            else => return .{ .offset = token.loc.start, .reason = .invalid_zon },
        }
    }
}

pub const Value = struct {
    ir: *const Zoir,
    index: Zoir.Node.Index,

    pub fn node(value: Value) Zoir.Node {
        return value.index.get(value.ir);
    }

    pub fn text(value: Value) ?[]const u8 {
        return switch (value.node()) {
            .enum_literal => |name| name.get(value.ir),
            .string_literal => |bytes| bytes,
            else => null,
        };
    }

    pub fn number(value: Value) ?f64 {
        return switch (value.node()) {
            .int_literal => |integer| switch (integer) {
                .small => |small| @floatFromInt(small),
                .big => |big| big.toFloat(f64, .nearest_even)[0],
            },
            .float_literal => |float| @floatCast(float),
            .pos_inf => std.math.inf(f64),
            .neg_inf => -std.math.inf(f64),
            .nan => std.math.nan(f64),
            else => null,
        };
    }

    pub fn tuple(value: Value) ?Children {
        return switch (value.node()) {
            .array_literal => |range| .{ .ir = value.ir, .range = range },
            .empty_literal => .{ .ir = value.ir, .range = .{ .start = .root, .len = 0 } },
            else => null,
        };
    }

    pub fn fields(value: Value) ?Fields {
        return switch (value.node()) {
            .struct_literal => |object| .{
                .children = .{ .ir = value.ir, .range = object.vals },
                .names = object.names,
            },
            else => null,
        };
    }

    pub fn field(value: Value, name: []const u8) ?Value {
        const object = value.fields() orelse return null;
        var at = object.names.len;
        while (at > 0) {
            at -= 1;
            if (std.mem.eql(u8, object.key(@intCast(at)), name)) return object.children.at(@intCast(at));
        }
        return null;
    }
};

pub const Children = struct {
    ir: *const Zoir,
    range: Zoir.Node.Index.Range,

    pub fn at(children: Children, index: u32) ?Value {
        if (index >= children.range.len) return null;
        return .{ .ir = children.ir, .index = children.range.at(index) };
    }
};

pub const Fields = struct {
    children: Children,
    names: []const Zoir.NullTerminatedString,

    pub fn key(fields: Fields, index: u32) []const u8 {
        return fields.names[index].get(fields.children.ir);
    }
};
