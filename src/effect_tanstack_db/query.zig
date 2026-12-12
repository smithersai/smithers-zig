//! Headless, bounded, single-source query expressions and ordered windows.
const std = @import("std");
const collection = @import("collection.zig");

pub const Value = union(enum) {
    missing,
    null,
    boolean: bool,
    number: f64,
    string: []const u8,

    fn unknown(value: Value) bool {
        return value == .missing or value == .null;
    }

    fn truthy(value: Value) bool {
        return switch (value) {
            .missing, .null => false,
            .boolean => |flag| flag,
            .number => |number| number != 0 and !std.math.isNan(number),
            .string => |text| text.len != 0,
        };
    }
};

pub const Expr = union(enum) {
    literal: Value,
    field: []const u8,
    eq: Pair,
    gt: Pair,
    gte: Pair,
    lt: Pair,
    lte: Pair,
    @"and": []const *const Expr,
    @"or": []const *const Expr,
    not: *const Expr,
    isNull: *const Expr,
    isUndefined: *const Expr,
    coalesce: []const *const Expr,
    caseWhen: struct { cases: []const Pair, otherwise: ?*const Expr = null },

    pub const Pair = struct { left: *const Expr, right: *const Expr };
};

pub const max_expression_depth = 32;
pub const max_expression_nodes = 2048;
pub const ExpressionError = error{ InvalidExpression, ExpressionLimit };
pub const Direction = enum { asc, desc };
pub const Nulls = enum { first, last };
pub const Window = struct { offset: usize = 0, limit: usize };
pub const OptionsError = error{ WindowNeedsOrder, QueryHasNoWindow };
pub const Collation = struct {
    context: ?*const anyopaque,
    compare: *const fn (?*const anyopaque, []const u8, []const u8) std.math.Order,
};
pub const Order = struct { by: *const Expr, direction: Direction = .asc, nulls: Nulls = .first, collation: ?Collation = null };

/// A field resolver borrows the row's storage during evaluation.
pub fn Fields(comptime Row: type) type {
    return struct {
        context: ?*const anyopaque = null,
        get: *const fn (?*const anyopaque, Row, []const u8) Value,
    };
}

/// A single-source plan with reevaluable results. Collection notifications
/// can be used to rerun it. Plan expression nodes borrow caller storage.
pub fn Plan(comptime Row: type) type {
    return struct {
        const Self = @This();
        fields: Fields(Row),
        where: ?*const Expr = null,
        order: ?Order = null,
        window: ?Window = null,

        const Ranked = struct { row: Row, order: Value };

        pub fn validate(plan: Self) (ExpressionError || OptionsError)!void {
            if (plan.window != null and plan.order == null) return error.WindowNeedsOrder;
            var budget: usize = max_expression_nodes;
            if (plan.where) |expression| try check(expression, &budget, 0);
            if (plan.order) |order| try check(order.by, &budget, 0);
        }

        pub fn setWindow(plan: *Self, offset: ?usize, limit: ?usize) OptionsError!void {
            const current = plan.window orelse return error.QueryHasNoWindow;
            if (plan.order == null) return error.WindowNeedsOrder;
            plan.window = .{ .offset = offset orelse current.offset, .limit = limit orelse current.limit };
        }

        /// The caller owns the result slice. Its rows borrow the source until
        /// the next mutation.
        pub fn run(plan: Self, allocator: std.mem.Allocator, source: *const collection.Collection(Row)) (std.mem.Allocator.Error || ExpressionError || OptionsError)![]Row {
            try plan.validate();
            const input = try source.toArray(allocator);
            defer allocator.free(input);
            return plan.runValidated(allocator, input);
        }

        /// Evaluates a local, already materialized source view.
        pub fn runRows(plan: Self, allocator: std.mem.Allocator, input: []const Row) (std.mem.Allocator.Error || ExpressionError || OptionsError)![]Row {
            try plan.validate();
            return plan.runValidated(allocator, input);
        }

        fn runValidated(plan: Self, allocator: std.mem.Allocator, input: []const Row) std.mem.Allocator.Error![]Row {
            var shown: std.ArrayList(Ranked) = .empty;
            defer shown.deinit(allocator);
            const Eval = Evaluator(Row);
            for (input) |row| {
                const eval: Eval = .{ .fields = plan.fields, .row = row };
                if (plan.where) |predicate| {
                    const result = eval.run(predicate);
                    if (result != .boolean or !result.boolean) continue;
                }
                const rank = if (plan.order) |order| eval.run(order.by) else .missing;
                try shown.append(allocator, .{ .row = row, .order = rank });
            }
            if (plan.order) |order| std.mem.sort(Ranked, shown.items, order, lessThan);
            const start = if (plan.window) |window| @min(window.offset, shown.items.len) else 0;
            const len = if (plan.window) |window| @min(window.limit, shown.items.len - start) else shown.items.len;
            const result = try allocator.alloc(Row, len);
            for (shown.items[start..][0..len], result) |entry, *target| target.* = entry.row;
            return result;
        }

        pub fn evaluate(plan: Self, row: Row, expression: *const Expr) ExpressionError!Value {
            var budget: usize = max_expression_nodes;
            try check(expression, &budget, 0);
            const eval: Evaluator(Row) = .{ .fields = plan.fields, .row = row };
            return eval.run(expression);
        }

        fn lessThan(order: Order, left: Ranked, right: Ranked) bool {
            if (left.order.unknown() or right.order.unknown()) {
                if (order.nulls == .first) return left.order.unknown() and !right.order.unknown();
                return !left.order.unknown() and right.order.unknown();
            }
            const left_tag = std.meta.activeTag(left.order);
            const right_tag = std.meta.activeTag(right.order);
            const comparison = order: {
                if (left_tag != right_tag) break :order std.math.order(@backingInt(left_tag), @backingInt(right_tag));
                if (left_tag == .string) {
                    if (order.collation) |collation| break :order collation.compare(collation.context, left.order.string, right.order.string);
                }
                break :order orderScalar(left.order, right.order);
            };
            return if (order.direction == .asc) comparison == .lt else comparison == .gt;
        }
    };
}

fn check(expr: *const Expr, budget: *usize, depth: usize) ExpressionError!void {
    if (budget.* == 0 or depth >= max_expression_depth) return error.ExpressionLimit;
    budget.* -= 1;
    switch (expr.*) {
        .literal => {},
        .field => |name| if (name.len == 0) return error.InvalidExpression,
        .eq, .gt, .gte, .lt, .lte => |pair| {
            try check(pair.left, budget, depth + 1);
            try check(pair.right, budget, depth + 1);
        },
        .not, .isNull, .isUndefined => |child| try check(child, budget, depth + 1),
        .@"and", .@"or", .coalesce => |children| {
            if (expr.* == .coalesce and children.len == 0) return error.InvalidExpression;
            for (children) |child| try check(child, budget, depth + 1);
        },
        .caseWhen => |branched| {
            if (branched.cases.len == 0) return error.InvalidExpression;
            for (branched.cases) |pair| {
                try check(pair.left, budget, depth + 1);
                try check(pair.right, budget, depth + 1);
            }
            if (branched.otherwise) |child| try check(child, budget, depth + 1);
        },
    }
}

fn Evaluator(comptime Row: type) type {
    return struct {
        const Self = @This();
        fields: Fields(Row),
        row: Row,

        fn run(eval: Self, expression: *const Expr) Value {
            return switch (expression.*) {
                .literal => |value| value,
                .field => |field| eval.fields.get(eval.fields.context, eval.row, field),
                .eq, .gt, .gte, .lt, .lte => |pair| compare(std.meta.activeTag(expression.*), eval.run(pair.left), eval.run(pair.right)),
                .@"and", .@"or" => |children| logic: {
                    const is_or = expression.* == .@"or";
                    var unknown = false;
                    for (children) |child| {
                        const result = eval.run(child);
                        if (result == .boolean and result.boolean == is_or) break :logic .{ .boolean = is_or };
                        unknown = unknown or result.unknown();
                    }
                    break :logic if (unknown) .null else .{ .boolean = !is_or };
                },
                .not => |child| negated: {
                    const value = eval.run(child);
                    break :negated if (value.unknown()) .null else .{ .boolean = !value.truthy() };
                },
                .isNull => |child| .{ .boolean = eval.run(child) == .null },
                .isUndefined => |child| .{ .boolean = eval.run(child) == .missing },
                .coalesce => |children| coalesced: {
                    for (children) |child| {
                        const value = eval.run(child);
                        if (!value.unknown()) break :coalesced value;
                    }
                    break :coalesced .null;
                },
                .caseWhen => |branched| chosen: {
                    for (branched.cases) |pair| {
                        if (eval.run(pair.left).truthy()) break :chosen eval.run(pair.right);
                    }
                    break :chosen if (branched.otherwise) |child| eval.run(child) else .null;
                },
            };
        }
    };
}

fn compare(op: std.meta.Tag(Expr), left: Value, right: Value) Value {
    if (left.unknown() or right.unknown()) return .null;
    if (op == .eq) return .{ .boolean = std.meta.activeTag(left) == std.meta.activeTag(right) and orderScalar(left, right) == .eq };
    const order = orderScalar(left, right);
    return .{ .boolean = switch (op) {
        .gt => order == .gt,
        .gte => order != .lt,
        .lt => order == .lt,
        .lte => order != .gt,
        else => false,
    } };
}

fn orderScalar(left: Value, right: Value) std.math.Order {
    if (left == .string and right == .string) return stringOrder(left.string, right.string);
    const left_unknown = left == .number and std.math.isNan(left.number);
    const right_unknown = right == .number and std.math.isNan(right.number);
    if (left_unknown or right_unknown) return std.math.order(@intFromBool(left_unknown), @intFromBool(right_unknown));
    const a = numberFrom(left);
    const b = numberFrom(right);
    return if (a < b) .lt else if (a > b) .gt else .eq;
}

fn numberFrom(value: Value) f64 {
    return switch (value) {
        .number => |number| number,
        .boolean => |flag| if (flag) 1 else 0,
        .string => |text| parseNumber(text),
        .missing, .null => std.math.nan(f64),
    };
}

fn parseNumber(text: []const u8) f64 {
    const trimmed = std.mem.trim(u8, text, " \t\r\n\x0b\x0c");
    if (trimmed.len == 0) return 0;
    if (std.mem.eql(u8, trimmed, "Infinity") or std.mem.eql(u8, trimmed, "+Infinity")) return std.math.inf(f64);
    if (std.mem.eql(u8, trimmed, "-Infinity")) return -std.math.inf(f64);
    if (trimmed.len > 2 and trimmed[0] == '0' and std.mem.indexOfScalar(u8, "xXbBoO", trimmed[1]) != null) {
        for (trimmed[2..]) |byte| if (byte == '_') return std.math.nan(f64);
        const integer = std.fmt.parseInt(u64, trimmed, 0) catch return std.math.nan(f64);
        return @floatFromInt(integer);
    }
    for (trimmed) |byte| {
        if (!std.ascii.isDigit(byte) and std.mem.indexOfScalar(u8, ".+-Ee", byte) == null) return std.math.nan(f64);
    }
    return std.fmt.parseFloat(f64, trimmed) catch std.math.nan(f64);
}

fn stringOrder(left: []const u8, right: []const u8) std.math.Order {
    const lhs = std.unicode.Utf8View.init(left) catch return std.mem.order(u8, left, right);
    const rhs = std.unicode.Utf8View.init(right) catch return std.mem.order(u8, left, right);
    var lhs_iter = lhs.iterator();
    var rhs_iter = rhs.iterator();
    while (lhs_iter.nextCodepoint()) |left_char| {
        const right_char = rhs_iter.nextCodepoint() orelse return .gt;
        if (left_char != right_char) return std.math.order(utf16Rank(left_char), utf16Rank(right_char));
    }
    return if (rhs_iter.nextCodepoint() != null) .lt else .eq;
}

fn utf16Rank(point: u21) u22 {
    if (point >= 0x10000) return @as(u22, point) - 0x10000 + 0xd800;
    if (point >= 0xe000) return @as(u22, point) + 0x100000;
    return point;
}
