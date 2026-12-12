//! The TanStack Electric 0.6.2 demand compiler and PostgreSQL bind serialization.
const std = @import("std");
const canonical = @import("../canonical.zig");
const calendar = @import("../triggers/calendar.zig");
const calendar_common = @import("../triggers/common.zig");
const http = @import("http.zig");
const subset = @import("subset_request.zig");
const ordering = @import("../effect_tanstack_db/query.zig");

const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;
const Text = []const u8;
const Digest = subset.SemanticKey;
const Sha = std.crypto.hash.sha2.Sha256;
const max_bytes = 16 * 1024;
const max_input_bytes = max_bytes * 8;
const max_slots = 128;
const max_nodes = 2048;
const max_depth = 32;
const max_orders = 32;

pub const Error = Allocator.Error || error{
    InvalidColumn,
    NestedProperty,
    UnknownOperator,
    MalformedExpression,
    NullComparison,
    InvalidMembership,
    UnsupportedCollation,
    UnserializableLiteral,
    ExpressionLimit,
};
const EmitError = Error || Writer.Error;

pub const Literal = union(enum) {
    undefined,
    null,
    boolean: bool,
    number: f64,
    string: Text,
    /// Bounded signed decimal representing a JavaScript BigInt.
    bigint: Text,
    /// Milliseconds since the epoch in the JavaScript Date range.
    date: i64,
    array: []const Literal,
};

pub const Expr = union(enum) {
    val: Literal,
    ref: []const Text,
    func: struct { name: Text, args: []const *const Expr },
};

pub const Order = struct {
    expression: *const Expr,
    direction: ordering.Direction = .asc,
    nulls: ?ordering.Nulls = null,
    string_sort: enum { lexical, locale, custom } = .lexical,
};

pub const Cursor = struct {
    where_current: *const Expr,
    where_from: *const Expr,
    last_key: ?@import("../effect_tanstack_db/schema.zig").Key = null,
};

pub const Demand = struct {
    where: ?*const Expr = null,
    order_by: []const Order = &.{},
    limit: ?u32 = null,
    offset: ?u32 = null,
    cursor: ?Cursor = null,
};

pub const ColumnMapper = struct {
    context: ?*const anyopaque = null,
    /// Return the unquoted database column. Results may borrow this call.
    encode: *const fn (?*const anyopaque, Allocator, Text) (Allocator.Error || error{InvalidColumn})!Text,
};

pub const Options = struct {
    columns: ?ColumnMapper = null,
    mode: enum { progressive, on_demand } = .progressive,
};

pub const Compiled = struct {
    arena: *std.heap.ArenaAllocator,
    first: subset.Demand,
    /// For an on-demand cursor this follows the all-ties query.
    following: ?subset.Demand = null,

    pub fn deinit(compiled: *Compiled) void {
        http.release(compiled.arena);
        compiled.* = undefined;
    }
};

/// The input tree borrows the call. Output fields belong to Compiled.
pub fn compile(allocator: Allocator, demand: Demand, options: Options) Error!Compiled {
    if (demand.order_by.len > max_orders) return error.ExpressionLimit;
    const arena = try http.own(allocator);
    errdefer http.release(arena);
    var workspace: Workspace = .{ .allocator = arena.allocator(), .mapper = options.columns };
    const identity = try workspace.identity(demand);
    if (options.mode == .on_demand) {
        if (demand.cursor) |cursor| {
            const ties = try workspace.one(demand.where, cursor.where_current, demand.order_by, null, identityFor(identity, 1));
            const after = try workspace.one(demand.where, cursor.where_from, demand.order_by, demand.limit, identityFor(identity, 2));
            return .{ .arena = arena, .first = ties, .following = after };
        }
    }
    const first = try workspace.one(demand.where, null, demand.order_by, demand.limit, identityFor(identity, 0));
    return .{ .arena = arena, .first = first };
}

const Operator = enum {
    eq,
    gt,
    gte,
    lt,
    lte,
    add,
    @"and",
    @"or",
    not,
    isNull,
    isUndefined,
    in,
    like,
    ilike,
    upper,
    lower,
    length,
    concat,
    coalesce,

    fn from(name: Text) Error!Operator {
        return std.meta.stringToEnum(Operator, name) orelse error.UnknownOperator;
    }

    fn sql(op: Operator) Text {
        return switch (op) {
            .eq => "=",
            .gt => ">",
            .gte => ">=",
            .lt => "<",
            .lte => "<=",
            .add => "+",
            .@"and" => "AND",
            .@"or" => "OR",
            .not => "NOT",
            .isNull, .isUndefined => "IS NULL",
            .in => "= ANY",
            .like => "LIKE",
            .ilike => "ILIKE",
            .upper => "UPPER",
            .lower => "LOWER",
            .length => "LENGTH",
            .concat => "CONCAT",
            .coalesce => "COALESCE",
        };
    }

    fn relational(op: Operator) bool {
        return switch (op) {
            .gt, .gte, .lt, .lte => true,
            else => false,
        };
    }

    fn invert(op: Operator) Operator {
        return switch (op) {
            .gt => .lt,
            .gte => .lte,
            .lt => .gt,
            .lte => .gte,
            else => op,
        };
    }

    fn logical(op: Operator) bool {
        return op == .@"and" or op == .@"or";
    }

    fn nullTest(op: Operator) bool {
        return op == .isNull or op == .isUndefined;
    }

    fn compares(op: Operator) bool {
        return switch (op) {
            .eq, .gt, .gte, .lt, .lte, .in, .like, .ilike => true,
            else => false,
        };
    }

    fn arity(op: Operator, count: usize) Error!void {
        const valid = switch (op) {
            .@"and", .@"or" => count >= 2,
            .concat => true,
            .coalesce => count != 0,
            .not, .isNull, .isUndefined, .upper, .lower, .length => count == 1,
            .add => count == 2,
            else => count == 2,
        };
        if (!valid) return error.MalformedExpression;
    }
};

const Workspace = struct {
    allocator: Allocator,
    mapper: ?ColumnMapper,
    columns: std.StringHashMapUnmanaged(Text) = .empty,
    nodes: usize = max_nodes,
    bytes: usize = max_input_bytes,

    fn column(ws: *Workspace, path: []const Text) Error!Text {
        if (path.len != 1) return error.NestedProperty;
        const name = path[0];
        if (!validColumn(name)) return error.InvalidColumn;
        if (ws.columns.get(name)) |stored| return stored;
        const mapped = if (ws.mapper) |mapper| try mapper.encode(mapper.context, ws.allocator, name) else name;
        if (!validColumn(mapped)) return error.InvalidColumn;
        try ws.spend(mapped.len);
        const owned = try ws.allocator.dupe(u8, mapped);
        try ws.columns.put(ws.allocator, name, owned);
        return owned;
    }

    fn one(ws: *Workspace, where: ?*const Expr, cursor: ?*const Expr, order: []const Order, limit: ?u32, key: Digest) Error!subset.Demand {
        var buffer: [max_bytes]u8 = undefined;
        var compiler: Sql = .{ .workspace = ws, .writer = .fixed(&buffer) };
        if (cursor) |position| {
            if (where) |filter| {
                const and_args: []const *const Expr = &.{ filter, position };
                compiler.call(.@"and", and_args) catch |err| return normalize(err);
            } else compiler.expression(position) catch |err| return normalize(err);
        } else if (where) |filter| {
            compiler.expression(filter) catch |err| return normalize(err);
        } else compiler.writer.writeAll("true = true") catch return error.ExpressionLimit;
        const predicate = try ws.allocator.dupe(u8, compiler.writer.buffered());
        compiler.writer = .fixed(&buffer);
        for (order, 0..) |clause, index| {
            if (index != 0) compiler.writer.writeByte(',') catch return error.ExpressionLimit;
            compiler.expression(clause.expression) catch |err| return normalize(err);
            if (clause.direction == .desc) compiler.writer.writeAll(" DESC") catch return error.ExpressionLimit;
            if (clause.nulls) |nulls|
                compiler.writer.writeAll(if (nulls == .first) " NULLS FIRST" else " NULLS LAST") catch return error.ExpressionLimit;
        }
        return .{
            .where = predicate,
            .order_by = if (order.len != 0) try ws.allocator.dupe(u8, compiler.writer.buffered()) else null,
            .parameters = try compiler.parameters.toOwnedSlice(ws.allocator),
            .limit = if (limit == 0) null else limit,
            .semantic_key = key,
        };
    }

    fn identity(ws: *Workspace, demand: Demand) Error!Digest {
        var hash = Hash.init("electric-demand");
        hash.integer(@intFromBool(demand.where != null));
        if (demand.where) |filter| hash.digest(try ws.expression(filter, .exact, 0));
        hash.integer(demand.order_by.len);
        for (demand.order_by) |clause| {
            if (clause.string_sort != .lexical) return error.UnsupportedCollation;
            hash.digest(try ws.expression(clause.expression, .comparison, 0));
            hash.integer(@backingInt(clause.direction));
            hash.integer(if (clause.nulls) |nulls| @as(u64, @backingInt(nulls)) + 1 else 0);
        }
        hash.integer(if (demand.limit) |limit| @as(u64, limit) + 1 else 0);
        hash.integer(demand.offset orelse 0);
        hash.integer(@intFromBool(demand.cursor != null));
        if (demand.cursor) |cursor| {
            hash.digest(try ws.expression(cursor.where_from, .exact, 0));
            hash.digest(try ws.expression(cursor.where_current, .exact, 0));
            hash.integer(@intFromBool(cursor.last_key != null));
            if (cursor.last_key) |key| hash.digest(try ws.literalHash(switch (key) {
                .string => |value| .{ .string = value },
                .number => |value| .{ .number = value },
            }, .exact, 0));
        }
        return hash.finish();
    }

    fn expression(ws: *Workspace, expr: *const Expr, mode: ValueMode, depth: usize) Error!Digest {
        try ws.visit(depth);
        return switch (expr.*) {
            .val => |value| labeled("val", try ws.literalHash(value, mode, depth + 1)),
            .ref => |path| ref: {
                const mapped = try ws.column(path);
                var hash = Hash.init("ref");
                hash.text(path[0]);
                hash.text(mapped);
                break :ref hash.finish();
            },
            .func => |fun| ws.functionHash(try Operator.from(fun.name), fun.args, depth),
        };
    }

    fn functionHash(ws: *Workspace, operator: Operator, args: []const *const Expr, depth: usize) Error!Digest {
        try operator.arity(args.len);
        if (args.len > ws.nodes) return error.ExpressionLimit;
        if (operator.compares()) {
            for (args) |arg| if (nil(arg)) return error.NullComparison;
        }
        if (operator == .in and args[0].* == .val and args[0].val == .array) return error.InvalidMembership;

        var hashes: std.ArrayList(Digest) = .empty;
        defer hashes.deinit(ws.allocator);
        var op = operator;
        if (op.logical()) {
            for (args) |arg| try ws.collectLogic(&hashes, op, arg, depth + 1);
            sortSet(&hashes);
        } else if (op == .in and args[1].* == .val and args[1].val == .array) {
            try hashes.append(ws.allocator, try ws.expression(args[0], .comparison, depth + 1));
            try ws.visit(depth + 1);
            const items = args[1].val.array;
            if (items.len > ws.nodes) return error.ExpressionLimit;
            var members: std.ArrayList(Digest) = .empty;
            defer members.deinit(ws.allocator);
            for (items) |value| try members.append(ws.allocator, try ws.literalHash(value, .comparison, depth + 2));
            sortSet(&members);
            try hashes.append(ws.allocator, sequence("membership", members.items));
        } else {
            const mode: ValueMode = if (op == .eq or op.relational()) .comparison else .exact;
            for (args) |arg| try hashes.append(ws.allocator, try ws.expression(arg, mode, depth + 1));
            if (op == .eq or op.relational()) {
                if (digestLess({}, hashes.items[1], hashes.items[0])) {
                    std.mem.swap(Digest, &hashes.items[0], &hashes.items[1]);
                    op = op.invert();
                }
            }
        }
        return sequence(@tagName(op), hashes.items);
    }

    fn collectLogic(ws: *Workspace, out: *std.ArrayList(Digest), op: Operator, expr: *const Expr, depth: usize) Error!void {
        if (expr.* == .func and http.equal(expr.func.name, @tagName(op))) {
            try ws.visit(depth);
            try op.arity(expr.func.args.len);
            if (expr.func.args.len > ws.nodes) return error.ExpressionLimit;
            for (expr.func.args) |arg| try ws.collectLogic(out, op, arg, depth + 1);
        } else try out.append(ws.allocator, try ws.expression(expr, .exact, depth));
    }

    fn literalHash(ws: *Workspace, value: Literal, mode: ValueMode, depth: usize) Error!Digest {
        try ws.visit(depth);
        if (mode == .comparison and value == .date) {
            try validDate(value.date);
            return numberHash(@floatFromInt(value.date), .comparison);
        }
        var hash = Hash.init(@tagName(value));
        switch (value) {
            .undefined, .null => {},
            .boolean => |boolean| hash.integer(@intFromBool(boolean)),
            .number => |number| return numberHash(number, mode),
            .date => |date| {
                try validDate(date);
                hash.integer(@bitCast(date));
            },
            .string => |text| {
                try ws.spend(text.len);
                if (text.len > max_bytes or !std.unicode.utf8ValidateSlice(text) or std.mem.indexOfScalar(u8, text, 0) != null)
                    return error.UnserializableLiteral;
                hash.text(text);
            },
            .bigint => |text| {
                try ws.spend(text.len);
                const normalized = try integerText(text);
                hash.integer(@intFromBool(normalized.negative));
                hash.text(normalized.digits);
            },
            .array => |items| {
                if (items.len > ws.nodes) return error.ExpressionLimit;
                hash.integer(items.len);
                for (items) |item| hash.digest(try ws.literalHash(item, .exact, depth + 1));
            },
        }
        return hash.finish();
    }

    fn visit(ws: *Workspace, depth: usize) Error!void {
        if (depth > max_depth or ws.nodes == 0) return error.ExpressionLimit;
        ws.nodes -= 1;
    }

    fn spend(ws: *Workspace, bytes: usize) Error!void {
        if (bytes > ws.bytes) return error.ExpressionLimit;
        ws.bytes -= bytes;
    }
};

const ValueMode = enum { exact, comparison };
const Hash = struct {
    state: Sha,

    fn init(domain: Text) Hash {
        var hash: Hash = .{ .state = Sha.init(.{}) };
        hash.text(domain);
        return hash;
    }

    fn integer(hash: *Hash, value: u64) void {
        var bytes: [8]u8 = undefined;
        std.mem.writeInt(u64, &bytes, value, .little);
        hash.state.update(&bytes);
    }

    fn text(hash: *Hash, value: Text) void {
        hash.integer(value.len);
        hash.state.update(value);
    }

    fn digest(hash: *Hash, value: Digest) void {
        hash.state.update(&value);
    }

    fn finish(hash: *Hash) Digest {
        return hash.state.finalResult();
    }
};

fn numberHash(value: f64, mode: ValueMode) Digest {
    var hash = Hash.init("number");
    const bits: u64 = if (std.math.isNan(value)) 0x7ff8000000000000 else if (mode == .comparison and value == 0) 0 else @bitCast(value);
    hash.integer(bits);
    return hash.finish();
}

fn labeled(label: Text, value: Digest) Digest {
    return sequence(label, &.{value});
}

fn sequence(label: Text, items: []const Digest) Digest {
    var hash = Hash.init(label);
    hash.integer(items.len);
    for (items) |item| hash.digest(item);
    return hash.finish();
}

fn identityFor(identity: Digest, part: u64) Digest {
    var hash = Hash.init("electric-demand-part");
    hash.digest(identity);
    hash.integer(part);
    return hash.finish();
}

fn digestLess(_: void, left: Digest, right: Digest) bool {
    return std.mem.order(u8, &left, &right) == .lt;
}

fn sortSet(values: *std.ArrayList(Digest)) void {
    std.mem.sort(Digest, values.items, {}, digestLess);
    var count: usize = 0;
    for (values.items) |digest| {
        if (count != 0 and std.mem.eql(u8, &values.items[count - 1], &digest)) continue;
        values.items[count] = digest;
        count += 1;
    }
    values.shrinkRetainingCapacity(count);
}

const Sql = struct {
    workspace: *Workspace,
    writer: Writer,
    parameters: std.ArrayList(subset.Param) = .empty,
    slot: u16 = 0,

    fn expression(sql: *Sql, expr: *const Expr) EmitError!void {
        switch (expr.*) {
            .val => |value| {
                if (sql.slot == max_slots) return error.ExpressionLimit;
                sql.slot += 1;
                if (value != .null and value != .undefined) {
                    const allocator = sql.workspace.allocator;
                    const binding = try serialize(allocator, value);
                    try sql.parameters.append(allocator, .{ .index = sql.slot, .value = .{ .string = binding } });
                }
                try sql.writer.print("${d}", .{sql.slot});
            },
            .ref => |path| {
                const column = try sql.workspace.column(path);
                try sql.writer.writeByte('"');
                for (column) |byte| {
                    if (byte == '"') try sql.writer.writeByte('"');
                    try sql.writer.writeByte(byte);
                }
                try sql.writer.writeByte('"');
            },
            .func => |func| try sql.call(try Operator.from(func.name), func.args),
        }
    }

    fn call(sql: *Sql, op: Operator, args: []const *const Expr) EmitError!void {
        if (op == .not and args[0].* == .func) {
            const inner = args[0].func;
            if ((try Operator.from(inner.name)).nullTest()) {
                try sql.operand(inner.args[0], inner.args[0].* == .func);
                try sql.writer.writeAll(" IS NOT NULL");
                return;
            }
        }
        if (op.relational()) {
            for (args, 0..) |arg, index| {
                if (arg.* != .val or arg.val != .boolean) continue;
                return sql.booleanComparison(op, arg.val.boolean, index, args[1 - index]);
            }
        }
        if (op.nullTest()) {
            try sql.child(op, args[0]);
            try sql.writer.writeAll(" IS NULL");
        } else if (op == .not) {
            try sql.writer.writeAll("NOT (");
            try sql.child(op, args[0]);
            try sql.writer.writeByte(')');
        } else if (op == .in) {
            try sql.membership(args);
        } else if (op.compares() or op.logical()) {
            for (args, 0..) |arg, index| {
                if (index != 0) try sql.writer.print(" {s} ", .{op.sql()});
                try sql.child(op, arg);
            }
        } else {
            try sql.writer.print("{s}(", .{op.sql()});
            for (args, 0..) |arg, index| {
                if (index != 0) try sql.writer.writeByte(',');
                try sql.child(op, arg);
            }
            try sql.writer.writeByte(')');
        }
    }

    fn operand(sql: *Sql, expr: *const Expr, parenthesize: bool) EmitError!void {
        if (parenthesize) try sql.writer.writeByte('(');
        try sql.expression(expr);
        if (parenthesize) try sql.writer.writeByte(')');
    }

    fn child(sql: *Sql, parent: Operator, expr: *const Expr) EmitError!void {
        const wrap = if (expr.* == .func) wrap: {
            const op = try Operator.from(expr.func.name);
            break :wrap op.logical() or (!parent.logical() and parent != .not and (op.compares() or op == .not or op.nullTest()));
        } else false;
        try sql.operand(expr, wrap);
    }

    fn booleanComparison(sql: *Sql, op: Operator, value: bool, index: usize, expr: *const Expr) EmitError!void {
        const start = sql.writer.end;
        try sql.operand(expr, true);
        const rendered = sql.writer.buffered()[start..];
        const less = (op == .lt or op == .lte) == (index == 1);
        const inclusive = op == .lte or op == .gte;
        if (inclusive and value == less) {
            try sql.writer.writeAll(" = ");
            try sql.writer.writeAll(rendered);
        } else if (!inclusive and value != less) {
            try sql.writer.writeAll(" <> ");
            try sql.writer.writeAll(rendered);
        } else try sql.writer.writeAll(if (less) " = FALSE" else " = TRUE");
    }

    fn membership(sql: *Sql, args: []const *const Expr) EmitError!void {
        const start = sql.writer.end;
        try sql.child(.in, args[0]);
        const left = sql.writer.buffered()[start..];
        try sql.writer.writeAll(" = ANY(");
        const array = sql.writer.end;
        try sql.child(.in, args[1]);
        const right = sql.writer.buffered()[array..];
        try sql.writer.writeByte(')');
        if (args[0].* == .val and args[1].* == .ref) {
            try sql.writer.print(" AND {s} @> ARRAY[{s}] AND {s} IS NOT NULL", .{ right, left, right });
        }
    }
};

fn nil(expr: *const Expr) bool {
    return expr.* == .val and (expr.val == .null or expr.val == .undefined);
}

fn normalize(err: EmitError) Error {
    return switch (err) {
        error.WriteFailed => error.ExpressionLimit,
        else => |specific| specific,
    };
}

fn validColumn(name: Text) bool {
    return name.len != 0 and name.len <= 1024 and http.validText(name);
}

fn validDate(millis: i64) Error!void {
    if (!calendar_common.validDate(millis)) return error.UnserializableLiteral;
}

const Decimal = struct { digits: Text, negative: bool };

fn integerText(value: Text) Error!Decimal {
    if (value.len == 0 or value.len > max_bytes) return error.UnserializableLiteral;
    const negative = value[0] == '-';
    const text = if (negative) value[1..] else value;
    if (text.len == 0) return error.UnserializableLiteral;
    for (text) |byte| if (!std.ascii.isDigit(byte)) return error.UnserializableLiteral;
    const digits = std.mem.trimStart(u8, text, "0");
    return if (digits.len == 0) .{ .digits = "0", .negative = false } else .{ .digits = digits, .negative = negative };
}

fn serialize(allocator: Allocator, value: Literal) Error!Text {
    var bytes: [max_bytes]u8 = undefined;
    defer std.crypto.secureZero(u8, &bytes);
    var writer: Writer = .fixed(&bytes);
    raw(allocator, &writer, value, false) catch |err| return normalize(err);
    return allocator.dupe(u8, writer.buffered());
}

fn raw(allocator: Allocator, out: *Writer, value: Literal, array_element: bool) EmitError!void {
    switch (value) {
        .null, .undefined => if (array_element) try out.writeAll("NULL"),
        .boolean => |boolean| try out.writeAll(if (boolean) "true" else "false"),
        .number => |number| {
            if (std.math.isNan(number)) return out.writeAll("NaN");
            if (std.math.isInf(number)) return out.writeAll(if (std.math.signbit(number)) "-Infinity" else "Infinity");
            canonical.writeNumber(out, number) catch |err| return switch (err) {
                error.WriteFailed => error.WriteFailed,
                else => error.UnserializableLiteral,
            };
        },
        .string => |text| {
            if (!array_element) return out.writeAll(text);
            try out.writeByte('"');
            for (text) |byte| {
                if (byte == '"' or byte == '\\') try out.writeByte('\\');
                try out.writeByte(byte);
            }
            try out.writeByte('"');
        },
        .bigint => |text| {
            const normalized = try integerText(text);
            if (normalized.negative) try out.writeByte('-');
            try out.writeAll(normalized.digits);
        },
        .date => |millis| {
            const iso = calendar.iso(allocator, millis) catch |err|
                return if (err == error.OutOfMemory) error.OutOfMemory else error.UnserializableLiteral;
            defer allocator.free(iso);
            try out.writeAll(iso);
        },
        .array => |items| {
            try out.writeByte('{');
            for (items, 0..) |item, index| {
                if (index != 0) try out.writeByte(',');
                try raw(allocator, out, item, true);
            }
            try out.writeByte('}');
        },
    }
}
