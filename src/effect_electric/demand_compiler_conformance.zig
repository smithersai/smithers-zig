//! Expected SQL and binds captured from the lock-selected TanStack 0.6.2 CJS compiler.
const std = @import("std");
const compiler = @import("demand_compiler.zig");
const subset = @import("subset_request.zig");

const gpa = std.testing.allocator;
const Expr = compiler.Expr;

test "Electric demand compiler matches pinned SQL rewrites and PostgreSQL bind positions" {
    const score: Expr = .{ .ref = &.{"score"} };
    const owner: Expr = .{ .ref = &.{"ownerName"} };
    const name: Expr = .{ .ref = &.{"title"} };
    const tags: Expr = .{ .ref = &.{"tags"} };
    const created_at: Expr = .{ .ref = &.{"createdAt"} };
    const true_: Expr = .{ .val = .{ .boolean = true } };
    const null_: Expr = .{ .val = .null };
    const undefined_: Expr = .{ .val = .undefined };
    const needle: Expr = .{ .val = .{ .string = "a\\b" } };
    const empty: Expr = .{ .val = .{ .string = "" } };
    const date: Expr = .{ .val = .{ .date = -1 } };
    const zero: Expr = .{ .val = .{ .number = -0.0 } };

    const greater = fun("gt", &.{ &score, &true_ });
    const greater_eq = fun("gte", &.{ &true_, &score });
    const disjunction = fun("or", &.{ &greater, &greater_eq });
    const lower = fun("lower", &.{&owner});
    const missing = fun("isNull", &.{&lower});
    const present = fun("not", &.{&missing});
    const matched = fun("in", &.{ &needle, &tags });
    const fallback = fun("coalesce", &.{ &null_, &undefined_, &name });
    const insensitive = fun("ilike", &.{ &fallback, &empty });
    const dated = fun("eq", &.{ &created_at, &date });
    const predicate = fun("and", &.{ &disjunction, &present, &matched, &insensitive, &dated });
    const owner_length = fun("length", &.{&owner});
    const plus = fun("add", &.{ &score, &zero });
    const cursor = fun("eq", &.{ &score, &zero });
    var compiled = try compiler.compile(gpa, .{
        .where = &predicate,
        .order_by = &.{
            .{ .expression = &owner_length, .direction = .desc, .nulls = .first },
            .{ .expression = &plus, .nulls = .last },
        },
        .limit = 9,
        .offset = 12,
        .cursor = .{ .where_current = &cursor, .where_from = &greater },
    }, .{ .columns = .{ .encode = mapColumn } });
    defer compiled.deinit();
    try std.testing.expectEqualStrings(
        "((\"score\") <> (\"score\") OR (\"score\") = (\"score\")) AND (LOWER(\"owner\"\"name\")) IS NOT NULL AND " ++
            "$1 = ANY(\"tags\") AND \"tags\" @> ARRAY[$1] AND \"tags\" IS NOT NULL AND " ++
            "COALESCE($2,$3,\"title\") ILIKE $4 AND \"created_at\" = $5",
        compiled.first.where.?,
    );
    try std.testing.expectEqualStrings("LENGTH(\"owner\"\"name\") DESC NULLS FIRST,+(\"score\",$6) NULLS LAST", compiled.first.order_by.?);
    try std.testing.expectEqualDeep(@as(?u32, 9), compiled.first.limit);
    try std.testing.expectEqualDeep(@as(?u32, null), compiled.first.offset);
    try std.testing.expect(compiled.following == null);
    try expectParams(compiled.first, &.{
        .{ 1, "a\\b" },
        .{ 4, "" },
        .{ 5, "1969-12-31T23:59:59.999Z" },
        .{ 6, "0" },
    });
}

test "Electric demand compiler preserves nested PG arrays and extended dates" {
    const title: Expr = .{ .ref = &.{"title"} };
    const items: Expr = .{ .val = .{ .array = &.{
        .{ .string = "a,b" },                      .{ .string = "quote\"" },          .{ .string = "slash\\path" }, .{ .string = "" },
        .{ .boolean = true },                      .{ .bigint = "9007199254740993" }, .null,                        .undefined,
        .{ .array = &.{.{ .string = "nested" }} },
    } } };
    const where = fun("in", &.{ &title, &items });
    var request = try compiler.compile(gpa, .{ .where = &where }, .{});
    defer request.deinit();
    try std.testing.expectEqualStrings("\"title\" = ANY($1)", request.first.where.?);
    try expectParams(request.first, &.{.{ 1, "{\"a,b\",\"quote\\\"\",\"slash\\\\path\",\"\",true,9007199254740993,NULL,NULL,{\"nested\"}}" }});

    const nan: Expr = .{ .val = .{ .number = std.math.nan(f64) } };
    const infinity: Expr = .{ .val = .{ .number = std.math.inf(f64) } };
    const negative_infinity: Expr = .{ .val = .{ .number = -std.math.inf(f64) } };
    const maximum: Expr = .{ .val = .{ .date = 8_640_000_000_000_000 } };
    const minimum: Expr = .{ .val = .{ .date = -8_640_000_000_000_000 } };
    const fmt = fun("concat", &.{ &nan, &infinity, &negative_infinity, &maximum, &minimum });
    var literals = try compiler.compile(gpa, .{ .where = &fmt }, .{});
    defer literals.deinit();
    try expectParams(literals.first, &.{
        .{ 1, "NaN" }, .{ 2, "Infinity" }, .{ 3, "-Infinity" }, .{ 4, "+275760-09-13T00:00:00.000Z" }, .{ 5, "-271821-04-20T00:00:00.000Z" },
    });
}

test "Electric demand compiler plans cursor ties before limited successors and retains semantic demand identity" {
    const owner: Expr = .{ .ref = &.{"ownerName"} };
    const score: Expr = .{ .ref = &.{"score"} };
    const fence: Expr = .{ .val = .{ .string = "fence" } };
    const two: Expr = .{ .val = .{ .number = 2 } };
    const base = fun("eq", &.{ &owner, &fence });
    const current = fun("eq", &.{ &score, &two });
    const next = fun("gt", &.{ &score, &two });
    const reversed = fun("lt", &.{ &two, &score });
    const request: compiler.Demand = .{
        .where = &base,
        .order_by = &.{.{ .expression = &score, .nulls = .last }},
        .limit = 3,
        .offset = 20,
        .cursor = .{ .where_current = &current, .where_from = &next, .last_key = .{ .string = "k" } },
    };
    var plan = try compiler.compile(gpa, request, .{ .mode = .on_demand, .columns = .{ .encode = mapColumn } });
    defer plan.deinit();
    const ties = plan.first;
    const successors = plan.following.?;
    try std.testing.expectEqualStrings("\"owner\"\"name\" = $1 AND \"score\" = $2", ties.where.?);
    try std.testing.expectEqualStrings("\"owner\"\"name\" = $1 AND \"score\" > $2", successors.where.?);
    try std.testing.expectEqualStrings("\"score\" NULLS LAST", ties.order_by.?);
    try std.testing.expectEqualStrings(ties.order_by.?, successors.order_by.?);
    try expectParams(ties, &.{ .{ 1, "fence" }, .{ 2, "2" } });
    try expectParams(successors, &.{ .{ 1, "fence" }, .{ 2, "2" } });
    try std.testing.expect(ties.limit == null and successors.limit == 3 and successors.offset == null);
    try std.testing.expect(!sameKey(ties, successors));

    var progressive = try compiler.compile(gpa, request, .{});
    defer progressive.deinit();
    try std.testing.expect(progressive.following == null and progressive.first.offset == null);
    try std.testing.expectEqualStrings("\"ownerName\" = $1", progressive.first.where.?);
    var changed = request;
    changed.cursor.?.where_from = &reversed;
    var equivalent = try compiler.compile(gpa, changed, .{});
    defer equivalent.deinit();
    try std.testing.expect(sameKey(progressive.first, equivalent.first));
    changed.offset = 21;
    var later = try compiler.compile(gpa, changed, .{});
    defer later.deinit();
    try std.testing.expect(!sameKey(progressive.first, later.first));
    try std.testing.expectEqualStrings(progressive.first.where.?, later.first.where.?);

    var empty = try compiler.compile(gpa, .{ .limit = 0, .offset = 5 }, .{});
    defer empty.deinit();
    try std.testing.expectEqualStrings("true = true", empty.first.where.?);
    try std.testing.expect(empty.first.parameters.len == 0 and empty.first.limit == null);
}

test "Electric demand compiler normalizes equivalent logical and membership predicates for coalescing" {
    const number: Expr = .{ .ref = &.{"number"} };
    const text: Expr = .{ .ref = &.{"text"} };
    const plus_zero: Expr = .{ .val = .{ .number = 0 } };
    const minus_zero: Expr = .{ .val = .{ .number = -0.0 } };
    const left_array: Expr = .{ .val = .{ .array = &.{ .{ .string = "a" }, .{ .string = "b" }, .{ .string = "a" } } } };
    const right_array: Expr = .{ .val = .{ .array = &.{ .{ .string = "b" }, .{ .string = "a" } } } };
    const a = fun("eq", &.{ &number, &plus_zero });
    const b = fun("eq", &.{ &minus_zero, &number });
    const first_list = fun("in", &.{ &text, &left_array });
    const second_list = fun("in", &.{ &text, &right_array });
    const one = fun("and", &.{ &a, &first_list });
    const nested = fun("and", &.{ &b, &second_list });
    const two = fun("and", &.{ &nested, &b });
    var first = try compiler.compile(gpa, .{ .where = &one }, .{});
    defer first.deinit();
    var second = try compiler.compile(gpa, .{ .where = &two, .offset = 0 }, .{});
    defer second.deinit();
    try std.testing.expect(!std.mem.eql(u8, first.first.where.?, second.first.where.?));
    try std.testing.expect(sameKey(first.first, second.first));
}

test "Electric demand compiler rejects malformed nodes and bounds cyclic and oversized input" {
    const column: Expr = .{ .ref = &.{"column"} };
    const nested: Expr = .{ .ref = &.{ "alias", "field" } };
    const null_: Expr = .{ .val = .null };
    const array: Expr = .{ .val = .{ .array = &.{.{ .string = "lhs" }} } };
    const null_comparison = fun("eq", &.{ &column, &null_ });
    const unknown = fun("madeUp", &.{&column});
    const invalid_membership = fun("in", &.{ &array, &column });
    const invalid_arity = fun("not", &.{ &column, &column });
    try std.testing.expectError(error.NestedProperty, compiler.compile(gpa, .{ .where = &nested }, .{}));
    try std.testing.expectError(error.NullComparison, compiler.compile(gpa, .{ .where = &null_comparison }, .{}));
    try std.testing.expectError(error.UnknownOperator, compiler.compile(gpa, .{ .where = &unknown }, .{}));
    try std.testing.expectError(error.InvalidMembership, compiler.compile(gpa, .{ .where = &invalid_membership }, .{}));
    try std.testing.expectError(error.MalformedExpression, compiler.compile(gpa, .{ .where = &invalid_arity }, .{}));
    try std.testing.expectError(error.UnsupportedCollation, compiler.compile(gpa, .{
        .order_by = &.{.{ .expression = &column, .string_sort = .locale }},
    }, .{}));
    var cyclic: Expr = undefined;
    cyclic = fun("and", &.{ &column, &cyclic });
    try std.testing.expectError(error.ExpressionLimit, compiler.compile(gpa, .{ .where = &cyclic }, .{}));
    const literal: Expr = .{ .val = .{ .string = "value" } };
    const slots: [129]*const Expr = @splat(&literal);
    const oversized = fun("concat", &slots);
    try std.testing.expectError(error.ExpressionLimit, compiler.compile(gpa, .{ .where = &oversized }, .{}));
    const invalid_date: Expr = .{ .val = .{ .date = 8_640_000_000_000_001 } };
    try std.testing.expectError(error.UnserializableLiteral, compiler.compile(gpa, .{ .where = &invalid_date }, .{}));
}

fn sameKey(left: subset.Demand, right: subset.Demand) bool {
    return std.mem.eql(u8, &left.semantic_key.?, &right.semantic_key.?);
}

fn fun(name: []const u8, args: []const *const Expr) Expr {
    return .{ .func = .{ .name = name, .args = args } };
}

fn mapColumn(_: ?*const anyopaque, _: std.mem.Allocator, name: []const u8) (std.mem.Allocator.Error || error{InvalidColumn})![]const u8 {
    if (std.mem.eql(u8, name, "ownerName")) return "owner\"name";
    if (std.mem.eql(u8, name, "createdAt")) return "created_at";
    return name;
}

fn expectParams(demand: subset.Demand, wanted: []const struct { u16, []const u8 }) !void {
    try std.testing.expectEqual(wanted.len, demand.parameters.len);
    for (wanted, demand.parameters) |pair, param| {
        try std.testing.expectEqual(pair[0], param.index);
        try std.testing.expect(param.value == .string);
        try std.testing.expectEqualStrings(pair[1], param.value.string);
    }
}
