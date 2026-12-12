const std = @import("std");
const canonical = @import("../canonical.zig");
const metadata = @import("module_metadata.zig");

const allocator = std.testing.allocator;
const io = std.testing.io;

test "static module metadata projects literal tags, visibility, narrowed tier and source budget" {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const source =
        \\"use sandbox";
        \\export default Flow.make("Run", {
        \\  name: computedName, description: "Safe fixture", prompt: async () => "hi",
        \\  model: ["primary", "backup"], modelInvocable: false, disableModelInvocation: false,
        \\  input: customInput, output: customOutput,
        \\  capabilities: ["fs:read:docs", "fs:write:out/report.txt"],
        \\  effects: Effects.make({ reads: ["docs/**"], writes: ["out/**"], tier: "sealed", onConflict: "fail" }),
        \\  budget: { tokens: "0x10", milliseconds: 8e+1, usd: .25, onExceeded: "park" },
        \\});
    ;
    const found = try metadata.read(arena.allocator(), io, source, .{});
    try std.testing.expectEqualStrings("Safe fixture", found.description.?);
    try std.testing.expectEqualStrings("Run", found.tag.?);
    try std.testing.expect(found.declares_name and found.declared_name == null);
    try std.testing.expect(found.prompt and found.has_input and found.has_output and !found.model_invocable);
    try std.testing.expect(found.placement.? == .sandbox);
    try std.testing.expect(found.effects.tier == .compensable);
    try std.testing.expect(found.effects.onConflict == .fail);
    try std.testing.expectEqualStrings("out/**", found.effects.writes[0]);
    try std.testing.expectEqualStrings("backup", found.model.?.array.items[1].string);
    try std.testing.expectEqual(@as(u64, 16), found.budget.declared.tokens.?);
    try std.testing.expectEqual(@as(u64, 80), found.budget.declared.milliseconds.?);
    try std.testing.expectEqual(@as(f64, 0.25), found.budget.declared.usd.?);
    try std.testing.expectEqual(@as(usize, 1), found.issues.len);
    try std.testing.expect(found.issues[0].code == .under_classified_tier);
    try found.checkAdmission();
}

test "static module metadata reports ambiguous authority before any execution admission" {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const unverified = try metadata.read(a, io,
        \\export default Flow.make("X", { description: "Fixture", flows: delegated, capabilities: ["fs:read:item", "fs:read:item"], effects: {
        \\reads: measuredReads, writes: ["out/**"], mode: modeExpression, onConflict: "fail"
        \\} });
    , .{});
    try std.testing.expectEqual(@as(usize, 1), unverified.capabilities.len);
    try std.testing.expectEqualStrings("fs:read:item", unverified.capabilities[0]);
    try std.testing.expectEqualStrings("**", unverified.effects.reads[0]);
    try std.testing.expectEqualStrings("**", unverified.effects.writes[0]);
    try std.testing.expect(unverified.effects.mode == .expected and unverified.effects.tier == .irreversible and unverified.effects.onConflict == .fail);
    try std.testing.expectError(error.UnverifiedModuleAuthority, unverified.checkAdmission());

    const spread = try metadata.read(a, io, "export default Flow.make({ description: 'Fixture', ...unmeasured, capabilities: ['read'], prompt: body })", .{});
    try std.testing.expectEqualStrings("*", spread.capabilities[0]);
    try std.testing.expect(spread.has_input and spread.has_output and !spread.prompt);
    try std.testing.expect(spread.issues[0].code == .ambiguous_member);
    try std.testing.expectError(error.UnverifiedModuleAuthority, spread.checkAdmission());

    const declared = try metadata.read(a, io, "export default ({ description: 'Fixture', capabilities: [], typo: true, modelInvocable: hostChoice })", .{});
    try std.testing.expect(declared.authority_verified);
    try std.testing.expect(declared.unchecked_runtime_metadata);
    try std.testing.expect(declared.issues[0].code == .invalid_model_visibility);
    try std.testing.expect(declared.issues[1].code == .undeclared_record_key);
    try std.testing.expectError(error.UncheckedRuntimeMetadata, declared.checkAdmission());
}

test "static module metadata refuses every unsupported declared budget without erasing absence" {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const prefix = "export default Flow.make(\"task\", { description: 'Fixture', budget: ";
    const expressions = [_][]const u8{
        "estimate()",                 "{ tokens: 1 + 1 }",                 "{ milliseconds: 9007199254740992 }", "{ usd: 0 }",
        "{ ...defaults, tokens: 7 }", "{ token: 4 }",                      "{ tokens: 4, unknown: 9 }",          "{ onExceeded: 'park' }",
        "{ usd: 'Infinity' }",        "{ tokens: 5, onExceeded: policy }",
    };
    for (expressions) |expression| {
        const source = try std.mem.concat(a, u8, &.{ prefix, expression, " })" });
        const found = try metadata.read(a, io, source, .{});
        try std.testing.expect(found.budget == .refused);
        try std.testing.expectError(error.InvalidBudget, found.checkAdmission());
    }
    const absent = try metadata.read(a, io, "export default { description: 'Fixture' }", .{});
    try std.testing.expect(absent.budget == .absent);
    try absent.checkAdmission();
    const deadline = try metadata.read(a, io, "export default { description: 'Fixture', deadline: '2 hours' }", .{});
    try std.testing.expectError(error.UncheckedRuntimeMetadata, deadline.checkAdmission());
    const hexadecimal = try metadata.read(a, io, "export default { description: 'Fixture', budget: { tokens: 0x10 } }", .{});
    try std.testing.expectEqual(@as(u64, 16), hexadecimal.budget.declared.tokens.?);
}

test "static module metadata emits pinned Effect 4.1.1 schemaIdentity documents" {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const source =
        \\import { Effect, Schema as S } from "effect";
        \\export default Flow.make('Task', { description: 'Fixture', payload: {
        \\  kind: S.Literals(["one", "two"]), value: S.optional(S.String),
        \\  precision: S.Literals([1, false, "test"]),
        \\  children: S.Array(S.Struct({ name: S.String, nil: S.Null })),
        \\  flag: S.Boolean, amount: S.Number,
        \\}, success: S.String });
    ;
    const expected =
        \\{"dialect":"draft-2020-12","schema":{"type":"object","properties":{"kind":{"type":"string","enum":["one","two"]},"value":{"anyOf":[{"type":"string"},{"type":"null"}]},"precision":{"anyOf":[{"type":"number","enum":[1]},{"type":"boolean","enum":[false]},{"type":"string","enum":["test"]}]},"children":{"type":"array","items":{"type":"object","properties":{"name":{"type":"string"},"nil":{"type":"null"}},"required":["name","nil"],"additionalProperties":true}},"flag":{"type":"boolean"},"amount":{"anyOf":[{"type":"number"},{"type":"string","enum":["Infinity","-Infinity","NaN"]}]}},"required":["kind","precision","children","flag","amount"],"additionalProperties":true},"definitions":{}}
    ;
    const found = try metadata.read(a, io, source, .{});
    try std.testing.expectEqual(@as(usize, 0), found.issues.len);
    try std.testing.expect(found.has_input and found.has_output);
    const pinned = try std.json.parseFromSliceLeaky(std.json.Value, a, expected, .{});
    try std.testing.expectEqualStrings(try canonical.serialize(a, pinned), try canonical.serialize(a, found.input_document.?));
    const empty = try metadata.read(a, io, "export default Flow.make('X', { description: 'Fixture', payload: {} })", .{});
    const blank =
        \\{"dialect":"draft-2020-12","schema":{"not":{"type":"null"}},"definitions":{}}
    ;
    try std.testing.expectEqualStrings(blank, try std.json.Stringify.valueAlloc(a, empty.input_document.?, .{}));
}

test "static module metadata retains schema locators on spoofing, shadowing, unsupported calls and depth" {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const examples = [_][]const u8{
        "import * as S from './fake.ts'; export default Flow.make({ description: 'Fixture', payload: { a: S.String } })",
        "import * as S from 'effect/Schema'; S.String = fake; export default Flow.make({ description: 'Fixture', payload: { a: S.String } })",
        "import * as S from 'effect/Schema'; const shadow = (S) => 1; export default Flow.make({ description: 'Fixture', payload: { a: S.String } })",
        "import * as S from 'effect/Schema'; const alias = S; export default Flow.make({ description: 'Fixture', payload: { a: S.String } })",
        "import * as S from 'effect/Schema'; export default Flow.make({ description: 'Fixture', payload: S.Struct({ a: S.BigInt }) })",
        "import * as S from 'effect/Schema'; export default Flow.make({ description: 'Fixture', payload: S.Struct({ a: S.Array(S.Array(S.String)) }) })",
        "import * as S from 'effect/Schema'; export default Flow.make({ description: 'Fixture', payload: { ['dynamic']: S.String } })",
    };
    for (examples) |source| {
        const found = try metadata.read(a, io, source, .{ .schema_depth = 2 });
        try std.testing.expect(found.has_input and found.input_document == null);
        try std.testing.expectEqual(@as(usize, 1), found.issues.len);
        try std.testing.expect(found.issues[0].code == .unreadable_payload);
    }
    const projected = try metadata.read(a, io, "import * as S from 'effect/Schema'; export default Flow.make({ description: 'Fixture', payload: S.Struct({ '10': S.String, '2': S.Null, a: S.Boolean }) })", .{});
    const required = projected.input_document.?.object.get("schema").?.object.get("required").?.array.items;
    try std.testing.expectEqualStrings("2", required[0].string);
    try std.testing.expectEqualStrings("10", required[1].string);
}

test "static module metadata bounds hostile input and keeps missing declaration typed" {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const missing = try metadata.read(a, io, "const decoy = 'export default Flow.make({description:\"fixture\"})';", .{});
    try std.testing.expect(missing.issues[0].code == .missing_declaration);
    try std.testing.expectError(error.MissingDescription, missing.checkAdmission());
    const unclosed = try metadata.read(a, io, "export default Flow.make({ description: 'begun' ", .{});
    try std.testing.expectError(error.MissingDescription, unclosed.checkAdmission());
    try std.testing.expectError(error.MetadataLimit, metadata.read(a, io, "export default { description: 'fixture' }", .{ .bytes = 5 }));
    try std.testing.expectError(error.ScannerLimit, metadata.read(a, io, "export default { description: 'fixture' }", .{ .tokens = 2 }));
}

test "static module metadata withholds approval for an unknown effect key or runtime model expression" {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const unknown_effects = try metadata.read(arena.allocator(), io, "export default { description: 'Fixture', effects: { read: ['docs/**'], onConflict: 'fail' } }", .{});
    try std.testing.expect(unknown_effects.issues[0].code == .unknown_effect_member);
    try std.testing.expectEqualStrings("**", unknown_effects.effects.reads[0]);
    try std.testing.expect(unknown_effects.effects.onConflict == .fail);
    try std.testing.expectError(error.UnverifiedModuleAuthority, unknown_effects.checkAdmission());
    const unreadable_model = try metadata.read(arena.allocator(), io, "export default { description: 'Fixture', model: selectSeat() }", .{});
    try std.testing.expect(unreadable_model.model == null);
    try std.testing.expectError(error.UncheckedRuntimeMetadata, unreadable_model.checkAdmission());
}
