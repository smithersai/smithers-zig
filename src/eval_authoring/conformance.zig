//! Synthetic admission and scoring fixtures. No model, process or network calls.
const std = @import("std");
const evals = @import("../evals.zig");
const grading = @import("grading.zig");
const sensitive = @import("sensitive.zig");
const validator = @import("validator.zig");
const workspace = @import("workspace.zig");

const good = "{\"messages\":[{\"role\":\"system\",\"content\":\"Use the fixture.\"},{\"role\":\"user\",\"content\":\"Build a flow.\"},{\"role\":\"assistant\",\"content\":\"export {};\"}]}";

const ImportFixture = struct {
    calls: usize = 0,
    fail: bool = false,
    findings: []const validator.ImportProblem = &.{},

    fn service(fixture: *ImportFixture) validator.ImportCheck {
        return .{ .context = fixture, .check = check };
    }

    fn check(ctx: ?*anyopaque, _: std.mem.Allocator, _: std.Io, _: []const u8, _: usize) validator.ImportError![]const validator.ImportProblem {
        const fixture: *@This() = @ptrCast(@alignCast(ctx.?));
        fixture.calls += 1;
        if (fixture.fail) return error.ScannerUnavailable;
        return fixture.findings;
    }
};

test "dataset admission accepts OpenAI chat rows and ignores blank lines" {
    const allocator = std.testing.allocator;
    var fixture: ImportFixture = .{};
    var report = try validator.validateDataset(allocator, std.testing.io, fixture.service(), "\xef\xbb\xbf\r\n" ++ good ++ "\r\n\u{a0}\n" ++ good ++ "\n", .{});
    defer report.deinit();
    try std.testing.expect(report.isValid());
    try std.testing.expectEqual(@as(usize, 2), report.rows);
    try std.testing.expectEqual(@as(usize, 2), fixture.calls);
    try std.testing.expectEqual(@as(usize, 0), report.findings.len);
}

test "dataset admission localizes malformed rows and excludes raw keys, roles and content" {
    const allocator = std.testing.allocator;
    const input =
        "null\n\n{\"hidden-fixture\":true,\"messages\":[null,{\"role\":\"uncatalogued-role\",\"content\":42,\"unwanted-key\":7}]}\n" ++
        "{\"messages\":[],\"messages\":[] }\n{";
    var fixture: ImportFixture = .{};
    var report = try validator.validateDataset(allocator, std.testing.io, fixture.service(), input, .{});
    defer report.deinit();
    try std.testing.expectEqual(validator.Verdict.rejected, report.verdict);
    try std.testing.expectEqual(@as(usize, 4), report.rows);
    try std.testing.expectEqualDeep(&[_]validator.Finding{
        .{ .code = .row_not_object, .row = 1 },
        .{ .code = .extra_row_keys, .row = 2, .count = 1 },
        .{ .code = .message_not_object, .row = 2, .message = 1 },
        .{ .code = .extra_message_keys, .row = 2, .message = 2, .count = 1 },
        .{ .code = .invalid_role, .row = 2, .message = 2 },
        .{ .code = .invalid_content, .row = 2, .message = 2 },
        .{ .code = .final_assistant_required, .row = 2 },
        .{ .code = .user_required, .row = 2 },
        .{ .code = .invalid_json, .row = 3 },
        .{ .code = .invalid_json, .row = 4 },
    }, report.findings);
    const json = try std.json.Stringify.valueAlloc(allocator, report, .{});
    defer allocator.free(json);
    for ([_][]const u8{ "hidden-fixture", "uncatalogued-role", "unwanted-key", "allocator" }) |forbidden| {
        try std.testing.expect(std.mem.find(u8, json, forbidden) == null);
    }
}

test "sensitive synthetic credential and host shapes are detected by category only" {
    const paths = [_][]const u8{ "/" ++ "Users" ++ "/fixture/x", "/" ++ "home" ++ "/fixture/x", "C:\\" ++ "Users" ++ "\\fixture\\x", "cd \u{a0}~fixture/d", "~/d" };
    for (paths) |path| try std.testing.expect(sensitive.detect(path).contains(.absolute_host_path));
    const markers = [_]struct { code: sensitive.Kind, text: []const u8 }{
        .{ .code = .fireworks_api_key, .text = "fw_" ++ "0123456789abcdef" },
        .{ .code = .openai_style_api_key, .text = "sk-" ++ "0123456789ab_-cd" },
        .{ .code = .github_token, .text = "ghp_" ++ "0123456789abcdefghijkl" },
        .{ .code = .github_token, .text = "github_pat_" ++ "0123456789_abcdefghijk" },
        .{ .code = .aws_access_key, .text = "AKIA" ++ "ABCDEFGHIJKLMNOP" },
        .{ .code = .slack_token, .text = "xoxb-" ++ "012345-abcdefghijklmnopqrstuvwxyz" },
        .{ .code = .private_key, .text = "-----BEGIN " ++ "OPENSSH PRIVATE KEY-----" },
        .{ .code = .json_web_token, .text = "eyJ" ++ "12345678." ++ "eyJ" ++ "abcdefgh." ++ "z" },
    };
    for (markers) |one| try std.testing.expect(sensitive.detect(one.text).contains(one.code));
    for ([_][]const u8{ "prefixfw_0123456789abcdef", "sk-short", "AKIAABCDEFGHIJKLMNOP9", "eyJabc.eyJabcd.fake", "examples/flow.jsx", "x~user/examples", "npm:@scope/package" }) |safe| {
        try std.testing.expectEqual(@as(usize, 0), sensitive.detect(safe).count());
    }

    const allocator = std.testing.allocator;
    const secret = markers[0].text;
    const row = try std.json.Stringify.valueAlloc(allocator, .{ .messages = .{
        .{ .role = "user", .content = "Definitely a synthetic fixture" },
        .{ .role = "assistant", .content = secret },
    } }, .{});
    defer allocator.free(row);
    var fixture: ImportFixture = .{};
    var report = try validator.validateDataset(allocator, std.testing.io, fixture.service(), row, .{});
    defer report.deinit();
    try std.testing.expectEqual(@as(usize, 0), fixture.calls);
    try std.testing.expectEqualDeep(&[_]validator.Finding{.{ .code = .sensitive_content, .row = 1, .message = 2, .category = .fireworks_api_key }}, report.findings);
    const encoded = try std.json.Stringify.valueAlloc(allocator, report, .{});
    defer allocator.free(encoded);
    try std.testing.expect(std.mem.find(u8, encoded, secret) == null);
}

test "bounds preserve refusal when findings are omitted and unavailable imports stay ungraded" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture: ImportFixture = .{};
    var capped = try validator.validateDataset(allocator, io, fixture.service(), good, .{ .messages_per_row = 2, .findings = 0 });
    defer capped.deinit();
    try std.testing.expectEqual(validator.Verdict.rejected, capped.verdict);
    try std.testing.expectEqual(@as(usize, 0), capped.findings.len);
    try std.testing.expectEqual(@as(usize, 1), capped.omitted);
    try std.testing.expectEqual(@as(usize, 0), fixture.calls);

    var over_rows = try validator.validateDataset(allocator, io, fixture.service(), good ++ "\n" ++ good, .{ .rows = 1 });
    defer over_rows.deinit();
    try std.testing.expectEqualDeep(validator.Finding{ .code = .too_many_rows, .row = 2 }, over_rows.findings[0]);
    try std.testing.expectEqual(@as(usize, 1), over_rows.rows);

    fixture.fail = true;
    var refused = try grading.grade(allocator, io, .standard, fixture.service(), .{
        .name = "offline scanner outage",
        .input = .{ .string = good },
        .expected = .{ .bool = false },
    }, .{});
    defer refused.deinit();
    try std.testing.expectEqual(validator.Verdict.unavailable, refused.report.verdict);
    try std.testing.expect(refused.score == null);
    try std.testing.expectEqualDeep(validator.Finding{ .code = .import_check_unavailable, .row = 1, .message = 3 }, refused.report.findings[0]);
}

test "native eval cases score the admission verdict without including fixture text" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture: ImportFixture = .{};
    var suite = try evals.Suites.make(allocator, .{ .name = "offline-authoring", .concurrency = 1, .cases = &.{
        .{ .name = "clean row", .input = .{ .string = good }, .expected = .{ .bool = true } },
        .{ .name = "invalid JSON", .input = .{ .string = "{" }, .expected = .{ .bool = false } },
        .{ .name = "wrong baseline", .input = .{ .string = good }, .expected = .{ .bool = false } },
    } });
    defer suite.deinit();
    try std.testing.expect(suite.result == .ok);
    for (suite.result.ok.cases, [_]f64{ 1, 1, 0 }) |case, expected| {
        var graded = try grading.grade(allocator, io, .standard, fixture.service(), case, .{});
        defer graded.deinit();
        try std.testing.expectEqual(@as(?f64, expected), graded.score);
    }
}

const WorkspaceFixture = struct {
    exports: std.json.Value,
    literals: []const workspace.Specifier = &.{},
    did_scan: bool = false,

    fn catalog(fixture: *WorkspaceFixture) workspace.Catalog {
        return .{ .context = fixture, .lookup = lookup, .is_file = isFile, .legacy = legacy };
    }

    fn scanner(fixture: *WorkspaceFixture) workspace.Scanner {
        return .{ .context = fixture, .scan = scan };
    }

    fn lookup(ctx: ?*anyopaque, _: std.mem.Allocator, _: std.Io, name: []const u8) validator.ImportError!?workspace.Package {
        const fixture: *@This() = @ptrCast(@alignCast(ctx.?));
        if (equal(name, "@smthrs/mapped")) return .{ .exports = fixture.exports };
        if (equal(name, "@smthrs/legacy")) return .{};
        return null;
    }

    fn isFile(_: ?*anyopaque, _: std.Io, name: []const u8, path: []const u8) validator.ImportError!bool {
        if (!equal(name, "@smthrs/mapped")) return false;
        for ([_][]const u8{ "src/main.ts", "src/main.cjs", "src/$&.ts", "src/private/index.ts" }) |file| {
            if (equal(file, path)) return true;
        }
        return false;
    }

    fn legacy(_: ?*anyopaque, _: std.Io, name: []const u8, path: ?[]const u8) validator.ImportError!bool {
        return equal(name, "@smthrs/legacy") and (path == null or equal(path.?, "existing.js"));
    }

    fn scan(ctx: ?*anyopaque, _: std.mem.Allocator, _: std.Io, source: []const u8, maximum: usize) validator.ImportError![]const workspace.Specifier {
        const fixture: *@This() = @ptrCast(@alignCast(ctx.?));
        fixture.did_scan = true;
        if (!equal(source, "export {};")) return error.ScannerUnavailable;
        if (fixture.literals.len > maximum) return error.ImportLimit;
        return fixture.literals;
    }
};

const exports_fixture =
    \\{
    \\  ".":{"browser":"./missing.ts","node":{"require":"./src/main.cjs","import":"./src/main.ts"}},
    \\  "./typed":{"types":"./src/main.ts","default":"./missing.ts"},
    \\  "./condition-order":{"default":null,"import":"./src/main.ts"},
    \\  "./blocked":null,
    \\  "./bad-target":"./../outside.ts",
    \\  "./nested-unset":{"node":{"browser":"./missing.ts"},"default":"./src/main.ts"},
    \\  "./fallback":["../outside.ts",null,"./src/main.ts"],
    \\  "./blocked-array":["./missing.ts","./src/main.ts"],
    \\  "./*":"./src/*.ts",
    \\  "./private/*":null,
    \\  "./file/*.js":"./src/*.ts",
    \\  "./file/*":null
    \\}
;

test "workspace export resolution preserves exact blocks, pattern specificity and condition order" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, exports_fixture, .{});
    defer parsed.deinit();
    var fixture: WorkspaceFixture = .{ .exports = parsed.value };
    const catalog = fixture.catalog();
    for ([_]workspace.Specifier{
        .{ .text = "@smthrs/mapped" },
        .{ .text = "@smthrs/mapped", .require = true },
        .{ .text = "@smthrs/mapped/typed", .type_only = true },
        .{ .text = "@smthrs/mapped/$&" },
        .{ .text = "@smthrs/mapped/file/main.js" },
        .{ .text = "@smthrs/mapped/nested-unset" },
        .{ .text = "@smthrs/mapped/fallback" },
        .{ .text = "@smthrs/legacy" },
        .{ .text = "@smthrs/legacy/existing.js" },
        .{ .text = "third-party" },
    }) |specifier| try std.testing.expect((try workspace.resolve(allocator, io, catalog, specifier, .{})) == null);
    for ([_][]const u8{ "typed", "blocked", "private/index", "condition-order", "bad-target", "blocked-array", "file/missing.js", "../made-up", "file/%2f" }) |path| {
        const specifier = try std.fmt.allocPrint(allocator, "@smthrs/mapped/{s}", .{path});
        defer allocator.free(specifier);
        try std.testing.expectEqual(@as(?validator.ImportProblem, .unpublished_path), try workspace.resolve(allocator, io, catalog, .{ .text = specifier }, .{}));
    }
    try std.testing.expectEqual(@as(?validator.ImportProblem, .missing_workspace_package), try workspace.resolve(allocator, io, catalog, .{ .text = "@smthrs/missing" }, .{}));
}

test "scanner and catalog integration suppresses import source while enforcing maximum scans" {
    const allocator = std.testing.allocator;
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, exports_fixture, .{});
    defer parsed.deinit();
    var fixture: WorkspaceFixture = .{ .exports = parsed.value, .literals = &.{
        .{ .text = "@smthrs/missing-fixture-package" },
        .{ .text = "@smthrs/mapped/typed", .type_only = true },
        .{ .text = "@smthrs/mapped/private/index" },
    } };
    var checker: workspace.Checker = .{ .scanner = fixture.scanner(), .catalog = fixture.catalog() };
    var refused = try validator.validateDataset(allocator, std.testing.io, checker.service(), good, .{});
    defer refused.deinit();
    try std.testing.expect(fixture.did_scan);
    try std.testing.expectEqualDeep(&[_]validator.Finding{
        .{ .code = .missing_workspace_package, .row = 1, .message = 3 },
        .{ .code = .unpublished_path, .row = 1, .message = 3 },
    }, refused.findings);
    const encoded = try std.json.Stringify.valueAlloc(allocator, refused, .{});
    defer allocator.free(encoded);
    try std.testing.expect(std.mem.find(u8, encoded, "@smthrs/") == null);
    var limited = try validator.validateDataset(allocator, std.testing.io, checker.service(), good, .{ .imports_per_message = 1 });
    defer limited.deinit();
    try std.testing.expectEqual(validator.Verdict.unavailable, limited.verdict);
    try std.testing.expectEqual(validator.Code.import_check_unavailable, limited.findings[0].code);
}

test "nested export maps exhaust their shared budget without falling through to approval" {
    const allocator = std.testing.allocator;
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator,
        \\{"node":{"browser":"./src/main.ts"},"default":"./src/main.ts"}
    , .{});
    defer parsed.deinit();
    var fixture: WorkspaceFixture = .{ .exports = parsed.value };
    const specifier: workspace.Specifier = .{ .text = "@smthrs/mapped" };
    try std.testing.expectError(error.ImportLimit, workspace.resolve(allocator, std.testing.io, fixture.catalog(), specifier, .{ .entries = 3 }));
    try std.testing.expectError(error.ImportLimit, workspace.resolve(allocator, std.testing.io, fixture.catalog(), specifier, .{ .depth = 1 }));
    try std.testing.expect((try workspace.resolve(allocator, std.testing.io, fixture.catalog(), specifier, .{})) == null);
}

fn equal(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}
