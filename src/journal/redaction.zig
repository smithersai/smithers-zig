const std = @import("std");
const canonical = @import("../canonical.zig");
const model = @import("model.zig");
const tokens = @import("redaction_tokens.zig");
const arguments = @import("redaction_arguments.zig");
const values = @import("redaction_values.zig");

pub const placeholder = tokens.placeholder;
pub const RedactionMode = tokens.Mode;
pub const redactTokenSpans = tokens.rewrite;
const encoded_placeholder = "\"" ++ placeholder ++ "\"";
pub const max_depth = 256;

/// Redacts credential spans in text. A changed result belongs to the caller.
pub fn redactText(allocator: std.mem.Allocator, text: []const u8, budget: usize, mode: RedactionMode) tokens.Error!?[]const u8 {
    var owned: ?[]const u8 = null;
    errdefer if (owned) |current| allocator.free(current);
    for (0..8) |_| {
        var changed = false;
        inline for (.{ tokens.rewrite, values.rewrite, arguments.rewrite }, 0..) |run, index| {
            const input = owned orelse text;
            const result = if (index == 0)
                try run(allocator, input, budget, mode)
            else
                try run(allocator, input, budget, mode, isSensitiveKey);
            if (result) |next| {
                if (owned) |previous| allocator.free(previous);
                owned = next;
                changed = true;
            }
        }
        if (!changed) return owned;
    }
    if (placeholder.len > budget) return error.RedactionLimitExceeded;
    const fallback = try allocator.dupe(u8, placeholder);
    if (owned) |previous| allocator.free(previous);
    return fallback;
}

/// Reproduces structural credential redaction and serves as the injection port
/// for deployment-specific text rules. Returned values live in the call arena.
pub const Redactor = struct {
    context: ?*anyopaque,
    apply_fn: *const fn (?*anyopaque, std.mem.Allocator, std.json.Value, usize) model.JournalError!std.json.Value,

    pub const structural: Redactor = .{ .context = null, .apply_fn = applyStructural };
    pub const noop: Redactor = .{ .context = null, .apply_fn = applyNoop };

    pub fn apply(
        redactor: Redactor,
        arena: std.mem.Allocator,
        value: std.json.Value,
        budget: usize,
    ) model.JournalError!std.json.Value {
        return redactor.apply_fn(redactor.context, arena, value, budget);
    }
};

fn applyNoop(_: ?*anyopaque, _: std.mem.Allocator, value: std.json.Value, _: usize) model.JournalError!std.json.Value {
    return value;
}

pub const JsonStringLimits = struct {
    input_bytes: usize = model.default_max_entry_bytes,
    output_bytes: usize = model.default_max_entry_bytes,
    walk_budget: usize = model.default_max_entry_bytes,
};

const JsonStringError = std.mem.Allocator.Error || std.Io.Cancelable || error{RedactionLimitExceeded};

/// Redacts already-encoded display JSON. The caller owns the returned bytes.
/// Malformed documents within the input bound pass through byte for byte.
/// A failed redaction or unencodable value emits only the JSON marker.
pub fn redactJsonString(
    allocator: std.mem.Allocator,
    redactor: Redactor,
    json: []const u8,
    limits: JsonStringLimits,
) JsonStringError![]u8 {
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const parsed = canonical.parseLegacyDocument(arena, json, .{
        .max_bytes = limits.input_bytes,
        .max_depth = canonical.max_depth,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.CanonicalMalformed => return copyWithin(allocator, json, limits.output_bytes),
        error.CanonicalDocumentTooLarge => return error.RedactionLimitExceeded,
        error.CanonicalDuplicateMember => return copyWithin(allocator, encoded_placeholder, limits.output_bytes),
    };
    defer parsed.deinit();
    const safe = redactor.apply(arena, parsed.value, limits.walk_budget) catch |err| switch (err) {
        error.OutOfMemory, error.Canceled => |cause| return cause,
        else => return copyWithin(allocator, encoded_placeholder, limits.output_bytes),
    };
    return renderJson(allocator, safe, limits.output_bytes) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.WriteFailed => error.RedactionLimitExceeded,
        else => copyWithin(allocator, encoded_placeholder, limits.output_bytes),
    };
}

fn copyWithin(allocator: std.mem.Allocator, bytes: []const u8, limit: usize) JsonStringError![]u8 {
    if (bytes.len > limit) return error.RedactionLimitExceeded;
    return allocator.dupe(u8, bytes);
}

fn renderJson(allocator: std.mem.Allocator, value: std.json.Value, limit: usize) canonical.CanonicalError![]u8 {
    const options: canonical.Options = .{
        .lone_surrogates = .escape,
        .non_finite = .stringify_null,
        .object_order = .javascript_insertion,
    };
    var counter: Counter = .{ .remaining = limit };
    try canonical.writeWith(allocator, &counter.writer, value, options);
    const bytes = try allocator.alloc(u8, limit - counter.remaining);
    errdefer allocator.free(bytes);
    var output: std.Io.Writer = .fixed(bytes);
    try canonical.writeWith(allocator, &output, value, options);
    return bytes;
}

const Counter = struct {
    remaining: usize,
    writer: std.Io.Writer = .{ .buffer = &.{}, .vtable = &.{ .drain = drain } },

    fn drain(writer: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const counter: *Counter = @alignCast(@fieldParentPtr("writer", writer));
        const count = std.Io.Writer.countSplat(data, splat);
        if (count > counter.remaining) return error.WriteFailed;
        counter.remaining -= count;
        return count;
    }
};

const suffixes = [_][]const u8{
    "auth",            "authorization", "cookie",     "apikey",     "token",            "password",      "passphrase",    "secret",
    "secretaccesskey", "credential",    "dsn",        "connection", "connectionstring", "connectionuri", "connectionurl", "secretkey",
    "privatekey",      "sshkey",        "signingkey", "signature",  "encryptionkey",    "session",       "sessionkey",
};

pub fn isSensitiveKey(key: []const u8) bool {
    if (endsWithAscii(key, "key") and (key.len == 3 or !std.ascii.isAlphanumeric(key[key.len - 4]))) return true;
    var buffer: [32]u8 = undefined;
    const tail = scanTail(key, &buffer);
    for (suffixes) |suffix| if (std.mem.endsWith(u8, tail, suffix)) return true;
    return false;
}

fn scanTail(key: []const u8, buffer: *[32]u8) []const u8 {
    var i = key.len;
    var start = buffer.len;
    var strip_plural = true;
    while (i != 0 and start != 0) {
        i -= 1;
        const char = std.ascii.toLower(key[i]);
        if (!std.ascii.isAlphanumeric(char)) continue;
        if (strip_plural) {
            strip_plural = false;
            if (char == 's') continue;
        }
        start -= 1;
        buffer[start] = char;
    }
    return buffer[start..];
}

fn endsWithAscii(text: []const u8, suffix: []const u8) bool {
    return text.len >= suffix.len and std.ascii.eqlIgnoreCase(text[text.len - suffix.len ..], suffix);
}

fn tokenCount(key: []const u8, value: std.json.Value) bool {
    const number: f64 = switch (value) {
        .integer => |n| @floatFromInt(n),
        .float => |n| n,
        .number_string => |s| std.fmt.parseFloat(f64, s) catch return false,
        else => return false,
    };
    if (!(number >= 0 and number <= @as(f64, @floatFromInt(model.max_timestamp))) or number != @trunc(number)) {
        return false;
    }
    if (endsWithAscii(key, "tokens")) return true;
    var buffer: [32]u8 = undefined;
    const tail = scanTail(key, &buffer);
    for ([_][]const u8{ "inputtoken", "outputtoken", "cachedinputtoken", "reasoningtoken", "totaltoken" }) |counter| {
        if (std.mem.eql(u8, tail, counter)) return true;
    }
    return false;
}

fn sensitiveText(text: []const u8) bool {
    const prefixes = [_][]const u8{
        "Bearer ",                         "-----BEGIN PRIVATE KEY-----", "-----BEGIN OPENSSH PRIVATE KEY-----",
        "-----BEGIN RSA PRIVATE KEY-----", "ghp_",                        "gho_",
        "github_pat_",                     "sk-proj-",                    "sk-ant-",
        "xoxb-",                           "xoxp-",
    };
    for (prefixes) |prefix| if (std.ascii.findIgnoreCase(text, prefix) != null) return true;

    var remaining = text;
    while (std.mem.indexOf(u8, remaining, "://")) |index| {
        remaining = remaining[index + 3 ..];
        var authority = std.mem.splitAny(u8, remaining, "/?# \t\r\n\"'");
        if (std.mem.indexOfScalar(u8, authority.first(), '@') != null) return true;
    }
    var fields = std.mem.tokenizeAny(u8, text, " \t\r\n\"'`{},[];");
    while (fields.next()) |field| {
        const delimiter = std.mem.indexOfAny(u8, field, "=:") orelse continue;
        const key = field[0..delimiter];
        if (isSensitiveKey(key) and !tokenCount(key, .{ .number_string = field[delimiter + 1 ..] })) return true;
    }
    return false;
}

const Traversal = struct {
    allocator: std.mem.Allocator,
    budget: usize,
    ancestors: [max_depth + 1]usize = undefined,

    fn spend(walk: *Traversal, size: usize) model.JournalError!void {
        if (size > walk.budget) return error.InvalidEvent;
        walk.budget -= size;
    }

    fn seen(walk: *Traversal, identity: usize, depth: usize) bool {
        for (walk.ancestors[0..depth]) |ancestor| if (ancestor == identity) return true;
        walk.ancestors[depth] = identity;
        return false;
    }

    fn visit(walk: *Traversal, value: std.json.Value, depth: usize) model.JournalError!std.json.Value {
        if (depth > max_depth) return error.InvalidEvent;
        try walk.spend(1);
        return switch (value) {
            .string => |text| blk: {
                try walk.spend(text.len);
                break :blk .{ .string = try walk.protectText(text) };
            },
            .float => |number| if (std.math.isFinite(number)) value else .null,
            .number_string => |text| blk: {
                try walk.spend(text.len);
                const number = std.fmt.parseFloat(f64, text) catch return error.InvalidEvent;
                break :blk if (std.math.isFinite(number)) value else .null;
            },
            .array => |array| walk.arrayValue(array, depth),
            .object => |object| walk.objectValue(object, depth),
            else => value,
        };
    }

    fn protectText(walk: *Traversal, text: []const u8) model.JournalError![]const u8 {
        if (sensitiveText(text)) return placeholder;
        if (try walk.rewriteText(text)) |edited| {
            try walk.spend(edited.len -| text.len);
            return edited;
        }
        return text;
    }

    fn rewriteText(walk: *Traversal, text: []const u8) model.JournalError!?[]const u8 {
        const budget = text.len +| walk.budget;
        return redactText(walk.allocator, text, budget, .durable) catch |err| return rewriteError(err);
    }

    fn protectKey(walk: *Traversal, key: []const u8) model.JournalError![]const u8 {
        if (sensitiveText(key)) return placeholder;
        if (try walk.rewriteText(key)) |edited| {
            defer walk.allocator.free(edited);
            return placeholder;
        }
        return key;
    }

    fn arrayValue(walk: *Traversal, value: std.json.Array, depth: usize) model.JournalError!std.json.Value {
        if (value.items.len == 0) return .{ .array = .init(walk.allocator) };
        if (value.items.len > walk.budget) return error.InvalidEvent;
        if (walk.seen(@intFromPtr(value.items.ptr), depth)) return .{ .string = "[Circular]" };
        var array = try std.json.Array.initCapacity(walk.allocator, value.items.len);
        for (value.items) |item| array.appendAssumeCapacity(try walk.visit(item, depth + 1));
        for (value.items[0 .. value.items.len - 1], value.items[1..], 0..) |flag, item, index| {
            if (flag != .string or item != .string or !arguments.isFlag(flag.string)) continue;
            const name = std.mem.trimStart(u8, flag.string, "-");
            const lexical = isSensitiveKey(name) and !arguments.numericTokenCount(name, item.string);
            var context: [3][]const u8 = undefined;
            var count: usize = 0;
            for (value.items[index -| 3..index]) |previous| {
                if (previous != .string) continue;
                context[count] = previous.string;
                count += 1;
            }
            if (lexical or arguments.separateValue(context[0..count], flag.string, item.string, .durable))
                array.items[index + 1] = .{ .string = placeholder };
        }
        return .{ .array = array };
    }

    fn objectValue(walk: *Traversal, value: std.json.ObjectMap, depth: usize) model.JournalError!std.json.Value {
        const keys = value.keys();
        if (keys.len == 0) return .{ .object = .{} };
        if (keys.len > walk.budget) return error.InvalidEvent;
        if (walk.seen(@intFromPtr(keys.ptr), depth)) return .{ .string = "[Circular]" };
        var object: std.json.ObjectMap = .{};
        for (keys, value.values()) |key, item| {
            try walk.spend(key.len +| 1);
            const transformed = try walk.protectKey(key);
            const output: std.json.Value = if (isSensitiveKey(key) and !tokenCount(key, item))
                .{ .string = placeholder }
            else
                try walk.visit(item, depth + 1);
            try object.put(walk.allocator, transformed, output);
        }
        return .{ .object = object };
    }
};

fn rewriteError(err: tokens.Error) model.JournalError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.RedactionLimitExceeded => error.InvalidEvent,
    };
}

fn applyStructural(
    _: ?*anyopaque,
    allocator: std.mem.Allocator,
    value: std.json.Value,
    budget: usize,
) model.JournalError!std.json.Value {
    var walk: Traversal = .{ .allocator = allocator, .budget = budget };
    return walk.visit(value, 0);
}

test "credential suffixes respect key boundaries and naming" {
    try std.testing.expect(isSensitiveKey("X-API-KEY"));
    try std.testing.expect(isSensitiveKey("user_credentials"));
    try std.testing.expect(isSensitiveKey("connectionString"));
    try std.testing.expect(!isSensitiveKey("idempotencyKey"));
    try std.testing.expect(!isSensitiveKey("monkey"));
}

test "redactJsonString preserves malformed bytes and stringifies admitted JSON as Effect does" {
    const allocator = std.testing.allocator;
    const cases = [_]struct { input: []const u8, output: []const u8, redactor: Redactor = .structural }{
        .{ .input = "{ not json", .output = "{ not json" },
        .{ .input = "{\"token\":\"synthetic-value\"}", .output = "{\"token\":\"[REDACTED]\"}" },
        .{
            .input = " {\"z\":0,\"10\":1,\"2\":2,\"z\":3,\"a\":[1e400,-0,\"\\ud800\",9007199254740993]}",
            .output = "{\"2\":2,\"10\":1,\"z\":3,\"a\":[null,0,\"\\ud800\",9007199254740992]}",
            .redactor = .noop,
        },
    };
    for (cases) |case| {
        const bytes = try redactJsonString(allocator, case.redactor, case.input, .{});
        defer allocator.free(bytes);
        try std.testing.expectEqualStrings(case.output, bytes);
    }
}

test "redactJsonString fails closed after a redactor refusal or an encoding refusal" {
    const Probe = struct {
        fn refuse(_: ?*anyopaque, _: std.mem.Allocator, _: std.json.Value, _: usize) model.JournalError!std.json.Value {
            return error.InvalidEvent;
        }

        fn cycle(_: ?*anyopaque, arena: std.mem.Allocator, _: std.json.Value, _: usize) model.JournalError!std.json.Value {
            var array = try std.json.Array.initCapacity(arena, 1);
            array.appendAssumeCapacity(.null);
            array.items[0] = .{ .array = array };
            return .{ .array = array };
        }

        fn invalid(_: ?*anyopaque, _: std.mem.Allocator, _: std.json.Value, _: usize) model.JournalError!std.json.Value {
            return .{ .number_string = "secret fixture" };
        }
    };

    const allocator = std.testing.allocator;
    const original = "{\"password\":\"synthetic-value\"}";
    for ([_]Redactor{
        .{ .context = null, .apply_fn = Probe.refuse },
        .{ .context = null, .apply_fn = Probe.cycle },
        .{ .context = null, .apply_fn = Probe.invalid },
    }) |redactor| {
        const bytes = try redactJsonString(allocator, redactor, original, .{});
        defer allocator.free(bytes);
        try std.testing.expectEqualStrings(encoded_placeholder, bytes);
    }
}

test "redactJsonString bounds both input bytes and redactor output" {
    const Probe = struct {
        const zeroes: [32]u8 = @splat(0);

        fn large(_: ?*anyopaque, _: std.mem.Allocator, _: std.json.Value, _: usize) model.JournalError!std.json.Value {
            return .{ .string = &zeroes };
        }
    };
    const allocator = std.testing.allocator;
    const guarded: Redactor = .{ .context = null, .apply_fn = Probe.large };
    try std.testing.expectError(error.RedactionLimitExceeded, redactJsonString(allocator, .noop, "\"outside the bound\"", .{ .input_bytes = 12 }));
    try std.testing.expectError(error.RedactionLimitExceeded, redactJsonString(allocator, guarded, "null", .{ .output_bytes = 64 }));
    const exact = try redactJsonString(allocator, .noop, "null", .{ .input_bytes = 4, .output_bytes = 4 });
    defer allocator.free(exact);
    try std.testing.expectEqualStrings("null", exact);
}

test "journal redaction also removes standalone durable tokens missed by field names" {
    const allocator = std.testing.allocator;
    const input =
        "{\"detail\":\"operation npm_ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ completed\"," ++
        "\"message\":\"fetch https://example.test/resource?signedKey=document&lang=en\"}";
    const rendered = try redactJsonString(allocator, .structural, input, .{});
    defer allocator.free(rendered);
    try std.testing.expectEqualStrings(
        "{\"detail\":\"operation [REDACTED] completed\"," ++
            "\"message\":\"fetch https://example.test/resource?signedKey=[REDACTED]&lang=en\"}",
        rendered,
    );
}

test "journal argv redaction uses command context and keeps numeric token counts" {
    const allocator = std.testing.allocator;
    const groups = [_]struct { before: []const u8, after: []const u8 }{
        .{ .before = "[\"mysql\",\"-p\",\"sample,tail\",\"query\"]", .after = "[\"mysql\",\"-p\",\"[REDACTED]\",\"query\"]" },
        .{ .before = "[\"sshpass\",\"-p\",\"--sample\"]", .after = "[\"sshpass\",\"-p\",\"[REDACTED]\"]" },
        .{ .before = "[\"mysql\",\"-p\",\"--database\",\"schema\"]", .after = "[\"mysql\",\"-p\",\"--database\",\"schema\"]" },
        .{ .before = "[\"ssh\",\"-p\",\"29400\"]", .after = "[\"ssh\",\"-p\",\"29400\"]" },
        .{ .before = "[\"tool\",\"--max-tokens\",\"50\",\"--token\",\"50\"]", .after = "[\"tool\",\"--max-tokens\",\"50\",\"--token\",\"[REDACTED]\"]" },
        .{ .before = "[\"curl\",\"-u\",\"user:sample\"]", .after = "[\"curl\",\"-u\",\"[REDACTED]\"]" },
        .{ .before = "[\"zip\",\"-P\",\"example\"]", .after = "[\"zip\",\"-P\",\"[REDACTED]\"]" },
        .{ .before = "[\"redis-cli\",\"-a\",\"example\"]", .after = "[\"redis-cli\",\"-a\",\"[REDACTED]\"]" },
    };
    for (groups) |group| {
        const rendered = try redactJsonString(allocator, .structural, group.before, .{});
        defer allocator.free(rendered);
        try std.testing.expectEqualStrings(group.after, rendered);
    }
}

test "journal redaction replaces credential-bearing keys as whole names" {
    const allocator = std.testing.allocator;
    const input = "{\"header npm_ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ suffix\":1,\"https://example.test/?auth=sample\":2,\"other\":3}";
    const redacted = try redactJsonString(allocator, .structural, input, .{});
    defer allocator.free(redacted);
    try std.testing.expectEqualStrings("{\"[REDACTED]\":2,\"other\":3}", redacted);
    const replayed = try redactJsonString(allocator, .structural, redacted, .{});
    defer allocator.free(replayed);
    try std.testing.expectEqualStrings(redacted, replayed);
}

test "journal redaction consumes quoted and attached credential arguments in text" {
    const allocator = std.testing.allocator;
    const fixtures = [_]struct { source: []const u8, expected: []const u8 }{
        .{ .source = "mysql -p sample,tail query", .expected = "mysql -p [REDACTED] query" },
        .{ .source = "mysql -psample,tail query", .expected = "mysql -p[REDACTED] query" },
        .{ .source = "mkdir -p folder", .expected = "mkdir -p folder" },
        .{ .source = "tool --password \"synthetic value\" done", .expected = "tool --password [REDACTED] done" },
        .{ .source = "tool --max-tokens 900 --token 900", .expected = "tool --max-tokens 900 --token [REDACTED]" },
        .{ .source = "curl -usample:phrase -v", .expected = "curl -u[REDACTED] -v" },
        .{ .source = "curl --user='sample:phrase' -v", .expected = "curl --user=[REDACTED] -v" },
        .{ .source = "tool ['--password', 'synthetic', '--quiet']", .expected = "tool ['--password', '[REDACTED]', '--quiet']" },
        .{ .source = "sshpass -p --sample echo", .expected = "sshpass -p [REDACTED] echo" },
        .{ .source = "tool --key 'partial", .expected = "tool --key [REDACTED]" },
    };
    const source = "tool ['--password', 'synthetic words', '--quiet']";
    const whole = (try arguments.rewrite(allocator, source, 1024, .durable, isSensitiveKey)).?;
    defer allocator.free(whole);
    try std.testing.expectEqualStrings("tool ['--password', '[REDACTED]', '--quiet']", whole);
    const malformed = "tool ['--password', " ++ "\\\\\\'" ++ "x'";
    const cut = (try arguments.rewrite(allocator, malformed, 1024, .durable, isSensitiveKey)).?;
    defer allocator.free(cut);
    try std.testing.expectEqualStrings("tool ['--password', " ++ "\\\\\\'" ++ "[REDACTED]", cut);
    for (fixtures) |fixture| {
        var memory: std.heap.ArenaAllocator = .init(allocator);
        defer memory.deinit();
        const value = try Redactor.structural.apply(memory.allocator(), .{ .string = fixture.source }, 1024);
        try std.testing.expectEqualStrings(fixture.expected, value.string);
        if (try arguments.rewrite(allocator, fixture.expected, 1024, .durable, isSensitiveKey)) |changed| {
            defer allocator.free(changed);
            try std.testing.expectEqualStrings(fixture.expected, changed);
        }
    }
}

test "journal redaction matches pinned contextual assignments and headers" {
    const allocator = std.testing.allocator;
    const fixtures = [_]struct { mode: RedactionMode, input: []const u8, expected: []const u8 }{
        .{ .mode = .durable, .input = "export APP_SESSION=synthetic; ls", .expected = "export APP_SESSION=[REDACTED]; ls" },
        .{ .mode = .durable, .input = "[['Authorization', 'Token synthetic'], ['x-trace', 'keep']]", .expected = "[['Authorization', '[REDACTED]'], ['x-trace', 'keep']]" },
        .{ .mode = .durable, .input = "[[\"Set-Cookie\", \"SID=synthetic; Path=/\"]]", .expected = "[[\"Set-Cookie\", \"[REDACTED]\"]]" },
        .{ .mode = .diagnostic, .input = "[['Cookie', \"synthetic credential phrase\"]", .expected = "[['Cookie', \"[REDACTED]\"]" },
        .{ .mode = .durable, .input = "URLAuthorization: documentation and Set-Cookie: sample=synthetic", .expected = "URLAuthorization: documentation and Set-Cookie: [REDACTED]" },
        .{ .mode = .durable, .input = "response: password=\"synthetic value\" status=401", .expected = "response: password=\"[REDACTED]\" status=401" },
        .{ .mode = .durable, .input = "{\"token\": {\"note\": \"} synthetic\"}, \"state\": \"ready\"}", .expected = "{\"token\": [REDACTED], \"state\": \"ready\"}" },
        .{ .mode = .durable, .input = "credentials: {\n pass: \"synthetic\"\n}", .expected = "credentials: [REDACTED]" },
        .{ .mode = .durable, .input = "credentials: { pass: \"first\",\n other: \"synthetic\"\n}", .expected = "credentials: [REDACTED]" },
        .{ .mode = .durable, .input = "password: [\n  'synthetic'\n]('x')", .expected = "password: [REDACTED]" },
        .{ .mode = .durable, .input = "api_key=lowercase-secret:end annotation", .expected = "api_key=[REDACTED] annotation" },
        .{ .mode = .durable, .input = "password=[REDACTED]synthetic hint", .expected = "password=[REDACTED] hint" },
        .{ .mode = .durable, .input = "token: <Buffer 73 65 63> status=401", .expected = "token: [REDACTED] status=401" },
        .{ .mode = .durable, .input = "apiKey: [Object: null prototype] { value: 'synthetic' }", .expected = "apiKey: [REDACTED]" },
        .{ .mode = .durable, .input = "privateKey: 'synthetic ' +\n  'suffix' rest", .expected = "privateKey: '[REDACTED]' rest" },
        .{ .mode = .durable, .input = "api_key=\nnext line", .expected = "api_key=\nnext line" },
        .{ .mode = .durable, .input = "password: 'unterminated\npreserve this row", .expected = "password: '[REDACTED]\npreserve this row" },
        .{ .mode = .durable, .input = "max_tokens: 4096 > 4000", .expected = "max_tokens: 4096 > 4000" },
        .{ .mode = .durable, .input = "{\"keys\":[\"id\",\"name\"],\"sortKeys\":true,\"apiKeys\":[\"synthetic\"]}", .expected = "{\"keys\":[\"id\",\"name\"],\"sortKeys\":true,\"apiKeys\":[REDACTED]}" },
        .{ .mode = .durable, .input = "sorted(xs, key=lambda m: m[0])", .expected = "sorted(xs, key=lambda m: m[0])" },
        .{ .mode = .durable, .input = "HTTP Authorization: Digest username=\"sample\", nonce=\"synthetic\"\nstatus=401", .expected = "HTTP Authorization: [REDACTED]\nstatus=401" },
        .{ .mode = .durable, .input = "{\"Cookie\":[\"sid=synthetic\"],\"status\":401}", .expected = "{\"Cookie\":[REDACTED],\"status\":401}" },
        .{ .mode = .durable, .input = "OAuth callback failed: Authorization Token synthetic", .expected = "OAuth callback failed: Authorization [REDACTED]" },
        .{ .mode = .durable, .input = "authorizations differ: authorization prose", .expected = "authorizations differ: authorization prose" },
        .{ .mode = .durable, .input = "TOKEN: 4096", .expected = "TOKEN: [REDACTED]" },
        .{ .mode = .durable, .input = "export SESSION='synthetic value'; ls", .expected = "export SESSION=[REDACTED]; ls" },
        .{ .mode = .durable, .input = "https://x-access-token:synthetic@host.invalid/path", .expected = "https://x-access-token:[REDACTED]@host.invalid/path" },
        .{ .mode = .diagnostic, .input = "password:\nfirst synthetic second\nstatus=401", .expected = "password:\n[REDACTED]\nstatus=401" },
        .{ .mode = .diagnostic, .input = "password: 'first synthetic\nsecond", .expected = "password: '[REDACTED]" },
        .{ .mode = .diagnostic, .input = "note cookie:'session=synthetic' end", .expected = "note cookie:'[REDACTED]" },
        .{ .mode = .diagnostic, .input = "Proxy-Authorization\nToken synthetic", .expected = "Proxy-Authorization\n[REDACTED]" },
        .{ .mode = .diagnostic, .input = "first credentials=first second; password=others end", .expected = "first credentials=[REDACTED]; password=[REDACTED]" },
        .{ .mode = .durable, .input = "\"{\\\"password\\\":\\\"a synthetic b\\\"}\"", .expected = "\"{\\\"password\\\":\\\"[REDACTED]\\\"}\"" },
        .{ .mode = .durable, .input = "\"\\\"{\\\\\\\"password\\\\\\\":\\\\\\\"synthetic\\\\\\\"}\\\"\"", .expected = "\"\\\"{\\\\\\\"password\\\\\\\":\\\\\\\"[REDACTED]\\\\\\\"}\\\"\"" },
    };
    for (fixtures) |fixture| {
        const edited = try redactText(allocator, fixture.input, 2048, fixture.mode);
        defer if (edited) |text| allocator.free(text);
        try std.testing.expectEqualStrings(fixture.expected, edited orelse fixture.input);
        const replay = try redactText(allocator, fixture.expected, 2048, fixture.mode);
        defer if (replay) |text| allocator.free(text);
        try std.testing.expectEqualStrings(fixture.expected, replay orelse fixture.expected);
    }
    try std.testing.expectError(error.RedactionLimitExceeded, redactText(allocator, "password=x", 12, .durable));
    const brackets: [257]u8 = @splat('[');
    const deep = "password=" ++ brackets ++ "synthetic";
    try std.testing.expectError(error.RedactionLimitExceeded, redactText(allocator, deep, 2048, .durable));
}
