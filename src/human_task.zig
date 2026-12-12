//! Human question validation and the exact-open approval completion boundary.
const std = @import("std");
const bounded = @import("bounded_json.zig");
const canonical = @import("canonical.zig");
const deferred = @import("durable_deferred.zig");
const effect_clock = @import("effect_clock.zig");
const wait_for = @import("flow_wait_for.zig");
pub const schema = @import("human_schema.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;

pub const tag = "system/human-task";
pub const default_max_attempts = 10;
pub const max_attempt_budget = 1_000;
pub const max_task_name_bytes = 1_024;
pub const max_prompt_bytes = 64 * 1024;
pub const max_options = 256;
pub const max_option_bytes = 4 * 1024;
pub const max_allowed_principals = 64;
pub const max_safe_integer = std.math.maxInt(u53);
pub const max_retained_rejection_chars = 8_192;
const wait_prefix = wait_for.namespace;

pub const Kind = enum { ask, confirm, select, rank, json };

pub const HumanTaskFailed = struct {
    pub const tag = "@smthrs/flow/HumanTaskFailed";
    pub const Code = enum { request_invalid, rejected, timeout };

    code: Code,
    task: []const u8,
    attempts: usize,
    rejections: []const []const u8,
    message: []const u8,
};

pub const HumanAnswerInvalid = struct {
    pub const tag = "@smthrs/flow/HumanAnswerInvalid";
    pub const Code = enum { answer_invalid, answer_not_open };

    code: Code = .answer_invalid,
    message: []const u8,
};

pub const Clock = effect_clock.Clock;

const Time = union(enum) { observed: i64, read: struct { io: Io, clock: Clock } };

pub const Request = struct {
    kind: Kind,
    options: ?[]const []const u8 = null,
    schema: ?Json = null,

    /// A complaint belongs to the supplied allocator. Absence means the answer fits.
    pub fn validate(request: Request, allocator: Allocator, value: Json) schema.Error!?[]const u8 {
        switch (request.kind) {
            .ask => {
                if (value != .string) return try allocator.dupe(u8, "The answer must be a string.");
                if (textFits(value.string, schema.max_string_bytes)) return null;
                return try std.fmt.allocPrint(allocator, "The answer must fit within {d} encoded bytes of well-formed text.", .{schema.max_string_bytes});
            },
            .confirm => {
                if (value == .bool) return null;
                return try allocator.dupe(u8, "The answer must be a boolean.");
            },
            .select, .rank => {
                const options = request.options orelse &.{};
                if (try validateOptions(allocator, options)) |issue| return issue;
                if (request.kind == .rank) {
                    if (try duplicateOption(allocator, options)) |issue| return issue;
                    return validateRanking(allocator, value, options);
                }
                if (value == .string and contains(options, value.string)) return null;
                return mismatch(allocator, "The answer", value, options);
            },
            .json => {
                if (request.schema) |definition| return schema.check(allocator, value, definition);
                var admitted = try schema.admitAnswer(allocator, value);
                defer admitted.deinit();
                if (admitted == .ok) return null;
                return try schema.describeRefusal(allocator, admitted.refused, schema.answer_limits);
            },
        }
    }
};

pub const Task = struct {
    name: []const u8,
    prompt: []const u8,
    request: Request,
    allowed_principals: ?[]const []const u8 = null,
    max_attempts: ?f64 = null,
    timeout_ms: ?f64 = null,

    pub const Preparation = union(enum) { ready: Prepared, failed: HumanTaskFailed };
    pub const PrepareError = schema.Error || Clock.Error;

    /// The task borrows its declaration. A returned failure message belongs to the caller.
    /// The caller supplies the clock observation used to admit a deadline.
    pub fn prepare(task: Task, allocator: Allocator, now_ms: i64) PrepareError!Preparation {
        return task.prepareAt(allocator, .{ .observed = now_ms });
    }

    /// Reads the injected clock only for a deadline and after admitting the attempt budget.
    pub fn prepareWithClock(task: Task, allocator: Allocator, io: Io, clock: Clock) PrepareError!Preparation {
        return task.prepareAt(allocator, .{ .read = .{ .io = io, .clock = clock } });
    }

    fn prepareAt(task: Task, allocator: Allocator, time: Time) PrepareError!Preparation {
        if (!textFits(task.name, max_task_name_bytes))
            return task.invalid(try std.fmt.allocPrint(allocator, "task name must be well-formed text within {d} encoded bytes", .{max_task_name_bytes}));
        if (!textFits(task.prompt, max_prompt_bytes))
            return task.invalid(try std.fmt.allocPrint(allocator, "prompt must be well-formed text within {d} encoded bytes", .{max_prompt_bytes}));
        if (task.request.options) |options| {
            if (options.len != 0) {
                if (try validateOptions(allocator, options)) |issue| return task.invalid(issue);
            }
        }
        if (task.allowed_principals) |principals| {
            if (principals.len > max_allowed_principals) return task.invalid(try std.fmt.allocPrint(allocator, "allowedPrincipals must have at most {d} entries.", .{max_allowed_principals}));
            for (principals) |principal| {
                if (principal.len != 0 and textFits(principal, max_option_bytes)) continue;
                return task.invalid(try std.fmt.allocPrint(allocator, "principal must be nonempty, well-formed text within {d} encoded bytes", .{max_option_bytes}));
            }
        }
        if (task.request.schema) |definition| {
            var admitted = try bounded.admit(allocator, definition, schema.schema_limits, .{ .path_format = .bounded_dot });
            defer admitted.deinit();
            if (admitted == .refused) return task.invalid(try schema.describeRefusal(allocator, admitted.refused, schema.schema_limits));
        }

        const limit = task.max_attempts orelse default_max_attempts;
        if (!std.math.isFinite(limit)) return task.invalid(try allocator.dupe(u8, "maxAttempts must be finite."));
        if (task.timeout_ms) |timeout| {
            if (!std.math.isFinite(timeout)) return task.invalid(try allocator.dupe(u8, "timeoutMs must be finite."));
        }
        if (@trunc(limit) != limit or limit < 1)
            return task.invalid(try badNumber(allocator, "maxAttempts", limit, "A question is asked at least once."));
        if (limit > max_attempt_budget)
            return task.invalid(try badNumber(allocator, "maxAttempts", limit, "A question asked more than 1000 times is a stuck question."));
        var duration: ?f64 = null;
        if (task.timeout_ms) |timeout| {
            const now_ms = switch (time) {
                .observed => |ms| ms,
                .read => |source| try source.clock.now_ms(source.clock.context, source.io),
            };
            if (now_ms < 0) return error.InvalidClock;
            if (timeout < 0 or @as(f64, @floatFromInt(now_ms)) + timeout > max_safe_integer) {
                return task.invalid(try badNumber(allocator, "timeoutMs", timeout, "A deadline must be non-negative, with an absolute due time at most 9007199254740991."));
            }
            duration = effect_clock.durationMillis(timeout);
        }
        const kind = task.request.kind;
        if (task.request.schema != null and kind != .json)
            return task.invalid(try std.fmt.allocPrint(allocator, "A schema describes a \"json\" answer, and this question is an \"{t}\".", .{kind}));
        if (task.allowed_principals) |principals| {
            if (principals.len == 0)
                return task.invalid(try allocator.dupe(u8, tag ++ " was called with an empty allowedPrincipals list, so nobody could ever answer. Omit the field to leave the choice to the host."));
        }
        if (kind == .select or kind == .rank) {
            const options = task.request.options orelse &.{};
            if (options.len == 0)
                return task.invalid(try std.fmt.allocPrint(allocator, tag ++ " was called as a {t} with no options to choose from.", .{kind}));
            if (kind == .rank) {
                if (try duplicateOption(allocator, options)) |issue| return task.invalid(issue);
            }
        }
        if (task.request.schema) |definition| {
            if (try schema.validate(allocator, definition)) |issue| return task.invalid(issue);
        }
        return .{ .ready = .{ .task = task, .max_attempts = @intFromFloat(limit), .duration_ms = duration } };
    }

    fn invalid(task: Task, message: []const u8) Preparation {
        return .{ .failed = .{
            .code = .request_invalid,
            .task = task.name,
            .attempts = 0,
            .rejections = &.{},
            .message = message,
        } };
    }
};

pub const Prepared = struct {
    task: Task,
    max_attempts: u16,
    duration_ms: ?f64,

    pub fn question(prepared: Prepared, allocator: Allocator, attempt: u16) (schema.Error || error{InvalidAttempt})![]u8 {
        if (attempt == 0 or attempt > prepared.max_attempts) return error.InvalidAttempt;
        const task = prepared.task;
        var output: Io.Writer.Allocating = .init(allocator);
        defer output.deinit();
        var json: std.json.Stringify = .{ .writer = &output.writer };
        try json.beginObject();
        try json.objectField("task");
        try json.write("human");
        try json.objectField("name");
        try json.write(task.name);
        try json.objectField("kind");
        try json.write(@tagName(task.request.kind));
        try json.objectField("prompt");
        try json.write(task.prompt);
        try json.objectField("attempt");
        try json.write(attempt);
        try json.objectField("maxAttempts");
        try json.write(prepared.max_attempts);
        if (task.request.options) |options| {
            try json.objectField("options");
            try json.write(options);
        }
        if (task.request.schema) |definition| {
            var admitted = try bounded.admit(allocator, definition, schema.schema_limits, .{});
            defer admitted.deinit();
            if (admitted != .ok) return error.InvalidDiagnostic;
            try json.objectField("schema");
            try json.beginWriteRaw();
            try schema.writeAdmitted(&output.writer, admitted.ok.value);
            json.endWriteRaw();
        }
        if (task.allowed_principals) |principals| {
            try json.objectField("allowedPrincipals");
            try json.write(principals);
        }
        try json.endObject();
        return output.toOwnedSlice();
    }
};

pub fn isPrincipalAllowed(principal: []const u8, allowed: ?[]const []const u8) bool {
    return if (allowed) |principals| contains(principals, principal) else true;
}

pub fn deferredName(allocator: Allocator, name: []const u8, attempt: u53) Allocator.Error![]u8 {
    return std.fmt.allocPrint(allocator, wait_prefix ++ "{s}#{d}", .{ name, attempt });
}

/// Accepts names the upstream answer boundary can address, without treating a token as authentication.
pub fn answerAttempt(name: []const u8) ?u53 {
    const address = parseAttempt(name) orelse return null;
    return address.number;
}

pub const AttemptAddress = struct { task: []const u8, number: u53 };

pub fn parseAttempt(name: []const u8) ?AttemptAddress {
    if (!std.mem.startsWith(u8, name, wait_prefix)) return null;
    const separator = std.mem.lastIndexOfScalar(u8, name, '#') orelse return null;
    const suffix = name[separator + 1 ..];
    if (suffix.len == 0 or suffix[0] == '0') return null;
    for (suffix) |digit| if (!std.ascii.isDigit(digit)) return null;
    const number = std.fmt.parseInt(u53, suffix, 10) catch |err| switch (err) {
        error.InvalidCharacter, error.Overflow => return null,
    };
    return .{ .task = name[wait_prefix.len..separator], .number = number };
}

pub const Completion = struct {
    address: deferred.Address,
    token: []const u8,
    reason: []const u8 = "approval",
    value: Json,
};

pub const AnswerPort = struct {
    context: ?*anyopaque,
    /// The implementation must authorize the exact parked address and commit the first
    /// completion in the same durable mutation. All arguments are borrowed.
    complete_if_waiting: *const fn (?*anyopaque, Allocator, Io, Completion) Error!Status,

    pub const Error = Allocator.Error || Io.Cancelable || error{ StoreUnavailable, CommitUncertain, InvalidRunState };
    pub const Status = enum { completed, existing, not_waiting };
};

pub const Answer = union(enum) {
    recorded,
    invalid: HumanAnswerInvalid,

    pub fn deinit(result: *Answer, allocator: Allocator) void {
        if (result.* == .invalid) allocator.free(result.invalid.message);
        result.* = undefined;
    }
};

pub fn answer(allocator: Allocator, io: Io, port: AnswerPort, token: []const u8, value: Json) (schema.Error || deferred.DeferredError || AnswerPort.Error)!Answer {
    var admitted = try schema.admitAnswer(allocator, value);
    defer admitted.deinit();
    if (admitted == .refused) {
        const diagnostic = try schema.describeRefusal(allocator, admitted.refused, schema.answer_limits);
        defer allocator.free(diagnostic);
        const message = try schema.truncate(allocator, diagnostic);
        defer if (message.ptr != diagnostic.ptr) allocator.free(message);
        return .{ .invalid = .{ .message = try std.fmt.allocPrint(allocator, "The human-task answer was not recorded: {s}", .{message}) } };
    }
    var parsed = try deferred.TokenParsed.parse(allocator, token);
    defer parsed.deinit();
    if (answerAttempt(parsed.address.deferred_name) == null) return error.DeferredMismatch;
    try io.checkCancel();
    return switch (try port.complete_if_waiting(port.context, allocator, io, .{
        .address = parsed.address,
        .token = token,
        .value = admitted.ok.value,
    })) {
        .completed, .existing => .recorded,
        .not_waiting => .{ .invalid = .{
            .code = .answer_not_open,
            .message = try allocator.dupe(u8, "The human-task answer was not recorded because the run is not parked on this approval token."),
        } },
    };
}

fn textFits(value: []const u8, maximum: usize) bool {
    return bounded.encodedStringBytes(value, maximum) != null;
}

fn contains(values: []const []const u8, needle: []const u8) bool {
    for (values) |value| if (std.mem.eql(u8, value, needle)) return true;
    return false;
}

fn validateOptions(allocator: Allocator, options: []const []const u8) Allocator.Error!?[]const u8 {
    if (options.len == 0) return try allocator.dupe(u8, "The question declares no options to choose from.");
    if (options.len <= max_options) {
        for (options) |option| {
            if (!textFits(option, max_option_bytes)) break;
        } else return null;
    }
    return try std.fmt.allocPrint(allocator, "The question's options exceed the {d}-member or {d}-byte limits.", .{ max_options, max_option_bytes });
}

fn duplicateOption(allocator: Allocator, options: []const []const u8) schema.Error!?[]const u8 {
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    defer seen.deinit(allocator);
    for (options) |option| {
        const result = try seen.getOrPut(allocator, option);
        if (result.found_existing) {
            const formatted = try schema.render(allocator, .{ .string = option });
            defer allocator.free(formatted);
            return try std.fmt.allocPrint(allocator, "The question lists the option {s} more than once, so no ranking can place it.", .{formatted});
        }
    }
    return null;
}

fn validateRanking(allocator: Allocator, value: Json, options: []const []const u8) schema.Error!?[]const u8 {
    if (value != .array) return try allocator.dupe(u8, "The answer must be an array that ranks every option.");
    if (value.array.items.len != options.len)
        return try std.fmt.allocPrint(allocator, "The ranking must list each of the {d} options exactly once, and it lists {d}.", .{ options.len, value.array.items.len });
    var remaining: std.StringHashMapUnmanaged(bool) = .empty;
    defer remaining.deinit(allocator);
    try remaining.ensureTotalCapacity(allocator, @intCast(options.len));
    for (options) |option| remaining.putAssumeCapacityNoClobber(option, true);
    for (value.array.items) |entry| {
        const pending = if (entry == .string) remaining.getPtr(entry.string) else null;
        if (pending) |unplaced| {
            if (!unplaced.*) {
                const formatted = try schema.render(allocator, entry);
                defer allocator.free(formatted);
                return try std.fmt.allocPrint(allocator, "The ranking lists {s} more than once.", .{formatted});
            }
            unplaced.* = false;
            continue;
        }
        return mismatch(allocator, "The ranking entry", entry, options);
    }
    return null;
}

fn mismatch(allocator: Allocator, label: []const u8, value: Json, options: []const []const u8) schema.Error!?[]const u8 {
    const joined = try std.mem.join(allocator, ", ", options);
    defer allocator.free(joined);
    const choices = try schema.truncate(allocator, joined);
    defer if (choices.ptr != joined.ptr) allocator.free(choices);
    const formatted = try schema.render(allocator, value);
    defer allocator.free(formatted);
    return try std.fmt.allocPrint(allocator, "{s} {s} is not one of {s}.", .{ label, formatted, choices });
}

fn badNumber(allocator: Allocator, field: []const u8, value: f64, reason: []const u8) schema.Error![]u8 {
    var buffer: [64]u8 = undefined;
    var writer: Io.Writer = .fixed(&buffer);
    try canonical.writeNumber(&writer, value);
    return std.fmt.allocPrint(allocator, tag ++ " was called with {s} {s}. {s}", .{ field, writer.buffered(), reason });
}

test "HumanTask validates all question shapes without coercing an answer" {
    const allocator = std.testing.allocator;
    try std.testing.expectEqual(@as(?[]const u8, null), try (Request{ .kind = .ask }).validate(allocator, .{ .string = "" }));
    const confirm = (try (Request{ .kind = .confirm }).validate(allocator, .{ .string = "true" })).?;
    defer allocator.free(confirm);
    try std.testing.expectEqualStrings("The answer must be a boolean.", confirm);
    const options = &.{ "canary", "stable" };
    const select: Request = .{ .kind = .select, .options = options };
    const case = (try select.validate(allocator, .{ .string = "Canary" })).?;
    defer allocator.free(case);
    try std.testing.expectEqualStrings("The answer \"Canary\" is not one of canary, stable.", case);
    const rank: Request = .{ .kind = .rank, .options = options };
    const valid = try std.json.parseFromSlice(Json, allocator, "[\"stable\",\"canary\"]", .{});
    defer valid.deinit();
    try std.testing.expectEqual(@as(?[]const u8, null), try rank.validate(allocator, valid.value));
    const duplicate = try std.json.parseFromSlice(Json, allocator, "[\"stable\",\"stable\"]", .{});
    defer duplicate.deinit();
    const rejection = (try rank.validate(allocator, duplicate.value)).?;
    defer allocator.free(rejection);
    try std.testing.expectEqualStrings("The ranking lists \"stable\" more than once.", rejection);
    try std.testing.expectEqual(@as(?[]const u8, null), try (Request{ .kind = .json }).validate(allocator, .null));
}

test "HumanTask prepares question metadata without the deadline or any answer" {
    const allocator = std.testing.allocator;
    const definition = try std.json.parseFromSlice(Json, allocator, "{\"type\":\"number\",\"enum\":[1.0]}", .{});
    defer definition.deinit();
    const task: Task = .{
        .name = "release#v1",
        .request = .{ .kind = .json, .schema = definition.value },
        .prompt = "Ship?",
        .timeout_ms = 0,
        .allowed_principals = &.{"operator"},
        .max_attempts = 2,
    };
    const prepared = (try task.prepare(allocator, 100)).ready;
    const question = try prepared.question(allocator, 2);
    defer allocator.free(question);
    try std.testing.expectEqualStrings(
        "{\"task\":\"human\",\"name\":\"release#v1\",\"kind\":\"json\",\"prompt\":\"Ship?\",\"attempt\":2,\"maxAttempts\":2,\"schema\":{\"type\":\"number\",\"enum\":[1]},\"allowedPrincipals\":[\"operator\"]}",
        question,
    );
    try std.testing.expectError(error.InvalidAttempt, prepared.question(allocator, 3));
    try std.testing.expect(isPrincipalAllowed("operator", task.allowed_principals));
    try std.testing.expect(!isPrincipalAllowed("Operator", task.allowed_principals));

    var invalid = task;
    invalid.max_attempts = 0.5;
    invalid.timeout_ms = -1;
    const failure = (try invalid.prepare(allocator, 100)).failed;
    defer allocator.free(failure.message);
    try std.testing.expectEqual(.request_invalid, failure.code);
    try std.testing.expectEqualStrings(tag ++ " was called with maxAttempts 0.5. A question is asked at least once.", failure.message);
    invalid.max_attempts = null;
    const deadline = (try invalid.prepare(allocator, 100)).failed;
    defer allocator.free(deadline.message);
    try std.testing.expectEqualStrings(tag ++ " was called with timeoutMs -1. A deadline must be non-negative, with an absolute due time at most 9007199254740991.", deadline.message);
}

test "HumanTask answer boundary refuses forms the action cannot address before storage" {
    const Counter = struct {
        calls: usize = 0,
        status: AnswerPort.Status = .not_waiting,

        fn complete(context: ?*anyopaque, _: Allocator, _: Io, completion: Completion) AnswerPort.Error!AnswerPort.Status {
            const self: *@This() = @ptrCast(@alignCast(context orelse return error.InvalidRunState));
            if (!std.mem.eql(u8, completion.address.flow_name, "ship") or
                !std.mem.eql(u8, completion.address.execution_id, "delivery") or
                !std.mem.eql(u8, completion.reason, "approval") or
                answerAttempt(completion.address.deferred_name) != 7 or completion.value != .null)
                return error.InvalidRunState;
            self.calls += 1;
            return self.status;
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var counter: Counter = .{};
    const port: AnswerPort = .{ .context = &counter, .complete_if_waiting = Counter.complete };
    const invalid_names = [_][]const u8{ "Queue/gate#2", "WaitFor/gate", "WaitFor/gate#07", "WaitFor/gate#+7", "WaitFor/gate#1e+21", "WaitFor/gate#9007199254740992" };
    for (invalid_names) |invalid_name| {
        const token = try (deferred.Address{
            .flow_name = "ship",
            .execution_id = "delivery",
            .deferred_name = invalid_name,
        }).encode(allocator);
        defer allocator.free(token);
        try std.testing.expectError(error.DeferredMismatch, answer(allocator, io, port, token, .null));
    }
    var invalid = try answer(allocator, io, port, "malformed", .{ .string = "\xff" });
    defer invalid.deinit(allocator);
    try std.testing.expectEqual(.answer_invalid, invalid.invalid.code);
    try std.testing.expectEqual(@as(usize, 0), counter.calls);
    const name = try deferredName(allocator, "gate#ship", 7);
    defer allocator.free(name);
    try std.testing.expectEqualStrings("WaitFor/gate#ship#7", name);
    const token = try (deferred.Deferred{ .name = name }).tokenFromExecutionId(allocator, "ship", "delivery");
    defer allocator.free(token);
    var closed = try answer(allocator, io, port, token, .null);
    defer closed.deinit(allocator);
    try std.testing.expectEqual(.answer_not_open, closed.invalid.code);
    counter.status = .completed;
    try std.testing.expectEqual(.recorded, try answer(allocator, io, port, token, .null));
    try std.testing.expectEqual(@as(usize, 2), counter.calls);
}
