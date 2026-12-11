//! Offline ABI conformance through a fixture engine and authority only.
const std = @import("std");
const wire = @import("../jj_wasm.zig");
const json = @import("../rpc/json.zig");
const corpus = @import("corpus.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const malformed = "{\"err\":{\"code\":\"unknown\",\"message\":\"jj: malformed request\",\"command\":\"jj\"}}";
pub const status_text = "Working copy  (@) : working01 commit0001 fixture\n";
pub const status_json = "{\"ok\":{\"status\":\"Working copy  (@) : working01 commit0001 fixture\\n\"}}";
pub const invalid_ref = "{\"err\":{\"code\":\"invalid_ref\",\"message\":\"fixture revision is missing\",\"command\":\"jj restore --from missing\"}}";

pub const Options = struct { seed: u32 = corpus.default_seed, cases: u32 = corpus.default_cases };
pub const Report = struct {
    seed: u32,
    raw_cases: u32,
    grammar_cases: u32,
    rejected_cases: u32,
    authority_calls: u32,
    engine_calls: u32,
    raw_sha256: [32]u8,
    grammar_sha256: [32]u8,
};
pub const Error = wire.HostError || error{
    InvalidCaseCount,
    GrammarRefused,
    CaseFieldsChanged,
    MalformedCaseAccepted,
    UnexpectedReply,
    MalformedCaseDispatched,
    FixtureDispatchCount,
};

const parser_limits: json.Limits = .{ .max_frame = wire.max_request_bytes, .max_depth = 16, .max_tokens = wire.max_request_bytes };

pub fn run(allocator: Allocator, io: Io, options: Options) Error!Report {
    if (options.cases == 0 or options.cases > corpus.max_cases) return error.InvalidCaseCount;
    var random: corpus.Random = .{ .state = options.seed };
    var fixture: Fixture = .{};
    const call = fixture.call();
    var raw_hash = Sha256.init(.{});
    var grammar_hash = Sha256.init(.{});
    for (0..options.cases) |i| {
        try io.checkCancel();
        const index: u32 = @intCast(i);
        var scratch = std.heap.ArenaAllocator.init(allocator);
        defer scratch.deinit();
        const arena = scratch.allocator();
        const raw = try random.raw(arena, index);
        frame(&raw_hash, raw);
        _ = try parser(arena, raw);

        const example = try corpus.Example.init(arena, options.seed, index);
        const accepted = try example.encode(arena);
        frame(&grammar_hash, accepted);
        const request = (try parser(arena, accepted)) orelse return error.GrammarRefused;
        if (!example.matches(request)) return error.CaseFieldsChanged;
        const rejected = try corpus.rejected(arena, options.seed, index, example, accepted);
        frame(&grammar_hash, rejected);
        if (try parser(arena, rejected) != null) return error.MalformedCaseAccepted;
        const authorities = fixture.authority_calls;
        const prior_calls = fixture.engine_calls;
        const refusal = try call.callJson(arena, io, rejected);
        if (!eql(refusal, malformed)) return error.UnexpectedReply;
        if (fixture.authority_calls != authorities or fixture.engine_calls != prior_calls) return error.MalformedCaseDispatched;

        fixture.example = example;
        defer fixture.example = null;
        const response = try call.callJson(arena, io, accepted);
        if (!eql(response, expected(example.tag))) return error.UnexpectedReply;
        if (fixture.authority_calls != authorities + 1 or fixture.engine_calls != prior_calls + 1) return error.FixtureDispatchCount;
    }
    return .{
        .seed = options.seed,
        .raw_cases = options.cases,
        .grammar_cases = options.cases,
        .rejected_cases = options.cases,
        .authority_calls = fixture.authority_calls,
        .engine_calls = fixture.engine_calls,
        .raw_sha256 = raw_hash.finalResult(),
        .grammar_sha256 = grammar_hash.finalResult(),
    };
}

/// Decoded fields borrow the caller's arena. Syntax and schema rejection are data.
fn parser(allocator: Allocator, input: []const u8) Allocator.Error!?wire.Request {
    const parsed = json.parse(allocator, input, parser_limits) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidPayload, error.InvalidJson, error.ResourceLimit => return null,
    };
    // `allocator` is the containing call arena. The Request borrows the tree.
    return wire.Request.decode(parsed.value) catch |err| switch (err) {
        error.InvalidPayload => null,
    };
}

fn frame(hash: *Sha256, bytes: []const u8) void {
    var size: [4]u8 = undefined;
    std.mem.writeInt(u32, &size, @intCast(bytes.len), .little);
    hash.update(&size);
    hash.update(bytes);
}

fn expected(tag: corpus.Tag) []const u8 {
    return switch (tag) {
        .snapshot => "{\"ok\":{\"commitId\":\"c1\",\"changeId\":\"s1\",\"operationId\":\"op1\"}}",
        .diff => "{\"ok\":{\"diff\":\"\"}}",
        .status => status_json,
        else => "{\"ok\":{}}",
    };
}

pub const Fixture = struct {
    example: ?corpus.Example = null,
    authority_calls: u32 = 0,
    engine_calls: u32 = 0,

    pub fn call(fixture: *Fixture) wire.Call {
        return .{
            .authority = .{ .context = fixture, .admit = admit },
            .engine = .{ .context = fixture, .apply = apply },
        };
    }

    fn admit(context: ?*anyopaque, _: Io, request: wire.Request) wire.HostError!bool {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        fixture.authority_calls += 1;
        if (fixture.example) |example| return example.matches(request);
        return eql(request.root, "/fixture/repo") and request.operation != .workspaceAdd;
    }

    fn apply(context: ?*anyopaque, _: Allocator, _: Io, request: wire.Request) wire.HostError!wire.Result {
        const fixture: *Fixture = @ptrCast(@alignCast(context.?));
        fixture.engine_calls += 1;
        return .{ .ok = switch (request.operation) {
            .snapshot => .{ .snapshot = .{ .commitId = "c1", .changeId = "s1", .operationId = "op1" } },
            .diff => .{ .diff = .{ .diff = "" } },
            .status => .{ .status = .{ .status = status_text } },
            .restore => |args| if (eql(args.changeId, "missing")) return .{ .err = .{
                .code = .invalid_ref,
                .message = "fixture revision is missing",
            } } else .unit,
            else => .unit,
        } };
    }
};

fn eql(left: []const u8, right: []const u8) bool {
    return std.mem.eql(u8, left, right);
}
