//! Native Trellis composition with one advisory memory policy across its members.
const std = @import("std");
const crypto = @import("../crypto.zig");
const engine = @import("../engine.zig");
const flow = @import("../flow.zig");
const runtime = @import("../flow_runtime.zig");
const trampoline = @import("../trampoline.zig");
const plan = @import("../plan.zig");
const trellis = @import("../patterns/trellis.zig");
const durable = @import("../patterns/trellis_flow.zig");
const with_memory = @import("with_memory.zig");
const model = @import("model.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = model.Error || flow.FlowError;

pub const Member = struct {
    declaration: *const with_memory.Declaration,
    template: plan.NodeDraft,
};

pub const Bindings = struct {
    context: ?*anyopaque,
    run: *const fn (?*anyopaque, Allocator, Io, *const with_memory.Declaration, engine.ActionRequest) engine.RuntimeError!engine.ActionOutcome,
};

pub const Options = struct {
    name: []const u8,
    envelope: trellis.Envelope,
    author: Member,
    leaf: Member,
    continuation: ?Member = null,
    policy: with_memory.Policy,
    bindings: Bindings,
};

pub const Flow = struct {
    allocator: Allocator,
    base: durable.OwnedDeclaration,
    root: with_memory.Annotated,
    author: with_memory.Annotated,
    leaf: with_memory.Annotated,
    continuation: ?with_memory.Annotated,
    bindings: Bindings,
    dispatch: durable.Actions,

    pub fn make(allocator: Allocator, digest: crypto.Digest, options: Options) Error!*Flow {
        const assembled = try allocator.create(Flow);
        errdefer allocator.destroy(assembled);
        var author = try with_memory.withMemory(allocator, options.author.declaration, options.policy);
        errdefer author.deinit();
        var leaf = try with_memory.withMemory(allocator, options.leaf.declaration, options.policy);
        errdefer leaf.deinit();
        var continuation = if (options.continuation) |member|
            try with_memory.withMemory(allocator, member.declaration, options.policy)
        else
            null;
        errdefer if (continuation) |*member| member.deinit();
        var base = try durable.make(allocator, digest, .{
            .name = options.name,
            .envelope = options.envelope,
            .author = options.author.template,
            .leaf = options.leaf.template,
            .continuation = if (options.continuation) |member| member.template else null,
        });
        errdefer base.deinit();
        const binding = try base.declaration.definition();
        var root = try with_memory.withMemory(allocator, &.{
            .name = binding.flow.tag,
            .callable = binding.flow,
        }, options.policy);
        errdefer root.deinit();
        assembled.* = .{
            .allocator = allocator,
            .base = base,
            .root = root,
            .author = author,
            .leaf = leaf,
            .continuation = continuation,
            .bindings = options.bindings,
            .dispatch = .{ .members = .{ .context = assembled, .run = dispatchMember } },
        };
        return assembled;
    }

    /// Close after the host has joined all steps using these bindings.
    pub fn deinit(assembled: *Flow) void {
        const allocator = assembled.allocator;
        if (assembled.continuation) |*member| member.deinit();
        assembled.leaf.deinit();
        assembled.author.deinit();
        assembled.root.deinit();
        assembled.base.deinit();
        allocator.destroy(assembled);
    }

    pub fn definition(assembled: *Flow) flow.FlowError!runtime.Definition {
        return assembled.base.declaration.definition();
    }

    pub fn actions(assembled: *Flow) engine.Actions {
        return assembled.dispatch.service();
    }

    pub fn startOptions(assembled: *const Flow, id: []const u8, payload: std.json.Value) trampoline.Options {
        return assembled.base.declaration.startOptions(id, payload);
    }

    fn dispatchMember(context: ?*anyopaque, allocator: Allocator, io: Io, request: engine.ActionRequest) engine.RuntimeError!engine.ActionOutcome {
        const assembled: *const Flow = @ptrCast(@alignCast(context orelse return error.UnresolvedAction));
        const id = request.step.id;
        const member = if (std.mem.eql(u8, id, "author"))
            assembled.author.value
        else if (std.mem.eql(u8, id, "continue"))
            (assembled.continuation orelse return error.UnresolvedAction).value
        else if (std.mem.eql(u8, id, "root") or std.mem.startsWith(u8, id, "root."))
            assembled.leaf.value
        else
            return error.UnresolvedAction;
        return assembled.bindings.run(assembled.bindings.context, allocator, io, member, request);
    }
};

test "memory Trellis keeps its native graph identity and attaches policy to the actual member binding" {
    const Fixture = struct {
        called: usize = 0,

        fn invoke(context: ?*anyopaque, _: Allocator, _: Io, member: *const with_memory.Declaration, _: engine.ActionRequest) engine.RuntimeError!engine.ActionOutcome {
            const fixture: *@This() = @ptrCast(@alignCast(context.?));
            const policy = member.policy orelse return error.CapabilityOutsideGrant;
            policy.requireBank("flow-session") catch return error.CapabilityOutsideGrant;
            if (!std.mem.eql(u8, member.name, "author") or policy.max_tokens != 500) return error.InvalidRunState;
            fixture.called += 1;
            return .{ .success = .null };
        }
    };
    var fixture: Fixture = .{};
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const author: Member = .{
        .declaration = &.{ .name = "author" },
        .template = .{ .id = "template", .material = .{ .body = .{ .string = "author" } } },
    };
    const leaf: Member = .{
        .declaration = &.{ .name = "leaf", .references = &.{.{ .name = "pending-tool" }} },
        .template = .{ .id = "template", .material = .{ .body = .{ .string = "leaf" } } },
    };
    const envelope: trellis.Envelope = .{ .depth = 3, .fuel = 8, .fanout = 4 };
    const assembled = try Flow.make(allocator, .standard, .{
        .name = "example",
        .envelope = envelope,
        .author = author,
        .leaf = leaf,
        .policy = .{ .banks = &.{"session"}, .max_tokens = 500 },
        .bindings = .{ .context = &fixture, .run = Fixture.invoke },
    });
    defer assembled.deinit();
    var plain = try durable.make(allocator, .standard, .{ .name = "example", .envelope = envelope, .author = author.template, .leaf = leaf.template });
    defer plain.deinit();
    const in_scope = try assembled.definition();
    const normal = try plain.declaration.definition();
    var input: std.json.ObjectMap = .empty;
    defer input.deinit(allocator);
    try input.put(allocator, "input", .{ .string = "work" });
    var a = try in_scope.flow.body(in_scope.flow.context, allocator, io, .standard, .{ .object = input });
    defer a.deinit();
    var b = try normal.flow.body(normal.flow.context, allocator, io, .standard, .{ .object = input });
    defer b.deinit();
    try std.testing.expectEqual(a.digest, b.digest);
    try std.testing.expectEqualStrings("pending-tool", assembled.leaf.value.references[0].name);
    const dispatch = assembled.actions();
    _ = try dispatch.run(dispatch.context, allocator, io, .{
        .execution_id = "run",
        .step = &a.nodes[0],
        .attempt = 1,
        .lease_until_ms = 100,
        .payload = .null,
        .input = &.{.{ .string = "work" }},
        .resume_value = null,
    });
    try std.testing.expectEqual(@as(usize, 1), fixture.called);
}
