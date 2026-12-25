//! Markdown signatures lowered to the native durable Flow and plan types.
const std = @import("std");
const crypto = @import("../crypto.zig");
const flow = @import("../flow.zig");
const keys = @import("../keys.zig");
const plan = @import("../plan.zig");
const wire = @import("../plan/wire.zig");
const trampoline = @import("../trampoline.zig");
const effects = @import("effects.zig");
const placement = @import("placement.zig");
const limits = @import("limits.zig");
const skill = @import("skill.zig");
const annotation_bag = @import("annotation_bag.zig");

pub const splitFrontmatter = skill.splitFrontmatter;
pub const parseSkill = skill.parseSkill;
pub const validateSkillFrontmatter = skill.validateSkillFrontmatter;
pub const isSkillName = skill.isSkillName;
pub const FrontmatterParser = skill.FrontmatterParser;
pub const SkillDocument = skill.SkillDocument;
pub const SkillFrontmatter = skill.SkillFrontmatter;
pub const MarkdownErrorCode = skill.MarkdownErrorCode;
pub const MarkdownError = skill.MarkdownError;
pub const Budget = limits.Budget;
pub const BudgetOnExceeded = limits.BudgetOnExceeded;
pub const SandboxProvider = limits.SandboxProvider;
pub const SandboxSelection = limits.SandboxSelection;
pub const DurationInput = limits.DurationInput;

const Allocator = std.mem.Allocator;
const Json = std.json.Value;

pub const LowerError = Allocator.Error || error{
    InvalidFlow,
    InvalidModel,
    InvalidCapabilities,
    InvalidEffects,
    InvalidPlacement,
    InvalidBudget,
    BudgetRequiresCeiling,
    InvalidDeadline,
    InvalidSandbox,
    SandboxPlacementConflict,
    InvalidPriority,
};

pub const Model = union(enum) {
    seat: []const u8,
    succession: []const []const u8,

    fn clone(model: Model, arena: Allocator) LowerError!Model {
        switch (model) {
            .seat => |seat| {
                if (!std.unicode.utf8ValidateSlice(seat)) return error.InvalidModel;
                return .{ .seat = try arena.dupe(u8, seat) };
            },
            .succession => |seats| {
                if (seats.len == 0) return error.InvalidModel;
                for (seats) |seat| if (!std.unicode.utf8ValidateSlice(seat)) return error.InvalidModel;
                return .{ .succession = try copyStrings(arena, seats) };
            },
        }
    }
};

pub const MarkdownFrontmatter = struct {
    name: []const u8,
    description: ?[]const u8 = null,
    model: ?Model = null,
    flows: []const []const u8 = &.{},
    capabilities: ?[]const []const u8 = null,
    effects: ?effects.Declaration = null,
    placement: ?placement.Name = null,
    model_invocable: bool = true,
    budget: ?Budget = null,
    deadline: ?DurationInput = null,
    sandbox: ?SandboxSelection = null,
};

/// Child values shadow corresponding parent values. A present empty
/// capability set remains distinct from an undeclared ceiling.
pub const Annotations = struct {
    placement: ?placement.Placement = null,
    effects: ?effects.Declaration = null,
    priority: ?i64 = null,
    capabilities: ?[]const []const u8 = null,

    pub fn merge(parent: Annotations, child: Annotations) Annotations {
        return .{
            .placement = child.placement orelse parent.placement,
            .effects = child.effects orelse parent.effects,
            .priority = child.priority orelse parent.priority,
            .capabilities = child.capabilities orelse parent.capabilities,
        };
    }
};

pub const Signature = struct {
    arena: std.heap.ArenaAllocator,
    name: []const u8,
    description: ?[]const u8,
    prompt: []const u8,
    model: Model,
    flows: []const []const u8,
    annotations: Annotations,
    /// Advisory annotations under caller-defined keys. They never change a plan.
    custom: annotation_bag.Bag,
    model_invocable: bool,
    budget: ?Budget,
    deadline_ms: ?f64,
    sandbox: ?SandboxSelection,

    pub fn deinit(signature: *Signature) void {
        signature.arena.deinit();
        signature.* = undefined;
    }

    /// The signature must outlive the returned flow and must stay at its current address.
    pub fn asFlow(signature: *Signature) flow.Flow {
        return .{
            .tag = signature.name,
            .context = signature,
            .encode_payload = encodePayload,
            .body = planBody,
        };
    }

    /// Control supplies the authoritative id of the review that owns this plan.
    pub fn planForReview(signature: *const Signature, allocator: Allocator, io: std.Io, digest: crypto.Digest, id: []const u8, input: Json) flow.FlowError!plan.Plan {
        return compilePlan(signature, allocator, io, digest, id, input);
    }

    pub fn annotate(signature: Signature, allocator: Allocator, overlay: Annotations) LowerError!Signature {
        const merged = signature.annotations.merge(overlay);
        return build(allocator, signature.frontmatter(signature.flows), signature.prompt, merged, signature.custom);
    }

    /// Attaches one value under an `annotation_bag` key and keeps every other annotation.
    pub fn annotateCustom(
        signature: Signature,
        allocator: Allocator,
        comptime K: type,
        value: K.Value,
    ) LowerError!Signature {
        var scratch: std.heap.ArenaAllocator = .init(allocator);
        defer scratch.deinit();
        const custom = try signature.custom.add(scratch.allocator(), K, value);
        return build(allocator, signature.frontmatter(signature.flows), signature.prompt, signature.annotations, custom);
    }

    pub fn within(signature: Signature, allocator: Allocator, directive: placement.Placement) LowerError!Signature {
        return signature.annotate(allocator, .{ .placement = directive });
    }

    pub fn withFlows(
        signature: Signature,
        allocator: Allocator,
        collaborators: []const []const u8,
    ) LowerError!Signature {
        return build(allocator, signature.frontmatter(collaborators), signature.prompt, signature.annotations, signature.custom);
    }

    pub fn launchOptions(
        signature: Signature,
        arena: Allocator,
        input: trampoline.Options,
    ) Allocator.Error!trampoline.Options {
        var output = input;
        output.flow = signature.name;
        if (signature.deadline_ms) |ms| {
            const declared: i64 = @intFromFloat(@ceil(ms));
            output.deadline_ms = @min(input.deadline_ms orelse declared, declared);
        }
        if (signature.annotations.capabilities) |caps| {
            const ceilings = try arena.alloc(trampoline.Ceiling, input.ceilings.len + 1);
            @memcpy(ceilings[0..input.ceilings.len], input.ceilings);
            ceilings[input.ceilings.len] = caps;
            output.ceilings = ceilings;
        }
        return output;
    }

    fn frontmatter(signature: Signature, collaborators: []const []const u8) MarkdownFrontmatter {
        return .{
            .name = signature.name,
            .description = signature.description,
            .model = signature.model,
            .flows = collaborators,
            .model_invocable = signature.model_invocable,
            .budget = signature.budget,
            .deadline = if (signature.deadline_ms) |ms| .{ .milliseconds = ms } else null,
            .sandbox = signature.sandbox,
        };
    }
};

pub fn lowerMarkdown(allocator: Allocator, frontmatter: MarkdownFrontmatter, body: []const u8) LowerError!Signature {
    if (frontmatter.sandbox != null) {
        if (frontmatter.placement) |directive| if (directive != .sandbox) return error.SandboxPlacementConflict;
    }
    return build(allocator, frontmatter, body, .{
        .placement = if (frontmatter.placement) |name| placement.Placement.fromName(name) else null,
        .effects = frontmatter.effects,
        .capabilities = frontmatter.capabilities,
    }, .empty);
}

pub fn lowerSkill(
    allocator: Allocator,
    io: std.Io,
    parser: FrontmatterParser,
    text: []const u8,
) (LowerError || std.Io.Cancelable)!skill.Result(Signature) {
    const parsed = try parseSkill(allocator, io, parser, text);
    if (parsed == .refused) return .{ .refused = parsed.refused };
    var document = parsed.ok;
    defer document.deinit();
    return .{ .ok = try lowerMarkdown(allocator, .{
        .name = document.frontmatter.name,
        .description = document.frontmatter.description,
        .flows = document.frontmatter.allowed_tools,
    }, document.body) };
}

fn build(
    allocator: Allocator,
    input: MarkdownFrontmatter,
    body: []const u8,
    annotations: Annotations,
    custom: annotation_bag.Bag,
) LowerError!Signature {
    if (input.name.len == 0 or !std.unicode.utf8ValidateSlice(input.name) or !std.unicode.utf8ValidateSlice(body))
        return error.InvalidFlow;
    if (input.description) |description| if (!std.unicode.utf8ValidateSlice(description)) return error.InvalidFlow;
    for (input.flows) |collaborator| if (!std.unicode.utf8ValidateSlice(collaborator)) return error.InvalidFlow;
    if (input.budget) |budget| try budget.validate();
    if (input.sandbox) |sandbox| try sandbox.validate();
    if (annotations.priority) |priority| {
        const max = limits.max_safe_integer;
        if (priority < -@as(i64, max) or priority > max) return error.InvalidPriority;
    }

    const directive = annotations.placement orelse if (input.sandbox != null)
        placement.Placement{ .sandbox = .{} }
    else
        null;
    if (directive) |chosen| try chosen.validate();

    var storage: std.heap.ArenaAllocator = .init(allocator);
    errdefer storage.deinit();
    const arena = storage.allocator();
    const caps: ?[]const []const u8 = if (annotations.capabilities) |declared| normalized: {
        const value = effects.sortedUnique(arena, declared) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidEffects => return error.InvalidCapabilities,
        };
        break :normalized value;
    } else null;
    const model = input.model orelse Model{ .seat = "smart" };
    const signature: Signature = .{
        .arena = undefined,
        .name = try arena.dupe(u8, input.name),
        .description = if (input.description) |description| try arena.dupe(u8, description) else null,
        .prompt = try arena.dupe(u8, body),
        .model = try model.clone(arena),
        .flows = try copyStrings(arena, input.flows),
        .annotations = .{
            .placement = if (directive) |chosen| try chosen.clone(arena) else null,
            .effects = if (annotations.effects) |declared| try declared.normalize(arena) else null,
            .priority = annotations.priority,
            .capabilities = caps,
        },
        .custom = try custom.clone(arena),
        .model_invocable = input.model_invocable,
        .budget = input.budget,
        .deadline_ms = if (input.deadline) |deadline| try deadline.deadline() else null,
        .sandbox = if (input.sandbox) |sandbox| try cloneSandbox(arena, sandbox) else null,
    };
    var owned = signature;
    owned.arena = storage;
    return owned;
}

fn copyStrings(arena: Allocator, strings: []const []const u8) Allocator.Error![]const []const u8 {
    const copy = try arena.alloc([]const u8, strings.len);
    for (strings, copy) |string, *slot| slot.* = try arena.dupe(u8, string);
    return copy;
}

fn cloneSandbox(arena: Allocator, sandbox: SandboxSelection) Allocator.Error!SandboxSelection {
    var copy = sandbox;
    if (sandbox.network) |network| if (network == .allow) {
        copy.network = .{ .allow = try copyStrings(arena, network.allow) };
    };
    return copy;
}

fn encodePayload(_: ?*anyopaque, arena: Allocator, _: std.Io, payload: Json) flow.FlowError!Json {
    if (payload != .object) return error.InvalidPayload;
    const args = payload.object.get("args") orelse return error.InvalidPayload;
    if (args != .string or !std.unicode.utf8ValidateSlice(args.string)) return error.InvalidPayload;
    return wire.object(arena, &.{.{ .name = "args", .value = wire.str(try arena.dupe(u8, args.string)) }});
}

fn planBody(
    ctx: ?*anyopaque,
    allocator: Allocator,
    io: std.Io,
    digest: crypto.Digest,
    input: Json,
) flow.FlowError!plan.Plan {
    const signature: *const Signature = @ptrCast(@alignCast(ctx orelse return error.InvalidFlow));
    return compilePlan(signature, allocator, io, digest, null, input);
}

fn compilePlan(signature: *const Signature, allocator: Allocator, io: std.Io, digest: crypto.Digest, review_id: ?[]const u8, input: Json) flow.FlowError!plan.Plan {
    try io.checkCancel();
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const payload = try encodePayload(null, arena, io, input);
    const prompt_digest = try digest.digest(signature.prompt);
    var metadata = try wire.object(arena, &.{
        .{ .name = "action", .value = wire.str(signature.name) },
        .{ .name = "promptDigest", .value = wire.str(&prompt_digest) },
        .{ .name = "modelInvocable", .value = .{ .bool = signature.model_invocable } },
        .{ .name = "flows", .value = try wire.strings(arena, signature.flows) },
        .{ .name = "model", .value = switch (signature.model) {
            .seat => |seat| wire.str(seat),
            .succession => |seats| try wire.strings(arena, seats),
        } },
    });
    if (signature.annotations.capabilities) |caps|
        try metadata.object.put(arena, "capabilityCeiling", try wire.strings(arena, caps));
    if (signature.budget) |budget| try metadata.object.put(arena, "budget", try jsonValue(arena, budget));
    if (signature.deadline_ms) |ms| try metadata.object.put(arena, "deadlineMs", .{ .float = ms });
    if (signature.sandbox) |sandbox| try metadata.object.put(arena, "sandbox", try jsonValue(arena, sandbox));
    const envelope = signature.annotations.effects;
    const plan_effects = if (envelope) |declared| try declared.planEffects(arena) else plan.NodeEffects{};
    const directive = if (signature.annotations.placement) |chosen| try chosen.toValue(arena) else null;
    const tier = if (envelope) |declared| declared.tier orelse .irreversible else .irreversible;
    const node: plan.NodeDraft = .{
        .id = signature.name,
        .material = .{
            .kind = tier,
            .body = metadata,
            .inputs = &.{.{ .literal = payload }},
            .capabilities = signature.annotations.capabilities orelse &.{},
            .placement = directive,
        },
        .effects = plan_effects,
        .conflict_strategy = if (envelope) |declared| declared.on_conflict else .serialize,
        .priority = signature.annotations.priority orelse 0,
    };
    if (review_id) |id| return plan.compile(allocator, digest, .{ .plan_id = id, .flow = signature.name, .nodes = &.{node} });
    const material = try wire.object(arena, &.{
        .{ .name = "body", .value = metadata },
        .{ .name = "payload", .value = payload },
        .{ .name = "effects", .value = try wire.effects(arena, plan_effects) },
        .{ .name = "placement", .value = directive orelse .null },
        .{ .name = "tier", .value = wire.str(@tagName(tier)) },
    });
    const id = (try keys.deriveKey(arena, digest, material)).text();
    return plan.compile(allocator, digest, .{ .plan_id = &id, .flow = signature.name, .nodes = &.{node} });
}

fn jsonValue(arena: Allocator, value: anytype) flow.FlowError!Json {
    const bytes = try std.json.Stringify.valueAlloc(arena, value, .{});
    return std.json.parseFromSliceLeaky(Json, arena, bytes, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidFlow,
    };
}

test "lowered Markdown compiles through the native flow and preserves declaration ceilings" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var hosts = [_][]const u8{"api.example.test"};
    var prompt = "Prompt body".*;
    var signature = try lowerMarkdown(allocator, .{
        .name = "review",
        .effects = .{ .writes = &.{ "out/z", "out/a", "out/a" }, .mode = .expected, .tier = .compensable },
        .capabilities = &.{},
        .model = .{ .succession = &.{ "first", "second" } },
        .flows = &.{"helper"},
        .model_invocable = false,
        .budget = .{ .tokens = 100, .usd = 0.5, .on_exceeded = .park },
        .deadline = .{ .text = "30 minutes" },
        .sandbox = .{ .provider = .container, .network = .{ .allow = &hosts }, .cpus = 0.5 },
    }, &prompt);
    defer signature.deinit();
    hosts[0] = "other.example.test";
    @memset(&prompt, 'a');
    try std.testing.expectEqualStrings("api.example.test", signature.sandbox.?.network.?.allow[0]);
    try std.testing.expectEqualStrings("Prompt body", signature.prompt);
    try std.testing.expectEqual(.sandbox, std.meta.activeTag(signature.annotations.placement.?));
    try std.testing.expectEqual(@as(usize, 2), signature.annotations.effects.?.writes.len);
    try std.testing.expectEqualStrings("out/a", signature.annotations.effects.?.writes[0]);
    try std.testing.expect(!signature.model_invocable);

    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const payload = try wire.object(arena, &.{.{ .name = "args", .value = wire.str("review this") }});
    const declaration = signature.asFlow();
    const normalized = try declaration.encode_payload(declaration.context, arena, io, payload);
    var compiled = try declaration.body(declaration.context, allocator, io, .standard, normalized);
    defer compiled.deinit();
    const node = compiled.nodes[0];
    try std.testing.expectEqualStrings("review", compiled.flow);
    try std.testing.expectEqual(.compensable, node.material.kind);
    try std.testing.expectEqual(.expected, node.effects.boundary_mode);
    try std.testing.expectEqualStrings("review this", node.material.inputs[0].literal.?.object.get("args").?.string);
    try std.testing.expectEqual(@as(usize, 0), node.material.body.object.get("capabilityCeiling").?.array.items.len);
    try std.testing.expectEqualStrings(
        "flows/core/Placement/Sandbox",
        node.material.placement.?.object.get("_tag").?.string,
    );
    const invalid_payload = declaration.encode_payload(declaration.context, arena, io, .null);
    try std.testing.expectError(error.InvalidPayload, invalid_payload);

    const launch = try signature.launchOptions(arena, .{
        .execution_id = "run",
        .flow = "ignored",
        .payload = normalized,
        .ceilings = &.{&.{"fs:read:*"}},
    });
    try std.testing.expectEqualStrings("review", launch.flow);
    try std.testing.expectEqual(@as(?i64, 1_800_000), launch.deadline_ms);
    try std.testing.expectEqual(@as(usize, 2), launch.ceilings.len);
    try std.testing.expectEqual(@as(usize, 0), launch.ceilings[1].len);
}

test "annotation and collaborator copies preserve limits and keep priority out of step keys" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var signature = try lowerMarkdown(allocator, .{
        .name = "review",
        .budget = .{ .tokens = 10 },
        .deadline = .{ .milliseconds = 90_000 },
        .flows = &.{"first"},
    }, "Prompt");
    defer signature.deinit();
    var high = try signature.annotate(allocator, .{ .priority = 3 });
    defer high.deinit();
    var helpers = [_][]const u8{"new helper"};
    var rebuilt = try high.withFlows(allocator, &helpers);
    defer rebuilt.deinit();
    helpers[0] = "mutated";
    try std.testing.expectEqualStrings("first", signature.flows[0]);
    try std.testing.expectEqualStrings("new helper", rebuilt.flows[0]);
    try std.testing.expectEqual(@as(?u64, 10), rebuilt.budget.?.tokens);
    try std.testing.expectEqual(@as(?f64, 90_000), rebuilt.deadline_ms);
    try std.testing.expectEqualStrings("smart", rebuilt.model.seat);

    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const payload = try wire.object(scratch.allocator(), &.{.{ .name = "args", .value = wire.str("") }});
    const flow_original = signature.asFlow();
    var first = try flow_original.body(flow_original.context, allocator, io, .standard, payload);
    defer first.deinit();
    const flow_high = high.asFlow();
    var next = try flow_high.body(flow_high.context, allocator, io, .standard, payload);
    defer next.deinit();
    try std.testing.expectEqual(first.nodes[0].key, next.nodes[0].key);
    try std.testing.expectEqual(@as(i64, 3), next.nodes[0].priority);
    try std.testing.expect(first.nodes[0].material.body.object.get("capabilityCeiling") == null);
    try std.testing.expectEqual(.irreversible, first.nodes[0].material.kind);
}

// The pinned Flow.annotate at smithers 22e35152356d4d1a9f46e8e93a26be620af7a1a6
// keeps a custom key through within and withFlows, and builds the same graph
// apart from the identities it generates for each build.
test "custom annotations survive every combinator and leave the plan unchanged" {
    const Bank = annotation_bag.Key("test/Flow/Bank", struct { bank: []const u8 });
    const Attempts = annotation_bag.Reference("test/Flow/Attempts", u32, 7);
    const Fixture = struct {
        fn run(allocator: Allocator) !void {
            const io = std.testing.io;
            var original = try lowerMarkdown(allocator, .{
                .name = "review",
                .capabilities = &.{"fs:read:*"},
                .flows = &.{"helper"},
            }, "Prompt");
            defer original.deinit();
            var name = "one".*;
            var annotated = try original.annotateCustom(allocator, Bank, .{ .bank = &name });
            defer annotated.deinit();
            name = "two".*;

            var counted = try annotated.annotateCustom(allocator, Attempts, 5);
            defer counted.deinit();
            var placed = try counted.within(allocator, .{ .sandbox = .{} });
            defer placed.deinit();
            var rebound = try placed.withFlows(allocator, &.{"other"});
            defer rebound.deinit();
            try std.testing.expectEqual(null, original.custom.getOption(Bank));
            try std.testing.expectEqual(@as(?u32, 7), annotated.custom.getOption(Attempts));
            try std.testing.expectEqualStrings("one", rebound.custom.getOption(Bank).?.bank);
            try std.testing.expectEqual(@as(?u32, 5), rebound.custom.getOption(Attempts));
            try std.testing.expectEqualStrings("fs:read:*", rebound.annotations.capabilities.?[0]);
            try std.testing.expect(rebound.annotations.placement.? == .sandbox);

            var scratch: std.heap.ArenaAllocator = .init(allocator);
            defer scratch.deinit();
            const payload = try wire.object(scratch.allocator(), &.{.{ .name = "args", .value = wire.str("") }});
            var first = try planBody(&original, allocator, io, .standard, payload);
            defer first.deinit();
            var second = try planBody(&counted, allocator, io, .standard, payload);
            defer second.deinit();
            try std.testing.expectEqualStrings(first.plan_id, second.plan_id);
            try std.testing.expectEqual(first.nodes[0].key, second.nodes[0].key);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Fixture.run, .{});
}

test "markdown construction refuses malformed budgets and conflicting sandbox placement" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.InvalidBudget, lowerMarkdown(allocator, .{
        .name = "fixture",
        .budget = .{ .usd = std.math.inf(f64) },
    }, ""));
    try std.testing.expectError(error.BudgetRequiresCeiling, lowerMarkdown(allocator, .{
        .name = "fixture",
        .budget = .{ .on_exceeded = .warn },
    }, ""));
    try std.testing.expectError(error.InvalidSandbox, lowerMarkdown(allocator, .{
        .name = "fixture",
        .sandbox = .{ .provider = .container, .memory_mib = 0 },
    }, ""));
    try std.testing.expectError(error.SandboxPlacementConflict, lowerMarkdown(allocator, .{
        .name = "fixture",
        .placement = .local,
        .sandbox = .{ .provider = .container },
    }, ""));
}

test "skill lowering only forwards the intrinsically typed declarations" {
    const Fixture = struct {
        fn parse(_: ?*anyopaque, arena: Allocator, _: std.Io, _: []const u8) skill.ParserError!Json {
            return wire.object(arena, &.{
                .{ .name = "name", .value = wire.str("fixture-skill") },
                .{ .name = "description", .value = wire.str("Use the fixture") },
                .{ .name = "allowed-tools", .value = wire.str("read search") },
                .{ .name = "model", .value = wire.str("ignored extra") },
                .{ .name = "placement", .value = wire.str("client") },
            });
        }
    };
    const parser: FrontmatterParser = .{ .context = null, .parse = Fixture.parse };
    const source = "---\nfixture metadata\n---\nPreserved prompt\n";
    var signature = (try lowerSkill(std.testing.allocator, std.testing.io, parser, source)).ok;
    defer signature.deinit();
    try std.testing.expectEqualStrings("fixture-skill", signature.name);
    try std.testing.expectEqualStrings("Preserved prompt\n", signature.prompt);
    try std.testing.expectEqualStrings("smart", signature.model.seat);
    try std.testing.expectEqualStrings("search", signature.flows[1]);
    try std.testing.expect(signature.annotations.placement == null);
}
