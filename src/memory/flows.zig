//! Host-bound remember and recall operations with explicit flow policy.
const std = @import("std");
const effects = @import("../core/effects.zig");
const model = @import("model.zig");
const namespace = @import("namespace.zig");
const facts = @import("facts.zig");
const projection = @import("semantic_projection.zig");
const recall_model = @import("recall.zig");
const with_memory = @import("with_memory.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Error = model.Error;
pub const remember_name = "remember";
pub const recall_name = "recall";
pub const remember_description = "Persist a memory record in a named bank.";
pub const recall_description = "Recall advisory memory rows from named banks.";
pub const max_remember_key_bytes = 1024;
pub const max_remember_text_bytes = recall_model.max_query_bytes;
pub const reserved_remember_tag_prefix = "source:";
pub const remember_effects: effects.Declaration = .{
    .reads = &.{"memory/**"},
    .writes = &.{"memory/**"},
    .mode = .expected,
    .on_conflict = .serialize,
    .tier = .irreversible,
};
pub const recall_effects: effects.Declaration = .{
    .reads = &.{"memory/**"},
    .mode = .expected,
    .on_conflict = .fail,
    .tier = .sealed,
};

pub const RememberInput = struct {
    bank: []const u8,
    key: []const u8,
    text: []const u8,
    tags: []const []const u8 = &.{},
    ttl_ms: ?i64 = null,

    pub fn validate(input: RememberInput) Error!void {
        _ = try recall_model.validate(.{ .banks = &.{input.bank}, .query = input.text });
        try model.requireId(input.key);
        if (input.key.len > max_remember_key_bytes or !std.unicode.utf8ValidateSlice(input.text)) return error.InvalidArgument;
        if (input.ttl_ms) |ttl| if (!model.validTime(ttl)) return error.InvalidArgument;
        try namespace.validateTags(input.tags);
        for (input.tags) |tag| if (std.mem.startsWith(u8, tag, reserved_remember_tag_prefix)) return error.InvalidTag;
    }
};

/// The result key borrows the admitted input.
pub const RememberOutput = struct { key: []const u8 };
pub const RecallInput = recall_model.Input;
pub const RecallOutput = recall_model.Output;

pub const FactWriter = struct {
    context: ?*const anyopaque,
    put: *const fn (?*const anyopaque, Allocator, Io, facts.PutFactInput) Error!void,

    pub fn fromStore(store: *const facts.Store) FactWriter {
        return .{ .context = store, .put = writeFact };
    }

    pub fn fromProjectedStore(store: *const projection.Store) FactWriter {
        return .{ .context = store, .put = writeProjected };
    }

    fn writeFact(context: ?*const anyopaque, allocator: Allocator, io: Io, input: facts.PutFactInput) Error!void {
        const store: *const facts.Store = @ptrCast(@alignCast(context orelse return error.Store));
        try io.checkCancel();
        return store.putFact(allocator, input);
    }

    fn writeProjected(context: ?*const anyopaque, allocator: Allocator, io: Io, input: facts.PutFactInput) Error!void {
        const store: *const projection.Store = @ptrCast(@alignCast(context orelse return error.Store));
        try io.checkCancel();
        return store.putFact(allocator, input);
    }
};

pub fn runRememberWith(writer: FactWriter, allocator: Allocator, io: Io, provenance: std.json.Value, input: RememberInput) Error!RememberOutput {
    try input.validate();
    const identity = try namespace.resolveIdentity(.{ .bank = input.bank });
    var value: std.json.ObjectMap = .empty;
    defer value.deinit(allocator);
    try value.put(allocator, "content", .{ .string = input.text });
    try writer.put(writer.context, allocator, io, .{
        .namespace = .{ .namespace = identity },
        .key = input.key,
        .value = .{ .object = value },
        .tags = input.tags,
        .ttl_ms = input.ttl_ms,
        .provenance = provenance,
    });
    return .{ .key = input.key };
}

pub const Handlers = struct {
    policy: ?with_memory.Policy,
    writer: FactWriter,
    reader: recall_model.Service,
    provenance: std.json.Value = .{ .object = .empty },

    pub fn forDeclaration(declaration: *const with_memory.Declaration, writer: FactWriter, reader: recall_model.Service, provenance: std.json.Value) Handlers {
        return .{ .policy = declaration.policy, .writer = writer, .reader = reader, .provenance = provenance };
    }

    pub fn remember(handlers: Handlers, allocator: Allocator, io: Io, input: RememberInput) Error!RememberOutput {
        const policy = handlers.policy orelse return error.InvalidNamespace;
        if (policy.retain == .never) return .{ .key = input.key };
        try policy.requireBank(input.bank);
        return runRememberWith(handlers.writer, allocator, io, handlers.provenance, input);
    }

    pub fn recall(handlers: Handlers, allocator: Allocator, io: Io, input: RecallInput) Error!RecallOutput {
        const policy = handlers.policy orelse return error.InvalidNamespace;
        if (policy.recall == .none) return recall_model.capRecallResults(allocator, &.{}, policy.max_tokens);
        var bounded = input;
        if (input.banks.len == 0) bounded.banks = policy.banks;
        for (bounded.banks) |bank| try policy.requireBank(bank);
        bounded.max_tokens = @min(input.max_tokens orelse policy.max_tokens, policy.max_tokens);
        return handlers.reader.recall(handlers.reader.context, allocator, io, bounded);
    }
};

test "memory bindings apply namespace policy and veto reserved source tags before invoking services" {
    const Fixture = struct {
        writes: usize = 0,
        recalls: usize = 0,

        fn put(context: ?*const anyopaque, _: Allocator, _: Io, input: facts.PutFactInput) Error!void {
            const fixture: *@This() = @ptrCast(@alignCast(@constCast(context.?)));
            if (input.namespace.namespace.kind != .flow or !std.mem.eql(u8, input.namespace.namespace.id, "main")) return error.Store;
            if (!std.mem.eql(u8, input.value.object.get("content").?.string, "remember text") or
                !input.provenance.object.contains("fixture")) return error.Store;
            fixture.writes += 1;
        }

        fn get(context: ?*const anyopaque, allocator: Allocator, _: Io, input: RecallInput) Error!RecallOutput {
            const fixture: *@This() = @ptrCast(@alignCast(@constCast(context.?)));
            if (input.banks.len != 1 or !std.mem.eql(u8, input.banks[0], "flow-main") or input.max_tokens != 80) return error.Store;
            fixture.recalls += 1;
            return recall_model.capRecallResults(allocator, &.{}, input.max_tokens.?);
        }
    };
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture: Fixture = .{};
    var provenance: std.json.ObjectMap = .empty;
    defer provenance.deinit(allocator);
    try provenance.put(allocator, "fixture", .{ .string = "run-origin" });
    var handlers: Handlers = .{
        .policy = .{ .banks = &.{"flow-main"}, .max_tokens = 80 },
        .writer = .{ .context = &fixture, .put = Fixture.put },
        .reader = .{ .context = &fixture, .recall = Fixture.get },
        .provenance = .{ .object = provenance },
    };
    _ = try handlers.remember(allocator, io, .{ .bank = "main", .key = "item", .text = "remember text" });
    try std.testing.expectError(error.InvalidTag, handlers.remember(allocator, io, .{ .bank = "main", .key = "item", .text = "", .tags = &.{"source:eval"} }));
    try std.testing.expectError(error.InvalidNamespace, handlers.remember(allocator, io, .{ .bank = "user-main", .key = "item", .text = "" }));
    var recalled = try handlers.recall(allocator, io, .{ .banks = &.{}, .query = "question", .max_tokens = 120 });
    defer recalled.deinit();
    handlers.policy.?.retain = .never;
    handlers.policy.?.recall = .none;
    const dropped = try handlers.remember(allocator, io, .{ .bank = "foreign", .key = "untouched", .text = "" });
    try std.testing.expectEqualStrings("untouched", dropped.key);
    var empty = try handlers.recall(allocator, io, .{ .banks = &.{"foreign"}, .query = "question" });
    defer empty.deinit();
    try std.testing.expectEqual(@as(usize, 0), empty.value.len);
    try std.testing.expectEqual(@as(usize, 1), fixture.writes);
    try std.testing.expectEqual(@as(usize, 1), fixture.recalls);
}
