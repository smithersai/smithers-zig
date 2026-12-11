//! Headless, append-only conversation state and pinned chat wire contracts.
const std = @import("std");
const codec = @import("codec.zig");
const json = @import("../rpc/json.zig");

const Allocator = std.mem.Allocator;
pub const Error = Allocator.Error || error{InvalidPayload};
pub const Status = enum {
    posted,
    streaming,
    complete,
    failed,

    pub fn terminal(status: Status) bool {
        return status == .complete or status == .failed;
    }
};
pub const Role = enum { user, assistant };
pub const Failure = enum { quota, rate_limited, model_error, empty, abandoned, unfinished };
pub const max_summary_length = 96;
pub const max_mark_length = 512;
pub const max_parts = 64;
pub const max_label_length = 256;
pub const max_body_length = 32_000;
pub const max_body_wire_bytes = max_body_length * 6 + 2;
pub const max_data_length = 16_384;
pub const max_admitted_position = 1 << 50;

pub const Source = struct { viewId: []const u8, event: []const u8 };
pub const Part = struct {
    id: []const u8,
    kind: enum { step },
    flow: []const u8,
    status: enum { running, done, failed },
};
pub const Origin = struct {
    role: ?Role = null,
    questionId: ?[]const u8 = null,
    position: ?u64 = null,
    createdAt: ?[]const u8 = null,
    source: ?Source = null,
    data: ?[]const u8 = null,

    pub fn place(origin: Origin) ?u64 {
        const position = origin.position orelse return null;
        return if (position <= max_admitted_position) position else null;
    }
};
pub const Run = struct {
    parts: ?[]const Part = null,
    failure: ?Failure = null,
    modelId: ?[]const u8 = null,
    stopReason: ?[]const u8 = null,
    inputTokens: ?u64 = null,
    outputTokens: ?u64 = null,
};
pub const Notes = struct {
    summary: ?[]const u8 = null,
    summaryRevision: ?[]const u8 = null,
    phase: ?[]const u8 = null,
    arc: ?[]const u8 = null,
    updatedAt: ?[]const u8 = null,
    noteVersion: ?u64 = null,
};
pub const Metadata = struct {
    run: Run = .{},
    notes: Notes = .{},

    fn merged(old: Metadata, patch: Metadata) Metadata {
        return .{ .run = mergeGroup(Run, old.run, patch.run), .notes = mergeGroup(Notes, old.notes, patch.notes) };
    }
};
pub const Message = struct {
    id: []const u8,
    author: []const u8,
    body: []const u8,
    status: Status,
    hub_seq: i64,
    origin: Origin = .{},
    metadata: Metadata = .{},

    pub fn jsonStringify(message: Message, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        try stream.beginObject();
        try writeFields(stream, .{ .id = message.id, .author = message.author, .body = message.body, .status = message.status, .hubSeq = message.hub_seq });
        try writeFields(stream, message.origin);
        try writeMetadata(stream, message.metadata);
        try stream.endObject();
    }
};
pub const Post = struct { id: []const u8, author: []const u8, body: []const u8, origin: Origin = .{}, metadata: Metadata = .{} };
pub const StatusChange = struct { id: []const u8, status: Status };
pub const MetadataChange = struct { id: []const u8, patch: Metadata };
pub const BodyWrite = struct { id: []const u8, author: []const u8, body: []const u8 };
pub const BodyChange = struct { id: []const u8, body: []const u8 };

pub const Command = union(enum) {
    PostMessage: Post,
    UpdateMessageStatus: StatusChange,
    UpdateMessageMetadata: MetadataChange,
    UpdateMessageBody: BodyWrite,

    pub fn read(allocator: Allocator, input: codec.Json) codec.DecodeError!Command {
        const record = try json.object(input);
        const tag = std.meta.stringToEnum(std.meta.Tag(Command), try json.field(record, "_tag")) orelse return error.InvalidPayload;
        const id = try json.field(record, "messageId");
        const command: Command = switch (tag) {
            .PostMessage => .{ .PostMessage = try readPost(allocator, record, id) },
            .UpdateMessageStatus => .{ .UpdateMessageStatus = .{ .id = id, .status = try codec.read(Status, allocator, try json.require(record, "status")) } },
            .UpdateMessageMetadata => .{ .UpdateMessageMetadata = .{ .id = id, .patch = try readMetadata(allocator, record) } },
            .UpdateMessageBody => .{ .UpdateMessageBody = .{ .id = id, .author = try json.field(record, "author"), .body = try json.field(record, "body") } },
        };
        try command.validate();
        return command;
    }

    /// `read` admits nested arrays in the supplied arena. `decode` owns such an arena.
    pub fn decode(allocator: Allocator, input: []const u8, limits: codec.Limits) codec.DecodeError!std.json.Parsed(Command) {
        return parse(Command, allocator, input, limits);
    }

    pub fn jsonStringify(command: Command, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        try stream.beginObject();
        try writeFields(stream, .{ ._tag = @tagName(command) });
        switch (command) {
            .PostMessage => |post| try writePost(stream, "messageId", post),
            .UpdateMessageStatus => |update| try writeFields(stream, .{ .messageId = update.id, .status = update.status }),
            .UpdateMessageMetadata => |update| {
                try writeFields(stream, .{ .messageId = update.id });
                try writeMetadata(stream, update.patch);
            },
            .UpdateMessageBody => |update| try writeFields(stream, .{ .messageId = update.id, .author = update.author, .body = update.body }),
        }
        try stream.endObject();
    }

    fn validate(command: Command) error{InvalidPayload}!void {
        switch (command) {
            .PostMessage => |post| {
                try validateBody(post.body);
                try validateOrigin(post.origin);
                try validateMetadata(post.metadata);
            },
            .UpdateMessageStatus => {},
            .UpdateMessageMetadata => |update| try validateMetadata(update.patch),
            .UpdateMessageBody => |update| try validateBody(update.body),
        }
    }
};

pub const Event = union(enum) {
    MessagePosted: Post,
    MessageStatusUpdated: StatusChange,
    MessageMetadataUpdated: MetadataChange,
    MessageBodyUpdated: BodyChange,

    pub fn read(allocator: Allocator, input: codec.Json) codec.DecodeError!Event {
        const record = try json.object(input);
        const tag = std.meta.stringToEnum(std.meta.Tag(Event), try json.field(record, "_tag")) orelse return error.InvalidPayload;
        const id = try json.field(record, "id");
        const event: Event = switch (tag) {
            .MessagePosted => .{ .MessagePosted = try readPost(allocator, record, id) },
            .MessageStatusUpdated => .{ .MessageStatusUpdated = .{ .id = id, .status = try codec.read(Status, allocator, try json.require(record, "status")) } },
            .MessageMetadataUpdated => .{ .MessageMetadataUpdated = .{ .id = id, .patch = try readMetadata(allocator, record) } },
            .MessageBodyUpdated => .{ .MessageBodyUpdated = .{ .id = id, .body = try json.field(record, "body") } },
        };
        try event.validate();
        return event;
    }

    pub fn decode(allocator: Allocator, input: []const u8, limits: codec.Limits) codec.DecodeError!std.json.Parsed(Event) {
        return parse(Event, allocator, input, limits);
    }

    pub fn jsonStringify(event: Event, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        try stream.beginObject();
        try writeFields(stream, .{ ._tag = @tagName(event) });
        switch (event) {
            .MessagePosted => |post| try writePost(stream, "id", post),
            .MessageStatusUpdated => |update| try writeFields(stream, update),
            .MessageMetadataUpdated => |update| {
                try writeFields(stream, .{ .id = update.id });
                try writeMetadata(stream, update.patch);
            },
            .MessageBodyUpdated => |update| try writeFields(stream, update),
        }
        try stream.endObject();
    }

    fn validate(event: Event) error{InvalidPayload}!void {
        switch (event) {
            .MessagePosted => |post| {
                if (!std.unicode.utf8ValidateSlice(post.body)) return error.InvalidPayload;
                try validateOrigin(post.origin);
                try validateMetadata(post.metadata);
            },
            .MessageStatusUpdated => {},
            .MessageMetadataUpdated => |update| try validateMetadata(update.patch),
            .MessageBodyUpdated => |update| try validateBody(update.body),
        }
    }
};
pub const Refusal = enum { message_conflict, message_missing, terminal_status, terminal_metadata, body_question, body_author, terminal_body, body_conflict };
pub const Decision = union(enum) {
    Accepted: ?Event,
    Refused: Refusal,

    pub fn jsonStringify(decision: Decision, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        switch (decision) {
            .Accepted => |event| {
                if (event) |payload| return stream.write(.{ ._tag = "Accepted", .events = @as([]const Event, &.{payload}) });
                try stream.write(.{ ._tag = "Accepted", .events = @as([]const Event, &.{}) });
            },
            .Refused => |reason| try stream.write(.{ ._tag = "Refused", .reason = reason }),
        }
    }
};

const Stored = struct {
    arena: std.heap.ArenaAllocator,
    value: Message,

    fn init(allocator: Allocator, source: Message) Error!Stored {
        if (!std.unicode.utf8ValidateSlice(source.id) or !std.unicode.utf8ValidateSlice(source.author)) return error.InvalidPayload;
        var arena: std.heap.ArenaAllocator = .init(allocator);
        errdefer arena.deinit();
        const scratch = arena.allocator();
        var value = source;
        value.id = try scratch.dupe(u8, source.id);
        value.author = try scratch.dupe(u8, source.author);
        value.body = try scratch.dupe(u8, source.body);
        value.origin = try own(Origin, scratch, source.origin);
        value.metadata = try own(Metadata, scratch, source.metadata);
        return .{ .arena = arena, .value = value };
    }
};

pub const Chat = struct {
    allocator: Allocator,
    messages: std.ArrayList(Stored) = .empty,

    pub fn init(allocator: Allocator) Chat {
        return .{ .allocator = allocator };
    }

    pub fn deinit(chat: *Chat) void {
        for (chat.messages.items) |*message| message.arena.deinit();
        chat.messages.deinit(chat.allocator);
        chat.* = undefined;
    }

    pub fn clone(chat: *const Chat, allocator: Allocator) Error!Chat {
        var copy: Chat = .init(allocator);
        errdefer copy.deinit();
        try copy.messages.ensureTotalCapacity(allocator, chat.count());
        for (chat.messages.items) |record| copy.messages.appendAssumeCapacity(try Stored.init(allocator, record.value));
        return copy;
    }

    pub fn count(chat: *const Chat) usize {
        return chat.messages.items.len;
    }

    /// The message borrows the chat until its next mutation.
    pub fn at(chat: *const Chat, index: usize) ?*const Message {
        return if (index < chat.count()) &chat.messages.items[index].value else null;
    }

    pub fn findMessage(chat: *const Chat, id: []const u8) ?*const Message {
        for (chat.messages.items) |*record| {
            if (equal(record.value.id, id)) return &record.value;
        }
        return null;
    }

    /// Decides an admitted command. Accepted events borrow command data.
    pub fn decide(chat: *const Chat, command: Command) Decision {
        const id = switch (command) {
            inline else => |input| input.id,
        };
        const existing = chat.findMessage(id);
        const unchanged: Decision = .{ .Accepted = null };
        const missing: Decision = .{ .Refused = .message_missing };
        switch (command) {
            .PostMessage => |post| {
                const message = existing orelse return .{ .Accepted = .{ .MessagePosted = post } };
                if (equal(message.author, post.author) and equal(message.body, post.body) and
                    equal(message.origin, post.origin) and equal(message.metadata, message.metadata.merged(post.metadata))) return unchanged;
                return .{ .Refused = .message_conflict };
            },
            .UpdateMessageStatus => |update| {
                const message = existing orelse return missing;
                if (message.status == update.status) return unchanged;
                if (message.status.terminal()) return .{ .Refused = .terminal_status };
                return .{ .Accepted = .{ .MessageStatusUpdated = update } };
            },
            .UpdateMessageMetadata => |update| {
                const message = existing orelse return missing;
                const after = message.metadata.merged(update.patch);
                if (equal(message.metadata, after)) return unchanged;
                if (message.status.terminal() and !equal(message.metadata.run, after.run)) return .{ .Refused = .terminal_metadata };
                if (message.metadata.notes.noteVersion) |current| {
                    if (update.patch.notes.noteVersion) |incoming| if (incoming <= current) return unchanged;
                }
                return .{ .Accepted = .{ .MessageMetadataUpdated = update } };
            },
            .UpdateMessageBody => |update| {
                const message = existing orelse return missing;
                if (message.origin.role == .user) return .{ .Refused = .body_question };
                if (!equal(message.author, update.author)) return .{ .Refused = .body_author };
                if (std.mem.startsWith(u8, message.body, update.body)) return unchanged;
                if (message.status.terminal()) return .{ .Refused = .terminal_body };
                if (!std.mem.startsWith(u8, update.body, message.body)) return .{ .Refused = .body_conflict };
                return .{ .Accepted = .{ .MessageBodyUpdated = .{ .id = update.id, .body = update.body } } };
            },
        }
    }

    pub fn apply(chat: *Chat, hub_seq: i64, command: Command) Error!Decision {
        try command.validate();
        const decision = chat.decide(command);
        if (decision == .Accepted) {
            if (decision.Accepted) |event| try chat.evolve(hub_seq, event);
        }
        return decision;
    }

    /// Folds a committed event. Optimistic posts use sequence zero.
    pub fn evolve(chat: *Chat, hub_seq: i64, event: Event) Error!void {
        try event.validate();
        switch (event) {
            .MessagePosted => |post| {
                if (hub_seq < -codec.max_safe_integer or hub_seq > codec.max_safe_integer) return error.InvalidPayload;
                try chat.append(.{ .id = post.id, .author = post.author, .body = post.body, .status = .posted, .hub_seq = hub_seq, .origin = post.origin, .metadata = post.metadata });
            },
            .MessageStatusUpdated => |update| {
                for (chat.messages.items) |*record| {
                    if (equal(record.value.id, update.id)) record.value.status = update.status;
                }
            },
            .MessageMetadataUpdated => |update| try chat.replace(.{ .metadata = update }),
            .MessageBodyUpdated => |update| try chat.replace(.{ .body = update }),
        }
    }

    fn append(chat: *Chat, message: Message) Error!void {
        var record = try Stored.init(chat.allocator, message);
        errdefer record.arena.deinit();
        try chat.messages.append(chat.allocator, record);
    }

    const Update = union(enum) { metadata: MetadataChange, body: BodyChange };
    fn replace(chat: *Chat, update: Update) Error!void {
        const id = switch (update) {
            inline else => |body| body.id,
        };
        const Replacement = struct { index: usize, record: Stored };
        var replacements: std.ArrayList(Replacement) = .empty;
        defer replacements.deinit(chat.allocator);
        errdefer for (replacements.items) |*item| item.record.arena.deinit();
        for (chat.messages.items, 0..) |entry, index| {
            var message = entry.value;
            if (!equal(message.id, id)) continue;
            switch (update) {
                .metadata => |patch| message.metadata = message.metadata.merged(patch.patch),
                .body => |body| message.body = body.body,
            }
            var stored = try Stored.init(chat.allocator, message);
            errdefer stored.arena.deinit();
            try replacements.append(chat.allocator, .{ .index = index, .record = stored });
        }
        for (replacements.items) |replacement| {
            const previous = &chat.messages.items[replacement.index];
            previous.arena.deinit();
            previous.* = replacement.record;
        }
    }

    /// Returns a caller-owned position per stored message in append order.
    pub fn places(chat: *const Chat, allocator: Allocator) Allocator.Error![]u64 {
        const out = try allocator.alloc(u64, chat.count());
        errdefer allocator.free(out);
        var questions: std.StringHashMapUnmanaged(?u64) = .empty;
        defer questions.deinit(allocator);
        var floor: u64 = 0;
        for (chat.messages.items, out) |record, *anchor| {
            const message = record.value;
            const question = hasOwnerPrefix(message, "person:question:");
            const position = message.origin.place();
            if (question) {
                const found = try questions.getOrPut(allocator, message.id);
                if (!found.found_existing) found.value_ptr.* = position;
            }
            const committed: u64 = @intCast(@max(0, message.hub_seq));
            const placed = if (question or hasOwnerPrefix(message, "answer:")) position else null;
            anchor.* = placed orelse @max(committed, floor);
            const reach: u64 = if (question and position != null) 2 else 1;
            floor = @max(floor, anchor.* +| reach);
        }
        for (chat.messages.items, out) |record, *anchor| {
            const message = record.value;
            if (!hasOwnerPrefix(message, "answer:") or message.origin.place() != null) continue;
            const question = message.origin.questionId orelse continue;
            if (questions.get(question) orelse null) |position| anchor.* = position + 1;
        }
        return out;
    }

    pub fn decode(allocator: Allocator, input: []const u8, limits: codec.Limits) codec.DecodeError!Chat {
        const doc = try json.parse(allocator, input, limits);
        defer doc.deinit();
        const values = try json.require(try json.object(doc.value), "messages");
        if (values != .array) return error.InvalidPayload;
        var state: Chat = .init(allocator);
        errdefer state.deinit();
        try state.messages.ensureTotalCapacity(allocator, values.array.items.len);
        for (values.array.items) |value| {
            const record = try json.object(value);
            const scratch = doc.arena.allocator();
            const post = try readPost(scratch, record, try json.field(record, "id"));
            try validateOrigin(post.origin);
            try validateMetadata(post.metadata);
            try state.append(.{
                .id = post.id,
                .author = post.author,
                .body = post.body,
                .status = try codec.read(Status, scratch, try json.require(record, "status")),
                .hub_seq = try json.integer(try json.require(record, "hubSeq")),
                .origin = post.origin,
                .metadata = post.metadata,
            });
        }
        return state;
    }

    pub fn jsonStringify(chat: Chat, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        try stream.beginObject();
        try stream.objectField("messages");
        try stream.beginArray();
        for (chat.messages.items) |record| try stream.write(record.value);
        try stream.endArray();
        try stream.endObject();
    }
};

pub fn questionOwner(allocator: Allocator, id: []const u8) Allocator.Error![]u8 {
    return std.fmt.allocPrint(allocator, "person:question:{s}", .{id});
}
pub fn answerOwner(allocator: Allocator, id: []const u8) Allocator.Error![]u8 {
    return std.fmt.allocPrint(allocator, "answer:{s}", .{id});
}
pub fn isBridged(message: Message) bool {
    return hasOwnerPrefix(message, "person:question:") or hasOwnerPrefix(message, "answer:");
}
fn hasOwnerPrefix(message: Message, prefix: []const u8) bool {
    return std.mem.startsWith(u8, message.author, prefix) and equal(message.author[prefix.len..], message.id);
}

fn parse(comptime T: type, allocator: Allocator, input: []const u8, limits: codec.Limits) codec.DecodeError!std.json.Parsed(T) {
    const doc = try json.parse(allocator, input, limits);
    errdefer doc.deinit();
    return .{ .arena = doc.arena, .value = try T.read(doc.arena.allocator(), doc.value) };
}
fn readPost(allocator: Allocator, record: json.Object, id: []const u8) codec.DecodeError!Post {
    return .{
        .id = id,
        .author = try json.field(record, "author"),
        .body = try json.field(record, "body"),
        .origin = try readGroup(Origin, allocator, record),
        .metadata = try readMetadata(allocator, record),
    };
}
fn readMetadata(allocator: Allocator, record: json.Object) codec.DecodeError!Metadata {
    return .{ .run = try readGroup(Run, allocator, record), .notes = try readGroup(Notes, allocator, record) };
}
fn readGroup(comptime T: type, allocator: Allocator, record: json.Object) codec.DecodeError!T {
    inline for (@typeInfo(T).@"struct".field_names) |name| {
        if (record.get(name)) |value| if (value == .null) return error.InvalidPayload;
    }
    return codec.read(T, allocator, .{ .object = record });
}
fn writePost(stream: *std.json.Stringify, id_field: []const u8, post: Post) std.Io.Writer.Error!void {
    try stream.objectField(id_field);
    try stream.write(post.id);
    try writeFields(stream, .{ .author = post.author, .body = post.body });
    try writeFields(stream, post.origin);
    try writeMetadata(stream, post.metadata);
}
fn writeMetadata(stream: *std.json.Stringify, metadata: Metadata) std.Io.Writer.Error!void {
    try writeFields(stream, metadata.run);
    try writeFields(stream, metadata.notes);
}
fn writeFields(stream: *std.json.Stringify, record: anytype) std.Io.Writer.Error!void {
    const info = @typeInfo(@TypeOf(record)).@"struct";
    inline for (info.field_names, info.field_types) |name, T| {
        const item = @field(record, name);
        if (@typeInfo(T) != .optional or item != null) {
            try stream.objectField(name);
            try stream.write(item);
        }
    }
}

fn validateBody(body: []const u8) error{InvalidPayload}!void {
    if (!boundedText(body, max_body_length)) return error.InvalidPayload;
}
fn validateOrigin(origin: Origin) error{InvalidPayload}!void {
    if (!boundedText(origin.questionId, max_label_length) or !boundedText(origin.createdAt, max_label_length) or
        !boundedText(origin.data, max_data_length) or !boundedCount(origin.position)) return error.InvalidPayload;
    if (origin.source) |source| {
        if (!boundedText(source.viewId, max_label_length) or !boundedText(source.event, max_label_length)) return error.InvalidPayload;
    }
}
fn validateMetadata(metadata: Metadata) error{InvalidPayload}!void {
    const run = metadata.run;
    if (run.parts) |parts| {
        if (parts.len > max_parts) return error.InvalidPayload;
        for (parts) |part| {
            if (!boundedText(part.id, max_label_length) or !boundedText(part.flow, max_label_length)) return error.InvalidPayload;
        }
    }
    if (!boundedText(run.modelId, max_label_length) or !boundedText(run.stopReason, max_label_length) or
        !boundedCount(run.inputTokens) or !boundedCount(run.outputTokens)) return error.InvalidPayload;
    const notes = metadata.notes;
    if (!boundedText(notes.summary, max_summary_length) or !boundedText(notes.summaryRevision, max_label_length) or
        !boundedText(notes.phase, max_mark_length) or !boundedText(notes.arc, max_mark_length) or
        !boundedText(notes.updatedAt, max_label_length) or !boundedCount(notes.noteVersion)) return error.InvalidPayload;
}
fn boundedText(input: ?[]const u8, max: usize) bool {
    const text = input orelse return true;
    return text.len <= max * 3 and (json.utf16Length(text) orelse return false) <= max;
}
fn boundedCount(input: ?u64) bool {
    return (input orelse 0) <= codec.max_safe_integer;
}
fn mergeGroup(comptime T: type, old: T, patch: T) T {
    var result = old;
    inline for (@typeInfo(T).@"struct".field_names) |key| {
        if (@field(patch, key)) |value| @field(result, key) = value;
    }
    return result;
}
fn equal(a: anytype, b: @TypeOf(a)) bool {
    const T = @TypeOf(a);
    switch (@typeInfo(T)) {
        .optional => return if (a) |left| if (b) |right| equal(left, right) else false else b == null,
        .@"struct" => |info| {
            inline for (info.field_names) |name| {
                if (!equal(@field(a, name), @field(b, name))) return false;
            }
            return true;
        },
        .pointer => |ptr| {
            if (ptr.child == u8) return std.mem.eql(u8, a, b);
            if (a.len != b.len) return false;
            for (a, b) |left, right| if (!equal(left, right)) return false;
            return true;
        },
        else => return a == b,
    }
}
fn own(comptime T: type, allocator: Allocator, input: T) Allocator.Error!T {
    switch (@typeInfo(T)) {
        .optional => |optional| return if (input) |item| try own(optional.child, allocator, item) else null,
        .@"struct" => |info| {
            var output = input;
            inline for (info.field_names, info.field_types) |name, Field| @field(output, name) = try own(Field, allocator, @field(input, name));
            return output;
        },
        .pointer => |ptr| {
            if (ptr.child == u8) return allocator.dupe(u8, input);
            const items = try allocator.alloc(ptr.child, input.len);
            for (input, items) |item, *out| out.* = try own(ptr.child, allocator, item);
            return items;
        },
        else => return input,
    }
}

test "chat decisions, messages, and reading order agree with detailed Lean receipts" {
    const canonical = @import("../canonical.zig");
    const allocator = std.testing.allocator;
    // This projection retains the chat commands that reached decide in the
    // pinned 22e35152356d4d1a9f46e8e93a26be620af7a1a6 Lean 4.36 receipt.
    // Every accepted event is taken from the oracle's commit log at hubSeq.
    var lines = std.mem.tokenizeScalar(u8, @embedFile("fixtures/chat_lean_receipts.jsonl"), '\n');
    var traces: usize = 0;
    var decisions: usize = 0;
    while (lines.next()) |line| {
        traces += 1;
        const doc = try json.parse(allocator, line, .{});
        defer doc.deinit();
        const trace = try json.object(doc.value);
        const steps = try json.require(trace, "steps");
        try std.testing.expect(steps == .array);
        var chat: Chat = .init(allocator);
        defer chat.deinit();
        for (steps.array.items) |value| {
            decisions += 1;
            const step = try json.object(value);
            const command = try Command.read(doc.arena.allocator(), try json.require(step, "command"));
            const hub_seq = try json.integer(try json.require(step, "hubSeq"));
            const decision = try chat.apply(hub_seq, command);
            const bytes = try std.json.Stringify.valueAlloc(allocator, decision, .{});
            defer allocator.free(bytes);
            const parsed = try json.parse(allocator, bytes, .{});
            defer parsed.deinit();
            const actual = try canonical.serialize(allocator, parsed.value);
            defer allocator.free(actual);
            const expected = try canonical.serialize(allocator, try json.require(step, "decision"));
            defer allocator.free(expected);
            try std.testing.expectEqualStrings(expected, actual);
        }
        const actual_places = try chat.places(allocator);
        defer allocator.free(actual_places);
        const expected_places = try codec.read([]const u64, doc.arena.allocator(), try json.require(trace, "places"));
        try std.testing.expectEqualSlices(u64, expected_places, actual_places);
        const bytes = try std.json.Stringify.valueAlloc(allocator, chat, .{});
        defer allocator.free(bytes);
        const projection = try json.parse(allocator, bytes, .{});
        defer projection.deinit();
        const actual = try canonical.serialize(allocator, projection.value);
        defer allocator.free(actual);
        const final = try canonical.serialize(allocator, try json.require(trace, "final"));
        defer allocator.free(final);
        try std.testing.expectEqualStrings(final, actual);
        var restored = try Chat.decode(allocator, final, .{});
        defer restored.deinit();
        const restored_places = try restored.places(allocator);
        defer allocator.free(restored_places);
        try std.testing.expectEqualSlices(u64, actual_places, restored_places);
    }
    try std.testing.expectEqual(@as(usize, 20), traces);
    try std.testing.expectEqual(@as(usize, 91), decisions);
}

test "legacy bridge answers move after their question while untrusted positions do not set the floor" {
    const allocator = std.testing.allocator;
    var chat: Chat = .init(allocator);
    defer chat.deinit();
    _ = try chat.apply(1, .{ .PostMessage = .{ .id = "a", .author = "answer:a", .body = "reply", .origin = .{ .questionId = "q" } } });
    _ = try chat.apply(2, .{ .PostMessage = .{ .id = "x", .author = "viewer", .body = "other", .origin = .{ .position = 1000 } } });
    const before = try chat.places(allocator);
    defer allocator.free(before);
    try std.testing.expectEqualSlices(u64, &.{ 1, 2 }, before);
    _ = try chat.apply(3, .{ .PostMessage = .{ .id = "q", .author = "person:question:q", .body = "asked", .origin = .{ .role = .user, .position = 8 } } });
    _ = try chat.apply(4, .{ .PostMessage = .{ .id = "z", .author = "answer:z", .body = "high", .origin = .{ .position = max_admitted_position + 1 } } });
    const after = try chat.places(allocator);
    defer allocator.free(after);
    try std.testing.expectEqualSlices(u64, &.{ 9, 2, 8, 10 }, after);
    try std.testing.expectEqual(.body_question, chat.decide(.{ .UpdateMessageBody = .{ .id = "q", .author = "person:question:q", .body = "asked" } }).Refused);
}

test "terminal chat preserves the run and body while versioned notes stay writable" {
    const allocator = std.testing.allocator;
    var chat: Chat = .init(allocator);
    defer chat.deinit();
    const post: Command = .{ .PostMessage = .{ .id = "answer", .author = "agent", .body = "a", .metadata = .{ .run = .{ .modelId = "fixture" }, .notes = .{ .noteVersion = 1 } } } };
    _ = try chat.apply(1, post);
    try std.testing.expect(chat.decide(post).Accepted == null);
    try std.testing.expectEqual(.body_author, chat.decide(.{ .UpdateMessageBody = .{ .id = "answer", .author = "other", .body = "a" } }).Refused);
    try std.testing.expectEqual(.body_conflict, chat.decide(.{ .UpdateMessageBody = .{ .id = "answer", .author = "agent", .body = "drift" } }).Refused);
    _ = try chat.apply(2, .{ .UpdateMessageBody = .{ .id = "answer", .author = "agent", .body = "a result" } });
    _ = try chat.apply(3, .{ .UpdateMessageStatus = .{ .id = "answer", .status = .complete } });
    try std.testing.expectEqual(.terminal_body, chat.decide(.{ .UpdateMessageBody = .{ .id = "answer", .author = "agent", .body = "a result extra" } }).Refused);
    try std.testing.expect(chat.decide(.{ .UpdateMessageBody = .{ .id = "answer", .author = "agent", .body = "a" } }).Accepted == null);
    try std.testing.expectEqual(.terminal_status, chat.decide(.{ .UpdateMessageStatus = .{ .id = "answer", .status = .failed } }).Refused);
    const terminal = chat.decide(.{ .UpdateMessageMetadata = .{ .id = "answer", .patch = .{ .run = .{ .modelId = "other" }, .notes = .{ .noteVersion = 0 } } } });
    try std.testing.expectEqual(.terminal_metadata, terminal.Refused);
    _ = try chat.apply(4, .{ .UpdateMessageMetadata = .{ .id = "answer", .patch = .{ .notes = .{ .summary = "new", .noteVersion = 2 } } } });
    const stale = try chat.apply(5, .{ .UpdateMessageMetadata = .{ .id = "answer", .patch = .{ .notes = .{ .summary = "old", .noteVersion = 2 } } } });
    try std.testing.expect(stale.Accepted == null);
    const answer = chat.findMessage("answer").?;
    try std.testing.expectEqualStrings("new", answer.metadata.notes.summary.?);
    try std.testing.expectEqualStrings("fixture", answer.metadata.run.modelId.?);
    try std.testing.expectEqualStrings("a result", answer.body);
    try std.testing.expectEqual(@as(i64, 1), answer.hub_seq);
}

test "chat wire omits absent metadata and keeps previously unbounded posted bodies replayable" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.InvalidPayload, Command.decode(allocator, "{\"_tag\":\"PostMessage\",\"messageId\":\"n\",\"author\":\"a\",\"body\":\"b\",\"questionId\":null}", .{}));
    const input = "{\"_tag\":\"PostMessage\",\"messageId\":\"n\",\"author\":\"a\",\"body\":\"b\"}";
    const posted = try Command.decode(allocator, input, .{});
    defer posted.deinit();
    const wire = try std.json.Stringify.valueAlloc(allocator, posted.value, .{});
    defer allocator.free(wire);
    try std.testing.expectEqualStrings(input, wire);
    const large = try allocator.alloc(u8, max_body_length + 1);
    defer allocator.free(large);
    @memset(large, 'a');
    var chat: Chat = .init(allocator);
    defer chat.deinit();
    const legacy: Post = .{ .id = "legacy", .author = "agent", .body = large };
    try std.testing.expectError(error.InvalidPayload, chat.apply(1, .{ .PostMessage = legacy }));
    try chat.evolve(1, .{ .MessagePosted = legacy });
    try std.testing.expectEqual(max_body_length + 1, chat.at(0).?.body.len);
    try std.testing.expectError(error.InvalidPayload, chat.evolve(2, .{ .MessageBodyUpdated = .{ .id = "legacy", .body = large } }));
}

test "chat retains all messages when a replacement allocation fails" {
    const allocator = std.testing.allocator;
    var failing: std.testing.FailingAllocator = .init(allocator, .{});
    var chat: Chat = .init(failing.allocator());
    defer chat.deinit();
    try chat.evolve(1, .{ .MessagePosted = .{ .id = "a", .author = "b", .body = "one" } });
    try chat.evolve(2, .{ .MessagePosted = .{ .id = "a", .author = "b", .body = "two" } });
    failing.fail_index = failing.alloc_index + 2;
    try std.testing.expectError(error.OutOfMemory, chat.evolve(3, .{ .MessageBodyUpdated = .{ .id = "a", .body = "patch" } }));
    try std.testing.expectEqualStrings("one", chat.at(0).?.body);
    try std.testing.expectEqualStrings("two", chat.at(1).?.body);
}
