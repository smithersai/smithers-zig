//! The headless ask probe protocol, kept independent of process and model setup.
const std = @import("std");
const model = @import("model.zig");
const Allocator = std.mem.Allocator;
const Error = model.Error;
const Json = model.Json;

pub const fallback_seat = "openai:gpt-6.1-sol";
pub const usage = "usage: bun src/ask.ts \"<prompt>\" [seat]\n";

pub const Factory = struct {
    context: ?*anyopaque,
    prepare: *const fn (?*anyopaque, Allocator, std.Io) Error!Prepared,

    pub const Prepared = union(enum) {
        ready: struct { host: model.Host, default_seat: ?[]const u8 = null },
        refused: []const u8,
    };
};

pub const Record = struct {
    context: ?*anyopaque,
    reset: *const fn (?*anyopaque, std.Io) Error!void,
    append: *const fn (?*anyopaque, std.Io, []const u8) Error!void,
};

pub const Options = struct {
    prompt: ?[]const u8,
    seat: ?[]const u8 = null,
    clock: model.Clock,
    stdout: *std.Io.Writer,
    stderr: *std.Io.Writer,
    record: ?Record = null,
    max_line_bytes: usize = 4 * 1024 * 1024,
};

/// Prints complete non-delta event lines followed by the unchanged outcome.
pub fn run(allocator: Allocator, io: std.Io, factory: Factory, options: Options) Error!u8 {
    const prompt = options.prompt orelse {
        options.stderr.writeAll(usage) catch return error.OutputFailed;
        options.stderr.flush() catch return error.OutputFailed;
        return 2;
    };
    if (options.record) |record| try record.reset(record.context, io);

    var memory: std.heap.ArenaAllocator = .init(allocator);
    defer memory.deinit();
    const prepared = switch (try factory.prepare(factory.context, memory.allocator(), io)) {
        .ready => |ready| ready,
        .refused => |reason| {
            options.stderr.writeAll(reason) catch return error.OutputFailed;
            options.stderr.writeByte('\n') catch return error.OutputFailed;
            options.stderr.flush() catch return error.OutputFailed;
            return 2;
        },
    };
    defer prepared.host.dispose(prepared.host.context, io);
    var sink: Output = .{ .allocator = allocator, .options = options };
    const result = try prepared.host.execute(memory.allocator(), io, .{
        .prompt = prompt,
        .seat = options.seat orelse prepared.default_seat orelse fallback_seat,
    }, .{ .context = &sink, .publish = Output.publish });
    try sink.print(result);
    return if (try model.outcome(result) == .done) 0 else 1;
}

const Output = struct {
    allocator: Allocator,
    options: Options,

    fn publish(context: ?*anyopaque, io: std.Io, event: Json) Error!void {
        const output: *Output = @ptrCast(@alignCast(context orelse return error.InvalidEvent));
        const tag = model.tag(event, "_tag") orelse return error.InvalidEvent;
        if (output.options.record) |record| {
            const bytes = try output.line(.{ .at = output.options.clock.millis(io), .event = event });
            defer output.allocator.free(bytes);
            try record.append(record.context, io, bytes);
        }
        if (!std.mem.eql(u8, tag, "model-delta")) try output.print(event);
    }

    fn print(output: Output, value: Json) Error!void {
        const encoded = try output.line(value);
        defer output.allocator.free(encoded);
        output.options.stdout.writeAll(encoded) catch return error.OutputFailed;
        output.options.stdout.flush() catch return error.OutputFailed;
    }

    fn line(output: Output, value: anytype) Error![]u8 {
        const encoded = try std.json.Stringify.valueAlloc(output.allocator, value, .{});
        defer output.allocator.free(encoded);
        if (encoded.len >= output.options.max_line_bytes) return error.RecordLimit;
        return std.mem.concat(output.allocator, u8, &.{ encoded, "\n" });
    }
};
