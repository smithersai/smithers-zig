//! Admission and durable outcome vocabulary for native Zig cells.
const std = @import("std");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");
const codemode = @import("../codemode/runner.zig");

const Allocator = std.mem.Allocator;
pub const max_source_bytes = 1024 * 1024;
pub const max_response_bytes = 2 * max_source_bytes;
pub const max_blocks = 64;

pub const RejectionCode = enum {
    no_cell,
    output_truncated,
    imports_forbidden,
    compile_failed,
    invalid_transition,
    unsupported_language,
    limit_exceeded,
    stalled,
};

pub const Rejected = struct { code: RejectionCode, message: []const u8 };
pub const SandboxErrorCode = enum { unavailable, unsupported, runtime_failed };
pub const SandboxError = struct {
    code: SandboxErrorCode,
    message: []const u8,

    pub const tag = "flows/harness/SandboxError";
};

pub const Source = struct {
    language: enum { zig } = .zig,
    text: []const u8,
    digest: [64]u8,

    pub fn init(allocator: Allocator, digester: crypto.Digest, text: []const u8) codemode.ScriptFailure!Source {
        if (text.len > max_source_bytes) return error.ResourceLimit;
        if (text.len == 0 or !std.unicode.utf8ValidateSlice(text) or std.mem.findScalar(u8, text, 0) != null)
            return error.InvalidOutcome;
        var out = std.Io.Writer.Allocating.init(allocator);
        defer out.deinit();
        out.writer.writeAll("{\"kind\":\"flows/harness/Cell/Source\",\"language\":\"zig\",\"text\":") catch return error.OutOfMemory;
        canonical.write(allocator, &out.writer, .{ .string = text }) catch |err| switch (err) {
            error.OutOfMemory, error.WriteFailed => return error.OutOfMemory,
            else => return error.InvalidOutcome,
        };
        out.writer.writeByte('}') catch return error.OutOfMemory;
        return .{ .text = text, .digest = digester.digest(out.written()) catch return error.InvalidOutcome };
    }

    pub fn verify(source: Source, allocator: Allocator, digester: crypto.Digest) codemode.ScriptFailure!void {
        const expected = try init(allocator, digester, source.text);
        if (!std.mem.eql(u8, &source.digest, &expected.digest)) return error.ReplayDivergence;
    }
};

pub const Extracted = union(enum) {
    source: struct {
        program: Source,
        blocks: usize,

        pub fn deinit(extracted: @This(), allocator: Allocator) void {
            allocator.free(extracted.program.text);
        }
    },
    rejected: Rejected,
};

const Fence = struct {
    mark: u8,
    count: usize,
    info: []const u8,

    fn parse(line: []const u8) ?Fence {
        var i: usize = 0;
        while (i < line.len and line[i] == ' ' and i < 3) : (i += 1) {}
        if (i == line.len or (line[i] != '\x60' and line[i] != '~')) return null;
        const start = i;
        const mark = line[i];
        while (i < line.len and line[i] == mark) : (i += 1) {}
        const count = i - start;
        if (count < 3) return null;
        const info = std.mem.trim(u8, line[i..], " \t\r");
        return .{ .mark = mark, .count = count, .info = info };
    }

    fn language(fence: Fence) enum { zig, foreign, ignored } {
        if (std.mem.eql(u8, fence.info, "zig")) return .zig;
        if (std.mem.eql(u8, fence.info, "cell zig")) return .zig;
        const separator = std.mem.findAny(u8, fence.info, " \t") orelse fence.info.len;
        if (std.mem.eql(u8, fence.info[0..separator], "cell")) return .foreign;
        return .ignored;
    }
};

pub fn extract(allocator: Allocator, digester: crypto.Digest, text: []const u8) codemode.ScriptFailure!Extracted {
    if (text.len > max_response_bytes) return .{ .rejected = limitExceeded() };
    if (!std.unicode.utf8ValidateSlice(text)) return .{ .rejected = invalidTransition() };
    var blocks: std.ArrayList([]const u8) = .empty;
    defer blocks.deinit(allocator);
    var unique: std.StringHashMapUnmanaged(void) = .empty;
    defer unique.deinit(allocator);
    var open: ?Fence = null;
    var start: usize = 0;
    var count: usize = 0;
    var bytes: usize = 0;
    var unsupported = false;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        const fence = Fence.parse(line) orelse continue;
        if (open) |current| {
            if (fence.mark != current.mark or fence.count < current.count or fence.info.len != 0) continue;
            open = null;
            switch (current.language()) {
                .zig => {
                    count += 1;
                    if (count > max_blocks) return .{ .rejected = limitExceeded() };
                    const at = @intFromPtr(line.ptr) - @intFromPtr(text.ptr);
                    const body = std.mem.trimEnd(u8, text[start..at], "\r\n");
                    if (unique.contains(body)) continue;
                    try unique.put(allocator, body, {});
                    const separator: usize = if (blocks.items.len == 0) 0 else 2;
                    const total = bytes + separator + body.len;
                    if (total > max_source_bytes) return .{ .rejected = limitExceeded() };
                    bytes = total;
                    try blocks.append(allocator, body);
                },
                .foreign => unsupported = true,
                .ignored => {},
            }
        } else {
            open = fence;
            start = lines.index orelse text.len;
        }
    }
    if (open) |fence| {
        if (fence.language() != .ignored) return .{ .rejected = .{
            .code = .output_truncated,
            .message = "The response contains an unterminated Zig cell fence. Submit a complete source file.",
        } };
    }
    if (count == 0) {
        if (unsupported) return .{ .rejected = .{ .code = .unsupported_language, .message = "Cell source must be Zig." } };
        return .{ .rejected = .{ .code = .no_cell, .message = "No Zig cell was found. Submit the program in a fenced zig block." } };
    }
    if (bytes == 0) return .{ .rejected = invalidTransition() };
    const source = try std.mem.join(allocator, "\n\n", blocks.items);
    errdefer allocator.free(source);
    return .{ .source = .{ .program = try Source.init(allocator, digester, source), .blocks = count } };
}

pub fn fromScriptFailure(err: codemode.ScriptFailure) ?Rejected {
    return switch (err) {
        error.Compile => .{ .code = .compile_failed, .message = "The Zig cell failed to compile." },
        error.InvalidOutcome, error.InvalidFrame, error.Runtime => invalidTransition(),
        error.ResourceLimit => limitExceeded(),
        else => null,
    };
}

fn invalidTransition() Rejected {
    return .{ .code = .invalid_transition, .message = "The Zig cell ended without a valid transition." };
}

fn limitExceeded() Rejected {
    return .{ .code = .limit_exceeded, .message = "The Zig cell exceeded its resource limit." };
}

test "cell extraction joins distinct Zig blocks without dispatching a partial fence" {
    const allocator = std.testing.allocator;
    const answer = "summary\n\x60\x60\x60zig\nconst n = 2;\n\x60\x60\x60\n~~\n\x60\x60\x60cell zig\npub fn main() void {}\n\x60\x60\x60\n\x60\x60\x60zig\nconst n = 2;\n\x60\x60\x60";
    const result = try extract(allocator, .standard, answer);
    defer result.source.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 3), result.source.blocks);
    try std.testing.expectEqualStrings("const n = 2;\n\npub fn main() void {}", result.source.program.text);
    try result.source.program.verify(allocator, .standard);
    const partial = try extract(allocator, .standard, answer ++ "\n~~~zig\nunfinished");
    try std.testing.expectEqual(RejectionCode.output_truncated, partial.rejected.code);
    const foreign = try extract(allocator, .standard, "\x60\x60\x60cell ts\nconsole.log(1);\n\x60\x60\x60");
    try std.testing.expectEqual(RejectionCode.unsupported_language, foreign.rejected.code);
}
