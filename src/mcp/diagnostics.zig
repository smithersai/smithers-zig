//! Scoped, host-only MCP diagnostics.
const std = @import("std");
const bounded = @import("../bounded_json.zig");
const Redacted = @import("../secrets/binding.zig").Redacted;
const Allocator = std.mem.Allocator;
const Json = std.json.Value;
pub const maximum_detail_bytes = 16_384;

pub const Source = enum { spawn, stderr, transport, @"remote-error", @"invalid-response", @"invalid-arguments" };

pub const Event = struct {
    server: []const u8,
    source: Source,
    detail: Redacted,
    truncated: bool,
};

pub const Observer = struct {
    context: ?*anyopaque,
    /// The event borrows the call. The host observer must not block.
    receive: *const fn (?*anyopaque, Event) anyerror!void,
};

pub const Redactor = struct {
    context: ?*anyopaque,
    /// Apply the host's diagnostic redaction policy to the whole value
    /// before display truncation. Failure discards the event.
    apply: *const fn (?*anyopaque, Allocator, Source, Json) anyerror!Json,
};

pub const Reporter = struct {
    observer: Observer,
    redactor: Redactor,

    pub fn report(reporter: Reporter, allocator: Allocator, server: []const u8, source: Source, value: Json) void {
        var arena = std.heap.ArenaAllocator.init(allocator);
        defer arena.deinit();
        const scratch = arena.allocator();
        const clean = reporter.redactor.apply(reporter.redactor.context, scratch, source, value) catch return;
        const bytes = render(scratch, clean) catch return;
        if (!std.unicode.utf8ValidateSlice(bytes)) return;
        const truncated = bytes.len > maximum_detail_bytes;
        var end = @min(bytes.len, maximum_detail_bytes);
        if (truncated) {
            while (bytes[end] & 0xc0 == 0x80) end -= 1;
        }
        reporter.observer.receive(reporter.observer.context, .{
            .server = server,
            .source = source,
            .detail = .init(bytes[0..end]),
            .truncated = truncated,
        }) catch return;
    }
};

fn render(allocator: Allocator, clean: Json) ![]const u8 {
    if (clean == .string) return clean.string;
    var audited = try bounded.admit(allocator, clean, .{
        .max_depth = 128,
        .max_bytes = 2 * 1024 * 1024,
        .max_members = 65_536,
        .max_total_members = 65_536,
        .max_nodes = 131_072,
    }, .{});
    defer audited.deinit();
    if (audited != .ok) return error.InvalidDiagnostic;
    return std.json.Stringify.valueAlloc(allocator, audited.ok.value, .{});
}

test {
    _ = @import("diagnostics_conformance.zig");
}
