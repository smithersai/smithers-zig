const std = @import("std");
const diagnostics = @import("diagnostics.zig");
const rpc = @import("client_rpc.zig");
const structural = @import("../journal/redaction.zig").Redactor.structural;

const Fixture = struct {
    calls: usize = 0,
    cut: bool = false,
    text_len: usize = 0,
    saw_redacted: bool = false,
    saw_untrusted: bool = false,
    serialized_redaction: bool = false,

    fn apply(_: ?*anyopaque, allocator: std.mem.Allocator, _: diagnostics.Source, value: std.json.Value) anyerror!std.json.Value {
        return structural.apply(allocator, value, 1024 * 1024);
    }

    fn observe(context: ?*anyopaque, event: diagnostics.Event) anyerror!void {
        const self: *Fixture = @ptrCast(@alignCast(context.?));
        self.calls += 1;
        try std.testing.expectEqualStrings("fixture", event.server);
        const text = event.detail.reveal();
        try std.testing.expect(std.unicode.utf8ValidateSlice(text));
        self.text_len = text.len;
        self.cut = event.truncated;
        self.saw_redacted = std.mem.indexOf(u8, text, "[REDACTED]") != null;
        self.saw_untrusted = std.mem.indexOf(u8, text, "synthetic-private-marker") != null;
        const encoded = try std.json.Stringify.valueAlloc(std.testing.allocator, event, .{});
        defer std.testing.allocator.free(encoded);
        self.serialized_redaction = std.mem.indexOf(u8, encoded, "<redacted>") != null and
            std.mem.indexOf(u8, encoded, "synthetic-private-marker") == null;
        return error.SimulatedObserverRefusal;
    }

    fn reporter(self: *Fixture) diagnostics.Reporter {
        return .{ .observer = .{ .context = self, .receive = observe }, .redactor = .{ .context = null, .apply = apply } };
    }
};

test "MCP diagnostics redact attributed remote failures without changing the public MCP error" {
    var fixture: Fixture = .{};
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const failure =
        \\{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"Bearer synthetic-private-marker","data":{"password":"synthetic-private-marker","status":"fixture"}}}
    ;
    try std.testing.expectError(error.ToolFailed, rpc.frameObserved(arena.allocator(), failure, 1024, 1, "tools/call", .{
        .reporter = fixture.reporter(),
        .server = "fixture",
    }));
    try std.testing.expectEqual(@as(usize, 1), fixture.calls);
    try std.testing.expect(fixture.saw_redacted);
    try std.testing.expect(fixture.serialized_redaction);
    try std.testing.expect(!fixture.saw_untrusted and !fixture.cut);
}

test "MCP diagnostics truncate on a UTF-8 boundary after redaction" {
    var fixture: Fixture = .{};
    const prefix: [diagnostics.maximum_detail_bytes - 1]u8 = @splat('x');
    const marker = prefix ++ "λz".*;
    fixture.reporter().report(std.testing.allocator, "fixture", .stderr, .{ .string = &marker });
    try std.testing.expectEqual(@as(usize, 1), fixture.calls);
    try std.testing.expect(fixture.cut);
    try std.testing.expectEqual(diagnostics.maximum_detail_bytes - 1, fixture.text_len);
}
