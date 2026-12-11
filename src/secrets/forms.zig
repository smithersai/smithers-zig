//! Literal forms that can echo an entire secret or its base64 byte span.
const std = @import("std");
const sensitive = @import("sensitive.zig");

pub const Forms = struct {
    storage: sensitive.Buffers,
    items: [11][]const u8 = undefined,
    count: usize = 0,

    pub fn init(allocator: std.mem.Allocator, text: []const u8) !Forms {
        if (!std.unicode.utf8ValidateSlice(text)) return error.MalformedText;
        var output: Forms = .{ .storage = .init(allocator) };
        errdefer output.deinit();
        if (text.len == 0) return output;
        output.add(try output.storage.dupe(text));
        try output.percent(text);
        const max_json = try checkedSize(text.len, 6, 2);
        const buffer = try output.storage.alloc(max_json);
        var writer: std.Io.Writer = .fixed(buffer);
        std.json.Stringify.encodeJsonString(text, .{}, &writer) catch return error.MalformedText;
        const encoded = writer.buffered();
        output.add(encoded[1 .. encoded.len - 1]);
        for (0..3) |alignment| try output.base64(text, alignment);
        return output;
    }

    pub fn slice(forms: *const Forms) []const []const u8 {
        return forms.items[0..forms.count];
    }

    pub fn deinit(forms: *Forms) void {
        forms.storage.deinit();
    }

    fn add(forms: *Forms, text: []const u8) void {
        if (text.len == 0) return;
        for (forms.slice()) |previous| if (std.mem.eql(u8, text, previous)) return;
        forms.items[forms.count] = text;
        forms.count += 1;
    }

    fn percent(forms: *Forms, text: []const u8) !void {
        var size: usize = text.len;
        for (text) |byte| if (!unescaped(byte)) {
            size = try checkedSize(size, 1, 2);
        };
        if (size == text.len) return;
        const upper = try forms.storage.alloc(size);
        const lower = try forms.storage.alloc(size);
        const spaces = try forms.storage.alloc(size);
        var at: usize = 0;
        var plus: usize = 0;
        for (text) |byte| {
            if (unescaped(byte)) {
                upper[at] = byte;
                lower[at] = byte;
                spaces[plus] = byte;
                at += 1;
                plus += 1;
                continue;
            }
            const hex = std.fmt.bytesToHex([_]u8{byte}, .upper);
            upper[at..][0..3].* = .{ '%', hex[0], hex[1] };
            lower[at..][0..3].* = .{ '%', std.ascii.toLower(hex[0]), std.ascii.toLower(hex[1]) };
            if (byte == ' ') {
                spaces[plus] = '+';
                plus += 1;
            } else {
                spaces[plus..][0..3].* = upper[at..][0..3].*;
                plus += 3;
            }
            at += 3;
        }
        forms.add(upper);
        forms.add(lower);
        forms.add(spaces[0..plus]);
    }

    fn base64(forms: *Forms, text: []const u8, alignment: usize) !void {
        const length = try checkedSize(text.len, 1, alignment);
        const shifted = try forms.storage.alloc(length);
        @memset(shifted[0..alignment], 0);
        @memcpy(shifted[alignment..], text);
        const from = (8 * alignment + 5) / 6;
        const to = (try checkedSize(length, 8, 0)) / 6;
        if (from >= to) return;
        const encoders = [_]std.base64.Base64Encoder{
            std.base64.standard_no_pad.Encoder,
            std.base64.url_safe_no_pad.Encoder,
        };
        for (encoders) |encoder| {
            const encoded = try forms.storage.alloc(encoder.calcSize(length));
            _ = encoder.encode(encoded, shifted);
            forms.add(encoded[from..to]);
        }
    }
};

fn unescaped(byte: u8) bool {
    return std.ascii.isAlphanumeric(byte) or std.mem.indexOfScalar(u8, "-_.!~*'()", byte) != null;
}

fn checkedSize(size: usize, factor: usize, extra: usize) error{OutOfMemory}!usize {
    const scaled = std.math.mul(usize, size, factor) catch return error.OutOfMemory;
    return std.math.add(usize, scaled, extra) catch error.OutOfMemory;
}

test "ordinary values have one distinct aligned spelling per base64 alignment" {
    var forms = try Forms.init(std.testing.allocator, "abcdefgh");
    defer forms.deinit();
    const expected = [_][]const u8{ "abcdefgh", "YWJjZGVmZ2", "FiY2RlZmdo", "hYmNkZWZna" };
    try std.testing.expectEqual(expected.len, forms.slice().len);
    for (expected, forms.slice()) |sample, actual| try std.testing.expectEqualStrings(sample, actual);
}
