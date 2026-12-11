//! Secret binding and validation. Reports only rule names on invalid values.
const std = @import("std");

pub const maximum_hosts = 16;
pub const minimum_value_bytes = 8;
pub const maximum_value_bytes = 16 * 1024;

/// Borrowed host-only bytes. Formatting and JSON encoding redact the value.
pub const Redacted = struct {
    bytes: []const u8,

    pub fn init(bytes: []const u8) Redacted {
        return .{ .bytes = bytes };
    }

    pub fn reveal(value: Redacted) []const u8 {
        return value.bytes;
    }

    pub fn format(_: Redacted, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.writeAll("<redacted>");
    }

    pub fn jsonStringify(_: Redacted, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        try stream.write("<redacted>");
    }
};

pub const Method = enum { GET, HEAD, POST, PUT, PATCH, DELETE };

pub const Binding = struct {
    name: []const u8,
    hosts: []const []const u8,
    methods: ?[]const Method = null,

    pub fn validate(binding: Binding) error{ InvalidName, InvalidHost, InvalidHosts, InvalidMethods }!void {
        if (!isName(binding.name)) return error.InvalidName;
        if (binding.hosts.len == 0 or binding.hosts.len > maximum_hosts) return error.InvalidHosts;
        for (binding.hosts) |host| if (!isHost(host)) return error.InvalidHost;
        if (binding.methods) |methods| if (methods.len == 0) return error.InvalidMethods;
    }
};

pub fn isName(name: []const u8) bool {
    if (name.len == 0 or name.len > 64 or (!std.ascii.isUpper(name[0]) and name[0] != '_')) return false;
    for (name[1..]) |c| if (!std.ascii.isUpper(c) and !std.ascii.isDigit(c) and c != '_') return false;
    return true;
}

fn alphanumeric(c: u8) bool {
    return std.ascii.isLower(c) or std.ascii.isDigit(c);
}

pub fn isHost(host: []const u8) bool {
    if (host.len == 0 or host.len > 253) return false;
    var count: usize = 0;
    var tld: []const u8 = "";
    var labels = std.mem.splitScalar(u8, host, '.');
    while (labels.next()) |label| {
        if (label.len == 0 or label.len > 63 or !alphanumeric(label[0]) or !alphanumeric(label[label.len - 1]))
            return false;
        for (label) |c| if (!alphanumeric(c) and c != '-') return false;
        count += 1;
        tld = label;
    }
    if (count < 2) return false;
    for ([_][]const u8{ "internal", "local", "localhost" }) |word| {
        if (std.mem.eql(u8, word, tld)) return false;
    }
    for (tld) |c| if (!std.ascii.isDigit(c)) return true;
    return false;
}

pub const ValueProblem = enum { too_short, too_long, control_character, malformed_text, non_ascii, surrounding_space };

pub const ValueInvalid = struct {
    reason: ValueProblem,
    pub const tag = "@smthrs/secrets/Binding/ValueInvalid";
};

pub fn valueProblem(text: Redacted) ?ValueProblem {
    const value = text.reveal();
    if (!std.unicode.utf8ValidateSlice(value)) return .malformed_text;
    for (value) |c| if (c < 0x20 or c == 0x7f) return .control_character;
    for (value) |c| if (c > 0x7e) return .non_ascii;
    if (value.len != 0 and (value[0] == ' ' or value[value.len - 1] == ' ')) return .surrounding_space;
    if (value.len < minimum_value_bytes) return .too_short;
    if (value.len > maximum_value_bytes) return .too_long;
    return null;
}

pub fn checkValue(value: Redacted) ?ValueInvalid {
    const reason = valueProblem(value) orelse return null;
    return .{ .reason = reason };
}

test "binding validates exact public DNS names, environment-style names and method lists" {
    try (Binding{ .name = "API_TOKEN", .hosts = &.{"api.example.com"}, .methods = &.{.POST} }).validate();
    try std.testing.expect(!isName("api_token"));
    const invalid_hosts = [_][]const u8{
        "127.0.0.1",           "localhost",     "host.internal", "a.local", "a.localhost",
        "api.example.com:443", "*.example.com", "A.example.com",
    };
    for (invalid_hosts) |host| {
        try std.testing.expect(!isHost(host));
    }
    try std.testing.expectError(error.InvalidMethods, (Binding{
        .name = "API_TOKEN",
        .hosts = &.{"api.example.com"},
        .methods = &.{},
    }).validate());
}

test "secret values reject controls, non-ASCII, surrounding spaces and malformed text" {
    try std.testing.expectEqual(ValueProblem.too_short, checkValue(.init("example")).?.reason);
    try std.testing.expectEqual(ValueProblem.control_character, checkValue(.init("fixture\nbytes")).?.reason);
    try std.testing.expectEqual(ValueProblem.non_ascii, checkValue(.init("fixture-é")).?.reason);
    try std.testing.expectEqual(ValueProblem.surrounding_space, checkValue(.init(" fixture-bytes")).?.reason);
    try std.testing.expectEqual(ValueProblem.malformed_text, checkValue(.init("fixture-\xed\xa0\x80")).?.reason);
    try std.testing.expect(checkValue(.init("fixture-bytes")) == null);
    var buffer: [32]u8 = undefined;
    var writer: std.Io.Writer = .fixed(&buffer);
    try writer.print("{f}", .{Redacted.init("inert-sentinel")});
    try std.testing.expectEqualStrings("<redacted>", writer.buffered());
}
