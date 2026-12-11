//! Shared LocalLsp request and response contracts.
const std = @import("std");
const json = @import("json.zig");

pub const hover_cap_chars = 4 * 1024;
pub const diagnostics_cap = 50;
pub const locations_cap = 20;
pub const request_body_cap_bytes = 64 * 1024;
pub const request_timeout_ms = 5_000;
pub const language_server_missing = "language_server_missing";

pub const LanguageId = enum { typescript };
pub const Severity = enum { @"error", warning, information, hint };
pub const ServerState = enum { starting, ready, exited };

pub const Range = struct {
    line: u64,
    character: u64,
    endLine: u64,
    endCharacter: u64,

    pub fn validate(range: Range) error{InvalidPayload}!void {
        if (@min(range.line, range.character, range.endLine, range.endCharacter) == 0) return error.InvalidPayload;
    }
};

pub const PositionRequest = struct { repoId: []const u8, path: []const u8, line: u64, character: u64 };
pub const FileRequest = struct { repoId: []const u8, path: []const u8 };
pub const Diagnostic = struct {
    line: u64,
    character: u64,
    endLine: u64,
    endCharacter: u64,
    severity: Severity,
    message: []const u8,
    source: ?[]const u8 = null,
    code: ?[]const u8 = null,
};
pub const Location = struct { path: []const u8, line: u64, character: u64, endLine: u64, endCharacter: u64 };
pub const Hover = struct { contents: []const u8, truncated: bool, range: ?Range = null };
pub const HoverResponse = struct { hover: ?Hover, digest: []const u8 };
pub const DefinitionResponse = struct { locations: []const Location, total: u64, omitted: u64, digest: []const u8 };
pub const DiagnosticsResponse = struct {
    path: []const u8,
    version: ?u64,
    items: ?[]const Diagnostic,
    total: ?u64,
    digest: []const u8,
};
pub const DiagnosticsMessage = struct {
    type: enum { @"lsp.diagnostics" },
    repoId: []const u8,
    path: []const u8,
    version: ?u64,
    items: []const Diagnostic,
    total: u64,
    digest: []const u8,
};
pub const ServerStatus = struct { repoId: []const u8, language: LanguageId, state: ServerState };
pub const ServersResponse = struct { servers: []const ServerStatus };
pub const ErrorResponse = struct {
    @"error": struct { code: []const u8, message: []const u8, install: ?[]const u8 = null },
};

pub fn languageFor(path: []const u8) ?LanguageId {
    const basename = path[(if (std.mem.lastIndexOfScalar(u8, path, '/')) |i| i + 1 else 0)..];
    const at = std.mem.lastIndexOfScalar(u8, basename, '.') orelse return null;
    const ext = basename[at..];
    for ([_][]const u8{ ".ts", ".mts", ".cts", ".tsx", ".js", ".mjs", ".cjs", ".jsx" }) |choice| {
        if (std.ascii.eqlIgnoreCase(ext, choice)) return .typescript;
    }
    return null;
}

pub fn isRepoPath(path: []const u8) bool {
    const length = json.utf16Length(path) orelse return false;
    if (length == 0 or length > 4096) return false;
    for (path) |c| if (c == '\\' or c < 0x20 or c == 0x7f) return false;
    var parts = std.mem.splitScalar(u8, path, '/');
    while (parts.next()) |part| {
        if (part.len == 0 or std.mem.eql(u8, part, ".") or std.mem.eql(u8, part, "..")) return false;
    }
    return true;
}

pub fn decode(comptime T: type, allocator: std.mem.Allocator, text: []const u8) json.DecodeError!std.json.Parsed(T) {
    const strict = T == PositionRequest or T == FileRequest;
    const limits: json.Limits = if (strict) .{ .max_frame = request_body_cap_bytes } else .{};
    const parsed = try json.parseTyped(T, allocator, text, limits, !strict);
    errdefer parsed.deinit();
    try validate(T, parsed.value);
    return parsed;
}

fn validate(comptime T: type, value: T) error{InvalidPayload}!void {
    if (T == PositionRequest or T == FileRequest) {
        if (value.repoId.len == 0 or !isRepoPath(value.path)) return error.InvalidPayload;
        if (T == PositionRequest and @min(value.line, value.character) == 0) return error.InvalidPayload;
    } else if (T == HoverResponse) {
        if (value.hover) |hover| {
            if ((json.utf16Length(hover.contents) orelse return error.InvalidPayload) > hover_cap_chars)
                return error.InvalidPayload;
            if (hover.range) |range| try range.validate();
        }
    } else if (T == DefinitionResponse) {
        if (value.locations.len > locations_cap) return error.InvalidPayload;
        for (value.locations) |location| {
            if (!isRepoPath(location.path)) return error.InvalidPayload;
            try rangeOf(location).validate();
        }
    } else if (T == DiagnosticsResponse) {
        if ((value.items == null) != (value.total == null)) return error.InvalidPayload;
        if (value.items) |items| try validateDiagnostics(items);
    } else if (T == DiagnosticsMessage) {
        try validateDiagnostics(value.items);
    } else if (T == Diagnostic) {
        try rangeOf(value).validate();
    } else if (T == Location) {
        if (!isRepoPath(value.path)) return error.InvalidPayload;
        try rangeOf(value).validate();
    } else if (T == Range) {
        try value.validate();
    }
    if (T == HoverResponse or T == DefinitionResponse or T == DiagnosticsResponse or T == DiagnosticsMessage) {
        if (value.digest.len == 0) return error.InvalidPayload;
    }
}

fn rangeOf(value: anytype) Range {
    return .{
        .line = value.line,
        .character = value.character,
        .endLine = value.endLine,
        .endCharacter = value.endCharacter,
    };
}

fn validateDiagnostics(items: []const Diagnostic) error{InvalidPayload}!void {
    if (items.len > diagnostics_cap) return error.InvalidPayload;
    for (items) |item| try rangeOf(item).validate();
}

test "LSP request is strict and rejects absolute, traversal, and numeric strings" {
    const allocator = std.testing.allocator;
    const text = "{\"repoId\":\"repo\",\"path\":\"src/Main.TSX\",\"line\":2,\"character\":1}";
    const parsed = try decode(PositionRequest, allocator, text);
    defer parsed.deinit();
    try std.testing.expectEqual(LanguageId.typescript, languageFor(parsed.value.path).?);
    const wrong_type = "{\"repoId\":\"repo\",\"path\":\"src/main.ts\",\"line\":\"2\",\"character\":1}";
    const traversal = "{\"repoId\":\"repo\",\"path\":\"src/../main.ts\"}";
    const extra_field = "{\"repoId\":\"repo\",\"path\":\"src/main.ts\",\"line\":1}";
    try std.testing.expectError(error.InvalidPayload, decode(PositionRequest, allocator, wrong_type));
    try std.testing.expectError(error.InvalidPayload, decode(FileRequest, allocator, traversal));
    try std.testing.expectError(error.InvalidPayload, decode(FileRequest, allocator, extra_field));
}

test "LSP diagnostics distinguish absent data and an observed empty set" {
    const allocator = std.testing.allocator;
    const missing_report = "{\"path\":\"src/a.ts\",\"version\":null,\"items\":null,\"total\":null,\"digest\":\"abc\"}";
    const empty_report = "{\"path\":\"src/a.ts\",\"version\":1,\"items\":[],\"total\":0,\"digest\":\"abc\"}";
    const invalid_report = "{\"path\":\"src/a.ts\",\"version\":1,\"items\":null,\"total\":0,\"digest\":\"abc\"}";
    const absent = try decode(DiagnosticsResponse, allocator, missing_report);
    defer absent.deinit();
    try std.testing.expect(absent.value.items == null);
    const empty = try decode(DiagnosticsResponse, allocator, empty_report);
    defer empty.deinit();
    try std.testing.expectEqual(@as(usize, 0), empty.value.items.?.len);
    try std.testing.expectError(error.InvalidPayload, decode(DiagnosticsResponse, allocator, invalid_report));
}
