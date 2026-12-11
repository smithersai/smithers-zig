//! Content-free admission reports for the pinned OpenAI chat JSONL format.
const std = @import("std");
const sensitive = @import("sensitive.zig");
const text = @import("../scorers/text.zig");
const Allocator = std.mem.Allocator;
const Json = std.json.Value;

pub const Error = Allocator.Error || std.Io.Cancelable;
pub const ImportError = Error || error{ ScannerUnavailable, CatalogUnavailable, ImportLimit };
pub const ImportProblem = enum { missing_workspace_package, unpublished_path };

pub const ImportCheck = struct {
    context: ?*anyopaque,
    /// Parse and resolve literals without evaluating source. Results borrow the
    /// supplied row scratch allocator. Always report an unavailable parser.
    check: *const fn (?*anyopaque, Allocator, std.Io, []const u8, usize) ImportError![]const ImportProblem,
};

pub const Limits = struct {
    dataset_bytes: usize = 8 * 1024 * 1024,
    line_bytes: usize = 256 * 1024,
    rows: usize = 10_000,
    messages_per_row: usize = 256,
    imports_per_message: usize = 1024,
    findings: usize = 4096,
};

pub const Code = enum {
    empty_dataset,
    dataset_too_large,
    too_many_rows,
    line_too_large,
    invalid_json,
    row_not_object,
    extra_row_keys,
    messages_required,
    too_many_messages,
    message_not_object,
    extra_message_keys,
    invalid_role,
    invalid_content,
    sensitive_content,
    missing_workspace_package,
    unpublished_path,
    import_check_unavailable,
    final_assistant_required,
    user_required,
};

pub const Finding = struct {
    code: Code,
    row: ?usize = null,
    message: ?usize = null,
    count: ?usize = null,
    category: ?sensitive.Kind = null,
};

pub const Verdict = enum { accepted, rejected, unavailable };

pub const Report = struct {
    allocator: Allocator,
    findings: []const Finding,
    omitted: usize,
    rows: usize,
    verdict: Verdict,

    pub fn deinit(report: *Report) void {
        report.allocator.free(report.findings);
        report.* = undefined;
    }

    pub fn isValid(report: Report) bool {
        return report.verdict == .accepted;
    }

    pub fn jsonStringify(report: Report, writer: *std.json.Stringify) std.Io.Writer.Error!void {
        try writer.write(.{ .findings = report.findings, .omitted = report.omitted, .rows = report.rows, .verdict = report.verdict });
    }
};

pub fn validateDataset(allocator: Allocator, io: std.Io, imports: ImportCheck, dataset: []const u8, limits: Limits) Error!Report {
    var scan: Scan = .{ .allocator = allocator, .io = io, .imports = imports, .limits = limits };
    errdefer scan.findings.deinit(allocator);
    try io.checkCancel();
    if (dataset.len > limits.dataset_bytes) {
        try scan.add(.{ .code = .dataset_too_large });
        return scan.finish();
    }
    var lines = std.mem.splitScalar(u8, dataset, '\n');
    while (lines.next()) |line| {
        try io.checkCancel();
        const trimmed = text.trim(line);
        if (trimmed != null and trimmed.?.len == 0) continue;
        if (scan.rows >= limits.rows) {
            try scan.add(.{ .code = .too_many_rows, .row = scan.rows +| 1 });
            break;
        }
        scan.rows += 1;
        if (trimmed == null) {
            try scan.add(.{ .code = .invalid_json, .row = scan.rows });
        } else if (line.len > limits.line_bytes) {
            try scan.add(.{ .code = .line_too_large, .row = scan.rows });
        } else try scan.row(trimmed.?);
    }
    if (scan.rows == 0 and scan.total == 0) try scan.add(.{ .code = .empty_dataset });
    return scan.finish();
}

const Scan = struct {
    allocator: Allocator,
    io: std.Io,
    imports: ImportCheck,
    limits: Limits,
    findings: std.ArrayList(Finding) = .empty,
    total: usize = 0,
    rows: usize = 0,
    unavailable: bool = false,

    fn finish(scan: *Scan) Allocator.Error!Report {
        const omitted = scan.total - scan.findings.items.len;
        return .{
            .allocator = scan.allocator,
            .findings = try scan.findings.toOwnedSlice(scan.allocator),
            .rows = scan.rows,
            .omitted = omitted,
            .verdict = if (scan.unavailable) .unavailable else if (scan.total == 0) .accepted else .rejected,
        };
    }

    fn add(scan: *Scan, finding: Finding) Allocator.Error!void {
        scan.total +|= 1;
        scan.unavailable = scan.unavailable or finding.code == .import_check_unavailable;
        if (scan.findings.items.len < scan.limits.findings) try scan.findings.append(scan.allocator, finding);
    }

    fn row(scan: *Scan, line: []const u8) Error!void {
        var scratch: std.heap.ArenaAllocator = .init(scan.allocator);
        defer scratch.deinit();
        const arena = scratch.allocator();
        const value = std.json.parseFromSliceLeaky(Json, arena, line, .{ .duplicate_field_behavior = .@"error" }) catch |failure| switch (failure) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return scan.add(.{ .code = .invalid_json, .row = scan.rows }),
        };
        if (value != .object) return scan.add(.{ .code = .row_not_object, .row = scan.rows });
        const raw = value.object.get("messages");
        const surplus = value.object.count() - @as(usize, @intFromBool(raw != null));
        if (surplus != 0) try scan.add(.{ .code = .extra_row_keys, .row = scan.rows, .count = surplus });
        const messages = raw orelse return scan.add(.{ .code = .messages_required, .row = scan.rows });
        if (messages != .array or messages.array.items.len == 0) return scan.add(.{ .code = .messages_required, .row = scan.rows });
        if (messages.array.items.len > scan.limits.messages_per_row) return scan.add(.{ .code = .too_many_messages, .row = scan.rows });
        var prior_user = false;
        for (messages.array.items, 1..) |value_message, index| {
            const role = try scan.message(arena, value_message, index);
            if (index != messages.array.items.len) prior_user = prior_user or role == .user;
            if (index == messages.array.items.len and role != .assistant) {
                try scan.add(.{ .code = .final_assistant_required, .row = scan.rows });
            }
        }
        if (!prior_user) try scan.add(.{ .code = .user_required, .row = scan.rows });
    }

    fn message(scan: *Scan, arena: Allocator, value: Json, index: usize) Error!?Role {
        if (value != .object) {
            try scan.note(index, .message_not_object);
            return null;
        }
        const role_value = value.object.get("role");
        const content_value = value.object.get("content");
        const surplus = value.object.count() - @intFromBool(role_value != null) - @intFromBool(content_value != null);
        if (surplus != 0) try scan.add(.{ .code = .extra_message_keys, .row = scan.rows, .message = index, .count = surplus });
        const role = if (role_value) |field| roleFrom(field) else null;
        if (role == null) try scan.note(index, .invalid_role);
        const content = if (content_value) |field| asContent(field) else null;
        if (content == null) {
            try scan.note(index, .invalid_content);
            return role;
        }
        var disclosed = sensitive.detect(content.?).iterator();
        var sensitive_content = false;
        while (disclosed.next()) |kind| {
            sensitive_content = true;
            try scan.add(.{ .code = .sensitive_content, .row = scan.rows, .message = index, .category = kind });
        }
        if (role == .assistant and !sensitive_content) try scan.assistant(arena, index, content.?);
        return role;
    }

    fn assistant(scan: *Scan, arena: Allocator, index: usize, content: []const u8) Error!void {
        const problems = scan.imports.check(scan.imports.context, arena, scan.io, content, scan.limits.imports_per_message) catch |failure| switch (failure) {
            error.OutOfMemory, error.Canceled => |err| return err,
            error.ScannerUnavailable, error.CatalogUnavailable, error.ImportLimit => return scan.note(index, .import_check_unavailable),
        };
        if (problems.len > scan.limits.imports_per_message) return scan.note(index, .import_check_unavailable);
        for (problems) |problem| {
            try scan.note(index, switch (problem) {
                .missing_workspace_package => .missing_workspace_package,
                .unpublished_path => .unpublished_path,
            });
        }
    }

    fn note(scan: *Scan, index: usize, code: Code) Allocator.Error!void {
        return scan.add(.{ .code = code, .row = scan.rows, .message = index });
    }
};

const Role = enum { system, user, assistant, tool };

fn roleFrom(value: Json) ?Role {
    if (value != .string) return null;
    return std.meta.stringToEnum(Role, value.string);
}

fn asContent(value: Json) ?[]const u8 {
    if (value != .string) return null;
    const trimmed = text.trim(value.string) orelse return null;
    return if (trimmed.len != 0) value.string else null;
}
