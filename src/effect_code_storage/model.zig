//! Code Storage wire options, results, and stable typed failures.
const std = @import("std");

pub const Operation = enum { configure, createRepo, deleteRepo, pullUpstream, listFiles, readFile, listCommits, listBranches, listTags, createBranch };
pub const Scope = enum { @"git:read", @"git:write", @"repo:write" };
pub const RefNamespace = enum { default, ephemeral };
pub const HostError = std.mem.Allocator.Error || std.Io.Cancelable;
pub const Redacted = struct {
    value: []const u8,
    pub fn format(_: Redacted, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.writeAll("[REDACTED]");
    }
    pub fn jsonStringify(_: Redacted, stream: *std.json.Stringify) std.Io.Writer.Error!void {
        try stream.write("[REDACTED]");
    }
};

pub const CodeStorageError = struct {
    _tag: []const u8 = "@smthrs/effect-code-storage/CodeStorageError",
    operation: Operation,
    code: []const u8,
    status: ?u16 = null,
    retryAfterMillis: ?u64 = null,
    size: ?u64 = null,
    unknownCode: ?[]const u8 = null,

    pub fn isTransient(err: CodeStorageError) bool {
        const codes = [_][]const u8{ "transport", "request_timeout", "rate_limited", "sync_in_progress", "repository_thawing", "authentication_unavailable" };
        for (codes) |code| if (std.mem.eql(u8, err.code, code)) return true;
        return switch (err.status orelse 0) {
            500, 502, 503, 504 => true,
            else => false,
        };
    }

    pub fn format(err: CodeStorageError, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        const code = if (validCode(err.code)) err.code else "unknown";
        try writer.print("Code Storage {t} failed: {s}", .{ err.operation, code });
        if (err.status) |status| {
            try writer.print(" ({d}", .{status});
            if (err.unknownCode) |unknown| {
                if (validCode(unknown)) try writer.print(", unknown code {s}", .{unknown});
            }
            try writer.writeByte(')');
        }
    }
};
pub const CodeStorageInvalidRepository = error{CodeStorageInvalidRepository};

pub fn Result(comptime T: type) type {
    return union(enum) { ok: T, fail: CodeStorageError };
}

pub const Credentials = struct {
    org: []const u8,
    apiUrl: ?[]const u8 = null,
    gitUrl: ?[]const u8 = null,
};
pub const GitHubUpstream = struct { owner: []const u8, name: []const u8 };
pub const CreateRepoOptions = struct { name: []const u8, defaultBranch: ?[]const u8 = null, github: ?GitHubUpstream = null };
pub const CreatedRepo = struct { name: []const u8, created: bool };
pub const ListRefsOptions = struct { cursor: ?[]const u8 = null, limit: ?u64 = null };
pub const ListBranchesOptions = struct { cursor: ?[]const u8 = null, limit: ?u64 = null, namespace: ?RefNamespace = null };
pub const ListFilesOptions = struct {
    namespace: ?RefNamespace = null,
    ref: ?[]const u8 = null,
    path: ?[]const u8 = null,
    recursive: ?bool = null,
    cursor: ?[]const u8 = null,
    limit: ?u64 = null,
};
pub const ListCommitsOptions = struct {
    namespace: ?RefNamespace = null,
    ref: ?[]const u8 = null,
    path: ?[]const u8 = null,
    cursor: ?[]const u8 = null,
    limit: ?u64 = null,
};
pub const ReadFileOptions = struct { namespace: ?RefNamespace = null, path: []const u8, ref: ?[]const u8 = null, maxBytes: u64 };
pub const StreamFileOptions = struct { namespace: ?RefNamespace = null, path: []const u8, ref: ?[]const u8 = null };
pub const CreateBranchOptions = struct {
    namespace: ?RefNamespace = null,
    fromNamespace: ?RefNamespace = null,
    branch: []const u8,
    from: []const u8,
    force: bool = false,
};
pub const CreatedBranch = struct { branch: []const u8, sha: ?[]const u8 };
pub const FileEntry = struct { path: []const u8, type: []const u8, mode: []const u8 };
pub const FilesPage = struct { ref: []const u8, paths: []const []const u8, entries: []const FileEntry, nextCursor: ?[]const u8, bytesRead: usize };
pub const FileContents = struct { bytes: []const u8, blobSha: ?[]const u8 };
pub const Commit = struct {
    sha: []const u8,
    parentShas: []const []const u8,
    message: []const u8,
    authorName: []const u8,
    authorEmail: []const u8,
    date: []const u8,
};
pub const CommitsPage = struct { commits: []const Commit, nextCursor: ?[]const u8, bytesRead: usize };
pub const Branch = struct { name: []const u8, sha: []const u8, createdAt: []const u8 };
pub const BranchesPage = struct { branches: []const Branch, nextCursor: ?[]const u8, bytesRead: usize };
pub const Tag = struct { name: []const u8, sha: []const u8 };
pub const TagsPage = struct { tags: []const Tag, nextCursor: ?[]const u8, bytesRead: usize };
pub const Upstream = struct { url: []const u8, authorization: Redacted };

pub fn validCode(code: []const u8) bool {
    if (code.len == 0 or code.len > 64 or !std.ascii.isLower(code[0])) return false;
    for (code[1..]) |byte| if (!std.ascii.isLower(byte) and !std.ascii.isDigit(byte) and byte != '_') return false;
    return true;
}

pub fn classify(allocator: std.mem.Allocator, operation: Operation, status: u16, sent: ?[]const u8, retry_after: ?u64) std.mem.Allocator.Error!CodeStorageError {
    const generic = genericCode(status);
    var fault: CodeStorageError = .{ .operation = operation, .status = status, .code = undefined, .retryAfterMillis = retry_after };
    if (sent) |code| {
        if (generic == null or documented(code)) fault.code = try allocator.dupe(u8, code) else {
            fault.code = generic.?;
            fault.unknownCode = try allocator.dupe(u8, code);
        }
    } else {
        fault.code = generic orelse try std.fmt.allocPrint(allocator, "http_{d}", .{status});
    }
    return fault;
}
fn genericCode(status: u16) ?[]const u8 {
    return switch (status) {
        400 => "bad_request",
        401 => "unauthorized",
        403 => "forbidden",
        404 => "not_found",
        405 => "method_not_allowed",
        408 => "request_timeout",
        409 => "conflict",
        412 => "precondition_failed",
        413 => "payload_too_large",
        422 => "unprocessable_entity",
        429 => "rate_limited",
        499 => "request_canceled",
        500 => "internal_error",
        501 => "not_implemented",
        502 => "bad_gateway",
        503 => "service_unavailable",
        504 => "gateway_timeout",
        else => null,
    };
}
fn documented(code: []const u8) bool {
    const generic = [_]u16{ 400, 401, 403, 404, 405, 408, 409, 412, 413, 422, 429, 499, 500, 501, 502, 503, 504 };
    for (generic) |status| if (std.mem.eql(u8, code, genericCode(status).?)) return true;
    const specific = [_][]const u8{
        "repo_claim_missing",             "repo_name_mismatch",        "insufficient_scope", "hosting_not_enabled",            "authentication_unavailable",
        "route_not_found",                "repository_not_found",      "branch_not_found",   "ref_not_found",                  "credential_not_found",
        "deployment_not_found",           "hosting_project_not_found", "repository_deleted", "repository_thawing",             "sync_in_progress",
        "upstream_already_configured",    "merge_conflict",            "credential_exists",  "deployment_project_name_in_use", "github_app_not_configured",
        "github_repository_inaccessible", "idempotency_key_reused",
    };
    for (specific) |name| if (std.mem.eql(u8, code, name)) return true;
    return false;
}
