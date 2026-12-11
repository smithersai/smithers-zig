//! Injected Code Storage client for the pinned hosted repository API.
const std = @import("std");
const json = @import("rpc/json.zig");
const retry = @import("model/retry.zig");
const paths = @import("effect_code_storage/paths.zig");

pub const model = @import("effect_code_storage/model.zig");
pub const http = @import("effect_code_storage/http.zig");
pub const token = @import("effect_code_storage/token.zig");
pub const CodeStorageError = model.CodeStorageError;
pub const CodeStorageInvalidRepository = model.CodeStorageInvalidRepository;
pub const Operation = model.Operation;
pub const Result = model.Result;

const Allocator = std.mem.Allocator;
const Arena = std.heap.ArenaAllocator;
const max_json_bytes = 8 * 1024 * 1024;
const max_problem_bytes = 16 * 1024;

pub const StreamFile = struct {
    blobSha: ?[]const u8,
    response: ?http.Response,
    observer: ?http.Observer,
    io: std.Io,

    /// Each successful read borrows the caller's buffer. EOF or failure
    /// closes the response. The owner also closes the stream on early exit.
    pub fn read(file: *StreamFile, buffer: []u8) model.HostError!Result(usize) {
        const response = file.response orelse return .{ .ok = 0 };
        if (buffer.len == 0) return .{ .ok = 0 };
        const count = http.read(response.body, file.io, buffer, file.observer, .readFile) catch |err| {
            file.close();
            return switch (err) {
                error.Canceled, error.OutOfMemory => |host| host,
                error.Transport => .{ .fail = fault(.readFile, "transport", response.status) },
            };
        };
        if (count == 0) file.close();
        return .{ .ok = count };
    }

    pub fn close(file: *StreamFile) void {
        if (file.response) |response| response.close(file.io);
        file.response = null;
    }
};

pub const Client = struct {
    org: []const u8,
    api_base: []const u8,
    git_base: []const u8,
    transport: http.Transport,
    clock: http.Clock,
    signer: token.Signer,
    observer: ?http.Observer,

    /// Configuration strings belong to the supplied arena. The transport,
    /// clock, and signer retain their host-owned lifetimes.
    pub fn init(arena: *Arena, credentials: model.Credentials, transport: http.Transport, clock: http.Clock, signer: token.Signer, observer: ?http.Observer) Allocator.Error!Result(Client) {
        const allocator = arena.allocator();
        const org = credentials.org;
        if (org.len == 0 or !std.unicode.utf8ValidateSlice(org) or
            ((credentials.apiUrl == null or credentials.gitUrl == null) and !paths.validDefaultOrg(org))) return .{ .fail = fault(.configure, "invalid_argument", null) };
        const api = if (credentials.apiUrl) |value| try allocator.dupe(u8, value) else try std.fmt.allocPrint(allocator, "https://api.{s}.code.storage", .{org});
        const git = if (credentials.gitUrl) |value| try allocator.dupe(u8, value) else try std.fmt.allocPrint(allocator, "https://{s}.code.storage", .{org});
        if (!paths.validOrigin(api) or !paths.validOrigin(git)) return .{ .fail = fault(.configure, "invalid_argument", null) };
        return .{ .ok = .{ .org = try allocator.dupe(u8, org), .api_base = api, .git_base = git, .transport = transport, .clock = clock, .signer = signer, .observer = observer } };
    }

    /// Imports a pinned PKCS#8 credential. On success, keep the signer at the
    /// same address as the client uses it and deinitialize it afterward.
    pub fn initPem(arena: *Arena, credentials: model.Credentials, key: model.Redacted, signer: *token.NativeSigner, transport: http.Transport, clock: http.Clock, observer: ?http.Observer) Allocator.Error!Result(Client) {
        var native = token.NativeSigner.fromPem(key) catch return .{ .fail = fault(.configure, "invalid_key", null) };
        defer native.deinit();
        const result = try init(arena, credentials, transport, clock, signer.service(), observer);
        if (result == .ok) signer.* = native;
        return result;
    }

    pub fn createRepo(client: Client, arena: *Arena, io: std.Io, options: model.CreateRepoOptions) model.HostError!Result(model.CreatedRepo) {
        return client.invoke(.createRepo, arena, io, options.name, options);
    }
    pub fn deleteRepo(client: Client, arena: *Arena, io: std.Io, repo: []const u8) model.HostError!Result(void) {
        return client.invoke(.deleteRepo, arena, io, repo, {});
    }
    pub fn pullUpstream(client: Client, arena: *Arena, io: std.Io, repo: []const u8) model.HostError!Result(void) {
        return client.invoke(.pullUpstream, arena, io, repo, {});
    }
    pub fn listFiles(client: Client, arena: *Arena, io: std.Io, repo: []const u8, options: model.ListFilesOptions) model.HostError!Result(model.FilesPage) {
        return client.invoke(.listFiles, arena, io, repo, options);
    }
    pub fn readFile(client: Client, arena: *Arena, io: std.Io, repo: []const u8, options: model.ReadFileOptions) model.HostError!Result(model.FileContents) {
        return client.invoke(.readFile, arena, io, repo, options);
    }
    pub fn streamFile(client: Client, arena: *Arena, io: std.Io, repo: []const u8, options: model.StreamFileOptions) model.HostError!Result(StreamFile) {
        return client.invoke(.streamFile, arena, io, repo, options);
    }
    pub fn listCommits(client: Client, arena: *Arena, io: std.Io, repo: []const u8, options: model.ListCommitsOptions) model.HostError!Result(model.CommitsPage) {
        return client.invoke(.listCommits, arena, io, repo, options);
    }
    pub fn listBranches(client: Client, arena: *Arena, io: std.Io, repo: []const u8, options: model.ListBranchesOptions) model.HostError!Result(model.BranchesPage) {
        return client.invoke(.listBranches, arena, io, repo, options);
    }
    pub fn listTags(client: Client, arena: *Arena, io: std.Io, repo: []const u8, options: model.ListRefsOptions) model.HostError!Result(model.TagsPage) {
        return client.invoke(.listTags, arena, io, repo, options);
    }
    pub fn createBranch(client: Client, arena: *Arena, io: std.Io, repo: []const u8, options: model.CreateBranchOptions) model.HostError!Result(model.CreatedBranch) {
        return client.invoke(.createBranch, arena, io, repo, options);
    }

    /// `authorization` is the Basic header value. Its bytes live in `arena`.
    pub fn gitRemote(client: Client, arena: *Arena, io: std.Io, repo: []const u8, namespace: model.RefNamespace) (model.HostError || token.SignError || CodeStorageInvalidRepository)!model.Upstream {
        if (!paths.validRepo(repo)) return error.CodeStorageInvalidRepository;
        var scratch: Arena = .init(arena.child_allocator);
        defer scratch.deinit();
        const allocator = scratch.allocator();
        const jwt = try client.issue(allocator, io, repo, .@"git:read");
        defer std.crypto.secureZero(u8, jwt);
        const input = try std.fmt.allocPrint(allocator, "t:{s}", .{jwt});
        defer std.crypto.secureZero(u8, input);
        const encoder = std.base64.standard.Encoder;
        const url = try paths.git(arena.allocator(), client.git_base, repo, namespace);
        const auth = try arena.allocator().alloc(u8, "Basic ".len + encoder.calcSize(input.len));
        @memcpy(auth[0.."Basic ".len], "Basic ");
        _ = encoder.encode(auth["Basic ".len..], input);
        return .{ .url = url, .authorization = .{ .value = auth } };
    }

    fn issue(client: Client, allocator: Allocator, io: std.Io, repo: []const u8, scope: model.Scope) (model.HostError || token.SignError)![]u8 {
        const now = try client.clock.now_ms(client.clock.context, io);
        return token.issue(allocator, io, client.signer, .{ .org = client.org, .repo = repo, .scope = scope, .issuedAt = @divFloor(now, 1000) });
    }

    fn invoke(client: Client, comptime kind: Kind, arena: *Arena, io: std.Io, repo: []const u8, options: Options(kind)) model.HostError!Result(Output(kind)) {
        const operation = kind.operation();
        const invalid_cap = if (kind == .readFile) options.maxBytes > @min(std.math.maxInt(usize), json.max_safe_integer) else false;
        if (!paths.validRepo(repo) or invalid_cap) {
            http.Observer.request(client.observer, operation, "invalid_argument");
            return .{ .fail = fault(operation, "invalid_argument", null) };
        }
        const result = client.perform(kind, arena, io, repo, options) catch |err| {
            http.Observer.request(client.observer, operation, if (err == error.Canceled) "interrupted" else "defect");
            return err;
        };
        http.Observer.request(client.observer, operation, if (result == .ok) "ok" else result.fail.code);
        return result;
    }

    fn perform(client: Client, comptime kind: Kind, arena: *Arena, io: std.Io, repo: []const u8, options: Options(kind)) model.HostError!Result(Output(kind)) {
        const operation = kind.operation();
        var request_arena: Arena = .init(arena.child_allocator);
        defer request_arena.deinit();
        const request_alloc = request_arena.allocator();
        const result_alloc = arena.allocator();
        const request = try makeRequest(request_alloc, kind, client.api_base, repo, options);
        const jwt = client.issue(request_alloc, io, repo, kind.scope()) catch |err| switch (err) {
            error.Canceled, error.OutOfMemory => |host| return host,
            error.SigningFailed => return .{ .fail = fault(operation, "invalid_key", null) },
        };
        defer std.crypto.secureZero(u8, jwt);
        const bearer = try std.fmt.allocPrint(request_alloc, "Bearer {s}", .{jwt});
        defer std.crypto.secureZero(u8, bearer);
        const response = client.transport.send(client.transport.context, result_alloc, io, .{
            .method = request.method,
            .url = request.url,
            .authorization = .{ .value = bearer },
            .body = request.body,
            .content_type = if (request.body == null) null else "application/json",
        }) catch |err| switch (err) {
            error.Canceled, error.OutOfMemory => |host| return host,
            error.Transport => return .{ .fail = fault(operation, "transport", null) },
        };
        var handed_off = false;
        defer if (!handed_off) response.close(io);
        if (response.status == 0 or (response.status >= 300 and response.status < 400)) return .{ .fail = fault(operation, "redirect", response.status) };
        if (response.status >= 300) return .{ .fail = try client.httpFailure(result_alloc, request_alloc, io, operation, response) };
        if (kind == .deleteRepo or kind == .pullUpstream) return .{ .ok = {} };
        if (kind == .readFile) {
            const declared = headerSize(response.header("content-length"));
            if (declared != null and declared.? > options.maxBytes) {
                var too_large = fault(operation, "too_large", response.status);
                too_large.size = declared;
                return .{ .fail = too_large };
            }
            const cap: usize = @intCast(options.maxBytes);
            const result = http.readBounded(result_alloc, io, response.body, cap, client.observer, operation) catch |err| switch (err) {
                error.Canceled, error.OutOfMemory => |host| return host,
                error.Transport => return .{ .fail = fault(operation, "transport", response.status) },
            };
            if (result.truncated) return .{ .fail = fault(operation, "too_large", response.status) };
            return .{ .ok = .{ .bytes = result.bytes, .blobSha = try copiedHeader(result_alloc, response, "x-blob-sha") } };
        }
        if (kind == .streamFile) {
            const sha = try copiedHeader(result_alloc, response, "x-blob-sha");
            handed_off = true;
            return .{ .ok = .{ .blobSha = sha, .response = response, .observer = client.observer, .io = io } };
        }
        const body = http.readBounded(request_alloc, io, response.body, max_json_bytes, client.observer, operation) catch |err| switch (err) {
            error.Canceled, error.OutOfMemory => |host| return host,
            error.Transport => return .{ .fail = fault(operation, "transport", response.status) },
        };
        if (body.truncated) return .{ .fail = fault(operation, "invalid_response", response.status) };
        const doc = json.parseTyped(Wire(kind), result_alloc, body.bytes, .{ .max_frame = max_json_bytes }, true) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return .{ .fail = fault(operation, "invalid_response", response.status) },
        };
        return project(kind, result_alloc, doc.value, body.bytes.len, response.status);
    }

    fn httpFailure(client: Client, output: Allocator, scratch: Allocator, io: std.Io, operation: Operation, response: http.Response) model.HostError!CodeStorageError {
        const read = http.readBounded(scratch, io, response.body, max_problem_bytes, client.observer, operation) catch |err| switch (err) {
            error.Canceled, error.OutOfMemory => |host| return host,
            error.Transport => null,
        };
        const sent = if (read) |body| if (!body.truncated) try problemCode(scratch, body.bytes) else null else null;
        const time = try client.clock.now_ms(client.clock.context, io);
        const hint = retryHint(response.header("retry-after"), time);
        return model.classify(output, operation, response.status, sent, hint);
    }
};

const Kind = enum {
    createRepo,
    deleteRepo,
    pullUpstream,
    listFiles,
    readFile,
    streamFile,
    listCommits,
    listBranches,
    listTags,
    createBranch,

    fn operation(kind: Kind) Operation {
        if (kind == .streamFile) return .readFile;
        return std.meta.stringToEnum(Operation, @tagName(kind)).?;
    }
    fn scope(kind: Kind) model.Scope {
        return switch (kind) {
            .createRepo, .deleteRepo => .@"repo:write",
            .pullUpstream, .createBranch => .@"git:write",
            else => .@"git:read",
        };
    }
};
fn Options(comptime kind: Kind) type {
    return switch (kind) {
        .createRepo => model.CreateRepoOptions,
        .deleteRepo, .pullUpstream => void,
        .listFiles => model.ListFilesOptions,
        .readFile => model.ReadFileOptions,
        .streamFile => model.StreamFileOptions,
        .listCommits => model.ListCommitsOptions,
        .listBranches => model.ListBranchesOptions,
        .listTags => model.ListRefsOptions,
        .createBranch => model.CreateBranchOptions,
    };
}
fn Output(comptime kind: Kind) type {
    return switch (kind) {
        .createRepo => model.CreatedRepo,
        .deleteRepo, .pullUpstream => void,
        .listFiles => model.FilesPage,
        .readFile => model.FileContents,
        .streamFile => StreamFile,
        .listCommits => model.CommitsPage,
        .listBranches => model.BranchesPage,
        .listTags => model.TagsPage,
        .createBranch => model.CreatedBranch,
    };
}

const FilePageWire = struct { ref: []const u8, paths: []const []const u8, entries: []const model.FileEntry, has_more: bool, next_cursor: ?[]const u8 = null };
const CommitWire = struct { sha: []const u8, parent_shas: []const []const u8, message: []const u8, author_name: []const u8, author_email: []const u8, date: []const u8 };
const BranchWire = struct { name: []const u8, head_sha: []const u8, created_at: []const u8 };
fn Wire(comptime kind: Kind) type {
    return switch (kind) {
        .createRepo => struct { repo_name: []const u8 },
        .createBranch => struct { target_branch: []const u8, commit_sha: ?[]const u8 = null },
        .listFiles => FilePageWire,
        .listCommits => struct { commits: []const CommitWire, has_more: bool, next_cursor: ?[]const u8 = null },
        .listBranches => struct { branches: []const BranchWire, has_more: bool, next_cursor: ?[]const u8 = null },
        .listTags => struct { tags: []const model.Tag, has_more: bool, next_cursor: ?[]const u8 = null },
        else => @compileError("operation with no JSON response"),
    };
}

const Request = struct { method: std.http.Method, url: []const u8, body: ?[]const u8 = null };
fn makeRequest(allocator: Allocator, comptime kind: Kind, base: []const u8, repo: []const u8, options: Options(kind)) Allocator.Error!Request {
    return switch (kind) {
        .createRepo => .{
            .method = .POST,
            .url = try paths.api(allocator, base, null, "", .{}),
            .body = try std.json.Stringify.valueAlloc(allocator, .{
                .repo_name = options.name,
                .default_branch = options.defaultBranch,
                .upstream = if (options.github) |github| .{ .provider = "github", .owner = github.owner, .name = github.name, .access = "public" } else null,
            }, .{ .emit_null_optional_fields = false }),
        },
        .deleteRepo => .{ .method = .DELETE, .url = try paths.api(allocator, base, repo, "", .{}) },
        .pullUpstream => .{ .method = .POST, .url = try paths.api(allocator, base, repo, "/upstream/pull", .{}) },
        .createBranch => .{
            .method = .POST,
            .url = try paths.api(allocator, base, repo, "/branches/create", .{}),
            .body = try std.json.Stringify.valueAlloc(allocator, .{
                .base_ref = options.from,
                .target_branch = options.branch,
                .base_is_ephemeral = ephemeral(options.fromNamespace),
                .target_is_ephemeral = ephemeral(options.namespace),
                .force = if (options.force) @as(?bool, true) else null,
            }, .{ .emit_null_optional_fields = false }),
        },
        .readFile, .streamFile => .{
            .method = .GET,
            .url = try paths.api(allocator, base, repo, "/file", .{ .path = @as(?[]const u8, options.path), .ref = options.ref, .ephemeral = ephemeral(options.namespace) }),
        },
        .listFiles => .{
            .method = .GET,
            .url = try paths.api(allocator, base, repo, "/files", .{
                .ref = options.ref,
                .ephemeral = ephemeral(options.namespace),
                .path = options.path,
                .recursive = options.recursive,
                .cursor = options.cursor,
                .limit = options.limit,
            }),
        },
        .listCommits => .{
            .method = .GET,
            .url = try paths.api(allocator, base, repo, "/commits", .{
                .ref = options.ref,
                .ephemeral = ephemeral(options.namespace),
                .path = options.path,
                .cursor = options.cursor,
                .limit = options.limit,
            }),
        },
        .listBranches => .{
            .method = .GET,
            .url = try paths.api(allocator, base, repo, "/branches", .{ .cursor = options.cursor, .limit = options.limit, .ephemeral = ephemeral(options.namespace) }),
        },
        .listTags => .{ .method = .GET, .url = try paths.api(allocator, base, repo, "/tags", .{ .cursor = options.cursor, .limit = options.limit }) },
    };
}
fn project(comptime kind: Kind, allocator: Allocator, wire: Wire(kind), bytes: usize, status: u16) Allocator.Error!Result(Output(kind)) {
    const operation = kind.operation();
    if (kind == .createRepo) return .{ .ok = .{ .name = wire.repo_name, .created = status == 201 } };
    if (kind == .createBranch) return .{ .ok = .{ .branch = wire.target_branch, .sha = wire.commit_sha } };
    if (wire.has_more and wire.next_cursor == null) return .{ .fail = fault(operation, "invalid_response", status) };
    const next = if (wire.has_more) wire.next_cursor else null;
    return switch (kind) {
        .listFiles => .{ .ok = .{ .ref = wire.ref, .paths = wire.paths, .entries = wire.entries, .nextCursor = next, .bytesRead = bytes } },
        .listTags => .{ .ok = .{ .tags = wire.tags, .nextCursor = next, .bytesRead = bytes } },
        .listCommits => mapped: {
            const commits = try allocator.alloc(model.Commit, wire.commits.len);
            for (wire.commits, commits) |source, *target| target.* = .{
                .sha = source.sha,
                .parentShas = source.parent_shas,
                .message = source.message,
                .authorName = source.author_name,
                .authorEmail = source.author_email,
                .date = source.date,
            };
            break :mapped .{ .ok = .{ .commits = commits, .nextCursor = next, .bytesRead = bytes } };
        },
        .listBranches => mapped: {
            const branches = try allocator.alloc(model.Branch, wire.branches.len);
            for (wire.branches, branches) |source, *target| target.* = .{
                .name = source.name,
                .sha = source.head_sha,
                .createdAt = source.created_at,
            };
            break :mapped .{ .ok = .{ .branches = branches, .nextCursor = next, .bytesRead = bytes } };
        },
        else => @compileError("operation with no page"),
    };
}
fn ephemeral(namespace: ?model.RefNamespace) ?bool {
    return if (namespace) |name| name == .ephemeral else null;
}
fn fault(operation: Operation, code: []const u8, status: ?u16) CodeStorageError {
    return .{ .operation = operation, .code = code, .status = status };
}
fn copiedHeader(allocator: Allocator, response: http.Response, name: []const u8) Allocator.Error!?[]const u8 {
    return if (response.header(name)) |value| try allocator.dupe(u8, value) else null;
}
fn problemCode(allocator: Allocator, bytes: []const u8) Allocator.Error!?[]const u8 {
    const parsed = json.parseTyped(struct { code: []const u8 }, allocator, bytes, .{ .max_frame = max_problem_bytes }, true) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
    if (model.validCode(parsed.value.code)) return parsed.value.code;
    return null;
}
fn headerSize(raw: ?[]const u8) ?u64 {
    const text = std.mem.trim(u8, raw orelse return null, " \t\r\n");
    if (text.len == 0) return null;
    for (text) |char| if (!std.ascii.isDigit(char)) return null;
    return std.fmt.parseInt(u64, text, 10) catch |err| switch (err) {
        error.Overflow => std.math.maxInt(u64),
        else => null,
    };
}
fn retryHint(raw: ?[]const u8, now: i64) ?u64 {
    const text = std.mem.trim(u8, raw orelse return null, " \t\r\n");
    if (headerSize(text)) |seconds| return seconds *| 1000;
    if (text.len != 29 or text[3] != ',') return null;
    return if (retry.hint(null, text, now)) |hint| hint.delay else null;
}

test {
    _ = @import("effect_code_storage/conformance.zig");
}
