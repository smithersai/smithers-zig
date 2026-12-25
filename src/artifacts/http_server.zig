//! Hosted HTTP CAS and action-cache routes over an authorized namespace and artifact service.
const std = @import("std");
const json = @import("../rpc/json.zig");
const contract = @import("store.zig");
const memory = @import("memory.zig");
const filesystem = @import("filesystem.zig");
const remote = @import("remote.zig");
const r2 = @import("r2.zig");
const action_cache = @import("action_cache.zig");
const admission = @import("../build_infra/admission.zig");
const publication = @import("../build_infra/publication.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Runtime = contract.Runtime;
const Digest = contract.Digest;
const Error = contract.ArtifactStoreError;
const HostError = Allocator.Error || Io.Cancelable;
const max_batch_body = 256 * 1024;
const max_batch_digests = 1000;
const max_target_bytes = 4096;
pub const contract_name = "Smithers-Cache-Contract";
pub const contract_value = "result-only-v1";

pub const Proof = ?*const anyopaque;
pub const Request = struct {
    /// The HTTP mount resolves this namespace before forwarding the request.
    namespace: []const u8,
    method: std.http.Method,
    pathname: []const u8,
    /// The raw query component after the separating question mark.
    query: []const u8 = "",
    headers: []const remote.Header = &.{},
    /// Trusted mount evidence used only by the proof-based authority path.
    proof: Proof = null,
    /// Ownership transfers to handle. Every exit releases the request body.
    body: ?r2.Body = null,
};

pub const Admission = union(enum) {
    unauthenticated,
    forbidden,
    allowed: Grant,
};
pub const Grant = struct {
    access: enum { read, write },
    cas: bool = true,
    /// A nonempty prefix restricts a read grant to matching action keys.
    action_key_prefix: []const u8 = "",
    /// The host's verified credential identity, borrowed for this request.
    subject: Proof = null,
};
pub const Authority = struct {
    context: ?*anyopaque,
    /// Configure exactly one callback. Header admission never receives a proof.
    authorize: ?*const fn (?*anyopaque, Io, Io.Timeout, []const u8, std.http.Method, Proof) Error!Admission = null,
    authorize_headers: ?*const fn (?*anyopaque, Io, Io.Timeout, []const u8, std.http.Method, []const remote.Header) Error!Admission = null,

    fn admit(authority: Authority, io: Io, timeout: Io.Timeout, namespace: []const u8, request: Request) Error!Admission {
        if ((authority.authorize == null) == (authority.authorize_headers == null)) return error.InvalidConfiguration;
        if (authority.authorize_headers) |check|
            return check(authority.context, io, timeout, namespace, request.method, request.headers);
        return authority.authorize.?(authority.context, io, timeout, namespace, request.method, request.proof);
    }
};
pub const Budget = struct {
    context: ?*anyopaque,
    charge: *const fn (?*anyopaque, Io, Io.Timeout, []const u8, Proof, Kind) Error!bool,
    pub const Kind = enum { request, find_missing };
};

pub const Backend = union(enum) {
    memory: *memory.MemoryStore,
    files: *filesystem.FileStore,
    r2: *r2.Store,
    custom: struct {
        store: contract.Store,
        context: ?*anyopaque,
        get_bounded: *const fn (?*anyopaque, Runtime, Allocator, Digest, usize) Error!contract.Read,
        /// Atomically records publication or reports an existing artifact.
        publish_verified: *const fn (?*anyopaque, Runtime, Allocator, Digest, []const u8) Error!contract.Publication,
    },

    fn store(backend: Backend) contract.Store {
        return switch (backend) {
            .memory => |store_impl| store_impl.store(),
            .files => |store_impl| store_impl.store(),
            .r2 => |store_impl| store_impl.store(),
            .custom => |adapter| adapter.store,
        };
    }

    fn publish(backend: Backend, runtime: Runtime, allocator: Allocator, address: Digest, bytes: []const u8) Error!contract.Publication {
        return switch (backend) {
            .memory => |store_impl| store_impl.publishVerified(runtime, address, bytes),
            .files => |store_impl| store_impl.publishVerified(runtime, allocator, address, bytes),
            .r2 => |store_impl| store_impl.publishVerified(runtime, address, bytes),
            .custom => |adapter| adapter.publish_verified(adapter.context, runtime, allocator, address, bytes),
        };
    }

    fn get(backend: Backend, runtime: Runtime, allocator: Allocator, address: Digest, maximum: usize) Error!contract.Read {
        const read = try switch (backend) {
            .memory => |store_impl| store_impl.getBounded(runtime, allocator, address, .limited(maximum)),
            .files => |store_impl| store_impl.getBounded(runtime, allocator, address, .limited(maximum)),
            .r2 => |store_impl| store_impl.getBounded(runtime, allocator, address, maximum),
            .custom => |adapter| adapter.get_bounded(adapter.context, runtime, allocator, address, maximum),
        };
        if (read == .found and read.found.len > maximum) {
            read.deinit(allocator);
            return error.Unavailable;
        }
        return contract.verifyRead(runtime, allocator, address, read);
    }
};

pub const Limits = struct {
    max_artifact_bytes: usize = r2.max_artifact_bytes,
    total: u16 = 64,
    downloads: u16 = 16,
    uploads: u16 = 2,
    probes: u16 = 8,
    action_publications: u16 = 4,
    body_total_ms: i64 = 60_000,
    body_idle_ms: i64 = 10_000,
    dependency_ms: i64 = 30_000,
};

const Slot = enum { download, upload, probe, action_publication };
const Active = struct { total: u16 = 0, download: u16 = 0, upload: u16 = 0, probe: u16 = 0, action_publication: u16 = 0 };
const Permit = struct {
    server: ?*Server,
    io: Io,
    slot: ?Slot = null,

    fn take(permit: *Permit, slot: Slot) HostError!bool {
        const server = permit.server.?;
        try server.gate.lock(permit.io);
        defer server.gate.unlock(permit.io);
        const count = server.counter(slot);
        const limit = switch (slot) {
            .download => server.limits.downloads,
            .upload => server.limits.uploads,
            .probe => server.limits.probes,
            .action_publication => server.limits.action_publications,
        };
        if (count.* == limit) return false;
        count.* += 1;
        permit.slot = slot;
        return true;
    }

    fn release(permit: *Permit) void {
        const server = permit.server orelse return;
        permit.server = null;
        server.gate.lockUncancelable(permit.io);
        defer server.gate.unlock(permit.io);
        server.active.total -= 1;
        if (permit.slot) |slot| server.counter(slot).* -= 1;
    }
};

pub const Response = struct {
    status: u16,
    content_type: ?[]const u8 = null,
    allow: ?[]const u8 = null,
    www_authenticate: ?[]const u8 = null,
    retry_after: ?[]const u8 = null,
    body: []const u8 = &.{},
    owned: ?[]u8 = null,
    permit: ?Permit = null,

    /// End delivery, including failed writes and downstream cancellation.
    /// Successful downloads hold their admission until this call.
    pub fn deinit(response: *Response, allocator: Allocator) void {
        if (response.owned) |owned| allocator.free(owned);
        if (response.permit) |*permit| permit.release();
        response.* = undefined;
    }

    pub fn header(response: Response, name: []const u8) ?[]const u8 {
        if (std.ascii.eqlIgnoreCase(name, contract_name)) return contract_value;
        if (std.ascii.eqlIgnoreCase(name, "content-type")) return response.content_type;
        if (std.ascii.eqlIgnoreCase(name, "allow")) return response.allow;
        if (std.ascii.eqlIgnoreCase(name, "www-authenticate")) return response.www_authenticate;
        if (std.ascii.eqlIgnoreCase(name, "retry-after")) return response.retry_after;
        return null;
    }
};

pub const Server = struct {
    namespace: []const u8,
    backend: Backend,
    actions: ?action_cache.Store = null,
    authority: Authority,
    budget: ?Budget,
    limits: Limits,
    gate: Io.Mutex = .init,
    active: Active = .{},

    /// Namespace and callbacks borrow the host scope. Keep this server alive
    /// until every accepted request and returned response has been released.
    pub fn init(namespace: []const u8, backend: Backend, authority: Authority, budget: ?Budget, limits: Limits) Error!Server {
        if ((authority.authorize == null) == (authority.authorize_headers == null) or
            namespace.len == 0 or namespace.len > 1024 or !std.unicode.utf8ValidateSlice(namespace) or
            std.mem.findScalar(u8, namespace, 0) != null or limits.max_artifact_bytes == 0 or
            limits.max_artifact_bytes > r2.max_artifact_bytes or limits.total == 0 or limits.downloads == 0 or
            limits.uploads == 0 or limits.probes == 0 or limits.action_publications == 0 or limits.body_total_ms <= 0 or limits.body_idle_ms <= 0 or limits.dependency_ms <= 0)
            return error.InvalidConfiguration;
        return .{ .namespace = namespace, .backend = backend, .authority = authority, .budget = budget, .limits = limits };
    }

    pub fn handle(server: *Server, runtime: Runtime, allocator: Allocator, request: Request) HostError!Response {
        defer if (request.body) |body| {
            const previous = runtime.io.swapCancelProtection(.blocked);
            defer _ = runtime.io.swapCancelProtection(previous);
            body.close(body.context, runtime.io);
        };
        try runtime.io.checkCancel();
        if (!std.mem.eql(u8, request.namespace, server.namespace)) return .{ .status = 404 };
        if (!validTarget(request.pathname) or request.query.len > max_target_bytes) return problem(400, "request URL is malformed");
        if (request.headers.len > 128) return problem(400, "request headers exceed the configured bound");
        for (request.headers) |header_field| {
            if (header_field.name.len > 256 or header_field.value.len > 16 * 1024)
                return problem(400, "request headers exceed the configured bound");
        }
        var permit = (try server.begin(runtime.io)) orelse return busy("too many simultaneous cache requests");
        defer permit.release();
        var response = server.route(runtime, allocator, request, &permit) catch |err| switch (err) {
            error.Canceled, error.OutOfMemory => |host| return host,
            else => {
                runtime.report(.storage_failed, err);
                return problem(503, "the cache tier failed to answer");
            },
        };
        if (request.method == .GET and response.status == 200 and response.owned != null) {
            response.permit = permit;
            permit.server = null;
        }
        return response;
    }

    fn counter(server: *Server, slot: Slot) *u16 {
        return switch (slot) {
            .download => &server.active.download,
            .upload => &server.active.upload,
            .probe => &server.active.probe,
            .action_publication => &server.active.action_publication,
        };
    }

    fn begin(server: *Server, io: Io) HostError!?Permit {
        try server.gate.lock(io);
        defer server.gate.unlock(io);
        if (server.active.total == server.limits.total) return null;
        server.active.total += 1;
        return .{ .server = server, .io = io };
    }

    fn route(server: *Server, runtime: Runtime, allocator: Allocator, request: Request, permit: *Permit) Error!Response {
        const bounded = runtime.bounded(server.limits.dependency_ms);
        try ready(bounded);
        const grant = switch (try server.authority.admit(bounded.io, bounded.timeout, server.namespace, request)) {
            .unauthenticated => return .{ .status = 401, .www_authenticate = "Bearer realm=\"smithers-build-cache\"" },
            .forbidden => return forbidden(),
            .allowed => |value| value,
        };
        try ready(bounded);
        if ((request.method == .PUT or request.method == .DELETE) and grant.access != .write) return forbidden();
        if (!try server.charge(runtime, grant, .request)) return throttled("this credential's request budget is spent");
        if (std.mem.startsWith(u8, request.pathname, "/ac/")) {
            const actions = server.actions orelse return .{ .status = 404 };
            return server.action(actions, runtime, allocator, request, grant, permit);
        }
        const prefix = "/cas/";
        if (!std.mem.startsWith(u8, request.pathname, prefix)) return .{ .status = 404 };
        const segment = request.pathname[prefix.len..];
        if (std.mem.findScalar(u8, segment, '/') != null) return .{ .status = 404 };
        if (!grant.cas or (grant.access == .read and grant.action_key_prefix.len > 0)) return forbidden();
        if (std.mem.eql(u8, segment, "findMissing")) {
            if (!try permit.take(.probe)) return busy("too many simultaneous findMissing requests");
            if (!try server.charge(runtime, grant, .find_missing)) return throttled("this credential's findMissing budget is spent");
            return server.findMissing(runtime, allocator, request);
        }
        var decoded: [max_target_bytes]u8 = undefined;
        const text = decodeSegment(segment, &decoded) orelse return problem(400, "digest must be valid URL encoding");
        if (request.method == .GET and !try permit.take(.download)) return busy("too many simultaneous artifact downloads");
        if (request.method == .PUT and !try permit.take(.upload)) return busy("too many simultaneous artifact transfers");
        const address = Digest.parse(text) catch return problem(400, "digest must be 64 lowercase hex characters");
        return switch (request.method) {
            .GET => server.get(runtime, allocator, address),
            .HEAD => server.head(runtime, allocator, address),
            .PUT => server.put(runtime, allocator, request, address),
            else => .{ .status = 405, .allow = "GET, HEAD, PUT" },
        };
    }

    fn action(server: *Server, store: action_cache.Store, runtime: Runtime, allocator: Allocator, request: Request, grant: Grant, permit: *Permit) Error!Response {
        const segment = request.pathname["/ac/".len..];
        if (std.mem.findScalar(u8, segment, '/') != null) return .{ .status = 404 };
        var decoded: [max_target_bytes]u8 = undefined;
        const name = decodeSegment(segment, &decoded) orelse return problem(400, "keyDigest must be valid URL encoding");
        if (grant.access == .read and !std.mem.startsWith(u8, name, grant.action_key_prefix)) return forbidden();
        if (request.method == .PUT and !try permit.take(.action_publication)) return busy("too many simultaneous action-cache publications");
        if (name.len == 0) return problem(400, "empty keyDigest");
        if (name.len > admission.max_key_bytes) return problem(400, "keyDigest must be at most 512 UTF-8 bytes");
        if (!admission.validKey(name)) return problem(400, "keyDigest must not contain control characters");
        const key: action_cache.Key = .{ .namespace = server.namespace, .text = name };
        return switch (request.method) {
            .GET => server.getAction(store, runtime, allocator, key, request.query),
            .PUT => server.putAction(store, runtime, allocator, key, request),
            .DELETE => server.deleteAction(store, runtime, key, request.query),
            else => .{ .status = 405, .allow = "GET, PUT, DELETE" },
        };
    }

    fn getAction(server: *const Server, store: action_cache.Store, runtime: Runtime, allocator: Allocator, key: action_cache.Key, query: []const u8) Error!Response {
        const params = parseFenceQuery(query);
        if (params.run != null or params.sequence != null) return unsupportedProvenance();
        const bounded = runtime.bounded(server.limits.dependency_ms);
        try ready(bounded);
        const body = try store.get(store.context, bounded, allocator, key, action_cache.max_body_bytes);
        errdefer if (body) |bytes| allocator.free(bytes);
        try ready(bounded);
        const bytes = body orelse return .{ .status = 404 };
        publication.validateStoredBodyWith(allocator, key.text, bytes, .hosted) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.Unavailable,
        };
        return .{ .status = 200, .content_type = "application/json", .body = bytes, .owned = bytes };
    }

    fn putAction(server: *const Server, store: action_cache.Store, runtime: Runtime, allocator: Allocator, key: action_cache.Key, request: Request) Error!Response {
        if (refuseCobuildFence(request.headers)) |refusal| return refusal;
        if (!isJson(mediaType(request.headers))) return problem(415, "content-type must be application/json");
        const received = try readBody(runtime, allocator, request, action_cache.max_body_bytes, server.limits);
        const body = switch (received) {
            .refused => |response| return response,
            .bytes => |bytes| bytes,
        };
        defer allocator.free(body);
        var value = publication.parseActionWith(allocator, key.text, .{
            .bytes = body,
            .content_type = mediaType(request.headers),
        }, .hosted) catch |err| return publicationProblem(err);
        defer value.deinit();
        const references = try allocator.alloc(Digest, value.references.len);
        defer allocator.free(references);
        for (value.references, references) |*name, *digest| digest.* = try Digest.parse(name);
        const reply = try std.json.Stringify.valueAlloc(allocator, .{ .keyDigest = key.text }, .{});
        var delivered = false;
        defer if (!delivered) allocator.free(reply);
        const bounded = runtime.bounded(server.limits.dependency_ms);
        try ready(bounded);
        const result = try store.put(store.context, bounded, allocator, key, .{
            .body = value.body,
            .result_json = value.result_json,
            .created_at_ms = value.created_at_ms,
            .references = references,
        });
        try ready(bounded);
        return switch (result) {
            .inserted => inserted: {
                delivered = true;
                break :inserted .{ .status = 201, .content_type = "application/json", .body = reply, .owned = reply };
            },
            .identical => .{ .status = 200 },
            .conflict => .{ .status = 409 },
        };
    }

    fn deleteAction(server: *const Server, store: action_cache.Store, runtime: Runtime, key: action_cache.Key, query: []const u8) Error!Response {
        const params = parseFenceQuery(query);
        if (params.repeated) return problem(400, "deletion fence parameters must not be repeated");
        if ((params.run == null) != (params.sequence == null)) return incompleteFence();
        var run_buffer: [admission.max_run_id_bytes]u8 = undefined;
        const fence: ?action_cache.Fence = if (params.run) |run| parsed: {
            var raw_buffer: [max_target_bytes]u8 = undefined;
            const run_id = replaceMalformedUtf8(decodeQuery(run, &raw_buffer), &run_buffer) orelse
                return problem(400, "recordedRunId must be a non-empty bounded string");
            if (!admission.validRunId(run_id)) return problem(400, "recordedRunId must be a non-empty bounded string");
            var seq_buffer: [max_target_bytes]u8 = undefined;
            const event_seq = safeSequence(decodeQuery(params.sequence.?, &seq_buffer)) orelse
                return problem(400, "recordedEventSeq must be a non-negative safe integer");
            break :parsed .{ .run_id = run_id, .event_seq = event_seq };
        } else null;
        const bounded = runtime.bounded(server.limits.dependency_ms);
        try ready(bounded);
        const deleted = try store.delete(store.context, bounded, key, fence);
        try ready(bounded);
        return .{ .status = if (deleted) 200 else 404 };
    }

    fn charge(server: *const Server, runtime: Runtime, grant: Grant, kind: Budget.Kind) Error!bool {
        const budget = server.budget orelse return true;
        const bounded = runtime.bounded(server.limits.dependency_ms);
        try ready(bounded);
        const allowed = try budget.charge(budget.context, bounded.io, bounded.timeout, server.namespace, grant.subject, kind);
        try ready(bounded);
        return allowed;
    }

    fn get(server: *const Server, runtime: Runtime, allocator: Allocator, address: Digest) Error!Response {
        const bounded = runtime.bounded(server.limits.dependency_ms);
        try ready(bounded);
        const result = try server.backend.get(bounded, allocator, address, server.limits.max_artifact_bytes);
        errdefer result.deinit(allocator);
        try ready(bounded);
        return switch (result) {
            .missing => .{ .status = 404 },
            .corruption => error.Unavailable,
            .found => |body| .{ .status = 200, .content_type = "application/octet-stream", .owned = body, .body = body },
        };
    }

    fn head(server: *const Server, runtime: Runtime, allocator: Allocator, address: Digest) Error!Response {
        const bounded = runtime.bounded(server.limits.dependency_ms);
        try ready(bounded);
        const present = try server.backend.store().has(bounded, allocator, &address.text());
        try ready(bounded);
        return .{ .status = if (present) 200 else 404 };
    }

    fn put(server: *const Server, runtime: Runtime, allocator: Allocator, request: Request, address: Digest) Error!Response {
        if (headerValue(request.headers, "content-range") != null)
            return problem(400, "content-range is not supported; send the whole blob in one request");
        if (!std.ascii.eqlIgnoreCase(mediaType(request.headers), "application/octet-stream"))
            return problem(415, "content-type must be application/octet-stream");
        const payload = try readBody(runtime, allocator, request, server.limits.max_artifact_bytes, server.limits);
        const body = switch (payload) {
            .refused => |response| return response,
            .bytes => |bytes| bytes,
        };
        defer allocator.free(body);
        const digest = try runtime.hash.hash(body);
        if (!digest.eql(address)) {
            const output = try std.fmt.allocPrint(allocator, "{{\"error\":\"bytes digest to {s}\"}}", .{&digest.text()});
            return .{ .status = 400, .content_type = "application/json", .body = output, .owned = output };
        }
        const bounded = runtime.bounded(server.limits.dependency_ms);
        try ready(bounded);
        const result = try server.backend.publish(bounded, allocator, address, body);
        try ready(bounded);
        return .{ .status = if (result == .inserted) 201 else 200 };
    }

    fn findMissing(server: *const Server, runtime: Runtime, allocator: Allocator, request: Request) Error!Response {
        if (request.method != .POST) return .{ .status = 405, .allow = "POST" };
        if (!isJson(mediaType(request.headers))) return problem(415, "content-type must be application/json");
        const payload = try readBody(runtime, allocator, request, max_batch_body, server.limits);
        const body = switch (payload) {
            .refused => |response| return response,
            .bytes => |bytes| bytes,
        };
        defer allocator.free(body);
        const text = if (std.mem.startsWith(u8, body, "\xef\xbb\xbf")) body[3..] else body;
        if (!std.unicode.utf8ValidateSlice(text)) return problem(400, "body must be UTF-8 JSON");
        json.preflight(allocator, text, .{ .max_frame = max_batch_body, .max_depth = 16 }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return problem(400, "body must be valid JSON"),
        };
        var parsed = std.json.parseFromSlice(json.Json, allocator, text, .{ .allocate = .alloc_always }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.DuplicateField => return problem(400, "body contains a duplicate object member name"),
            else => return problem(400, "body must be valid JSON"),
        };
        defer parsed.deinit();
        if (parsed.value != .object or parsed.value.object.count() != 1) return problem(400, "body must be exactly {\\\"digests\\\":[...]}");
        const digests = parsed.value.object.get("digests") orelse return problem(400, "body must be exactly {\\\"digests\\\":[...]}");
        if (digests != .array) return problem(400, "body must be {\\\"digests\\\":[...]}");
        if (digests.array.items.len > max_batch_digests) return problem(413, "at most 1000 digests may be probed at once");
        if (digests.array.items.len == 0) return .{ .status = 200, .content_type = "application/json", .body = "{\"missing\":[]}" };
        var ordered: std.ArrayList(Digest) = .empty;
        defer ordered.deinit(allocator);
        var asked: std.AutoHashMapUnmanaged(Digest, bool) = .empty;
        defer asked.deinit(allocator);
        for (digests.array.items) |value| {
            if (value != .string) return problem(400, "every digest must be 64 lowercase hex characters");
            const address = Digest.parse(value.string) catch return problem(400, "every digest must be 64 lowercase hex characters");
            const slot = try asked.getOrPut(allocator, address);
            if (slot.found_existing) continue;
            slot.value_ptr.* = false;
            try ordered.append(allocator, address);
        }
        const snapshot = try allocator.dupe(Digest, ordered.items);
        defer allocator.free(snapshot);
        const bounded = runtime.bounded(server.limits.dependency_ms);
        try ready(bounded);
        const missing = try server.backend.store().findMissingAddresses(bounded, allocator, snapshot);
        defer allocator.free(missing);
        try ready(bounded);
        for (missing) |address| {
            const slot = asked.getPtr(address) orelse return error.Unavailable;
            if (slot.*) return error.Unavailable;
            slot.* = true;
        }
        var response: Io.Writer.Allocating = .init(allocator);
        defer response.deinit();
        const writer = &response.writer;
        writer.writeAll("{\"missing\":[") catch return error.OutOfMemory;
        var first = true;
        for (ordered.items) |address| {
            if (!asked.get(address).?) continue;
            if (!first) writer.writeByte(',') catch return error.OutOfMemory;
            first = false;
            writer.print("\"{s}\"", .{&address.text()}) catch return error.OutOfMemory;
        }
        writer.writeAll("]}") catch return error.OutOfMemory;
        const output = try response.toOwnedSlice();
        return .{ .status = 200, .content_type = "application/json", .body = output, .owned = output };
    }
};

const FenceQuery = struct {
    run: ?[]const u8 = null,
    sequence: ?[]const u8 = null,
    repeated: bool = false,
};

fn parseFenceQuery(query: []const u8) FenceQuery {
    var result: FenceQuery = .{};
    var entries = std.mem.splitScalar(u8, query, '&');
    var buffer: [max_target_bytes]u8 = undefined;
    while (entries.next()) |entry| {
        const encoded, const value = std.mem.cutScalar(u8, entry, '=') orelse .{ entry, "" };
        const name = decodeQuery(encoded, &buffer);
        const slot = if (std.mem.eql(u8, name, "recordedRunId"))
            &result.run
        else if (std.mem.eql(u8, name, "recordedEventSeq"))
            &result.sequence
        else
            continue;
        if (slot.* != null) result.repeated = true;
        slot.* = value;
    }
    return result;
}

fn decodeQuery(input: []const u8, buffer: *[max_target_bytes]u8) []const u8 {
    var index: usize = 0;
    var written: usize = 0;
    while (index < input.len) : (written += 1) {
        const byte = input[index];
        if (byte == '%' and input.len - index >= 3) {
            if (hexByte(input[index + 1], input[index + 2])) |decoded| {
                buffer[written] = decoded;
                index += 3;
                continue;
            }
        }
        buffer[written] = if (byte == '+') ' ' else byte;
        index += 1;
    }
    return buffer[0..written];
}

fn hexByte(first: u8, second: u8) ?u8 {
    const high = std.fmt.charToDigit(first, 16) catch return null;
    const low = std.fmt.charToDigit(second, 16) catch return null;
    return high * 16 + low;
}

/// URLSearchParams replaces malformed UTF-8 after form percent decoding.
fn replaceMalformedUtf8(input: []const u8, buffer: *[admission.max_run_id_bytes]u8) ?[]const u8 {
    var rest = input;
    var written: usize = 0;
    while (rest.len > 0) {
        const first = rest[0];
        const width: usize = switch (first) {
            0...0x7f => 1,
            0xc2...0xdf => 2,
            0xe0...0xef => 3,
            0xf0...0xf4 => 4,
            else => 0,
        };
        var consumed: usize = 1;
        while (consumed < @min(width, rest.len)) : (consumed += 1) {
            const byte = rest[consumed];
            if (byte < 0x80 or byte > 0xbf) break;
            if (consumed != 1) continue;
            if ((first == 0xe0 and byte < 0xa0) or (first == 0xed and byte > 0x9f) or
                (first == 0xf0 and byte < 0x90) or (first == 0xf4 and byte > 0x8f)) break;
        }
        const bytes = if (consumed == width) rest[0..width] else "ï¿½";
        if (bytes.len > buffer.len - written) return null;
        @memcpy(buffer[written..][0..bytes.len], bytes);
        written += bytes.len;
        rest = rest[consumed..];
    }
    return buffer[0..written];
}

fn safeSequence(text: []const u8) ?u64 {
    if (text.len == 0) return null;
    for (text) |byte| if (!std.ascii.isDigit(byte)) return null;
    const value = std.fmt.parseInt(u64, text, 10) catch return null;
    return if (value <= admission.safe_integer) value else null;
}

/// A cobuild fence asks the service to publish only while its owner holds a lease.
/// This service has no lease coordinator, so a well-formed fence is never current.
/// Ignoring one would store a replaced owner's result and report it as published.
fn refuseCobuildFence(headers: []const remote.Header) ?Response {
    const id = headerValue(headers, "smithers-cobuild-id");
    const owner = headerValue(headers, "smithers-cobuild-owner");
    if (id == null and owner == null) return null;
    if (id == null or owner == null) return problem(400, "Smithers-Cobuild-Id and Smithers-Cobuild-Owner must be supplied together");
    if (!lowerHex(id.?, 64)) return problem(400, "Smithers-Cobuild-Id must be 64 lowercase hex characters");
    if (!lowerHex(owner.?, 32)) return problem(400, "Smithers-Cobuild-Owner must be 32 lowercase hex characters");
    return .{
        .status = 412,
        .content_type = "application/json",
        .body = "{\"code\":\"COBUILD_LEASE_LOST\",\"error\":\"this cobuild owner does not hold the lease, so its result was not published\"}",
    };
}

fn lowerHex(text: []const u8, length: usize) bool {
    if (text.len != length) return false;
    for (text) |byte| switch (byte) {
        '0'...'9', 'a'...'f' => {},
        else => return false,
    };
    return true;
}

fn unsupportedProvenance() Response {
    return .{
        .status = 422,
        .content_type = "application/json",
        .body = "{\"code\":\"UNSUPPORTED_PROVENANCE\",\"error\":\"the hosted cache supports result-only arbitration, not journal provenance\"}",
    };
}

fn incompleteFence() Response {
    return problem(400, "recordedRunId and recordedEventSeq must be supplied together");
}

fn publicationProblem(err: publication.Error) Error!Response {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.UnsupportedContentType => problem(415, "content-type must be application/json"),
        error.BodyTooLarge => problem(413, "request body exceeds the configured bound"),
        error.InvalidUtf8 => problem(400, "body must be UTF-8 JSON"),
        error.InvalidJson => problem(400, "body must be valid JSON"),
        error.DuplicateMember => problem(400, "body contains a duplicate object member name"),
        error.LossyNumber => problem(400, "body contains a JSON number that does not round-trip through a double"),
        error.KeyMismatch => problem(400, "keyDigest must match the request path when supplied"),
        error.RowTooLarge => problem(413, "publication and its result exceed the stored row bound"),
        error.UnsupportedProvenance => unsupportedProvenance(),
        error.InvalidMetadata => problem(400, "body contains invalid or unsupported cache metadata"),
        error.InvalidCreatedAt => problem(400, "createdAtMs must be a non-negative safe integer"),
        error.IncompleteProvenance => incompleteFence(),
        error.InvalidProvenance => problem(400, "publication provenance is invalid"),
        else => error.Unavailable,
    };
}

const BodyResult = union(enum) { bytes: []u8, refused: Response };

fn readBody(runtime: Runtime, allocator: Allocator, request: Request, limit: usize, limits: Limits) Error!BodyResult {
    const declared: ?usize = if (headerValue(request.headers, "content-length")) |length| parsed: {
        if (length.len == 0) return .{ .refused = problem(400, "invalid content-length") };
        for (length) |byte| if (!std.ascii.isDigit(byte)) return .{ .refused = problem(400, "invalid content-length") };
        const value = std.fmt.parseInt(usize, length, 10) catch return tooLarge();
        if (value > limit) return tooLarge();
        break :parsed value;
    } else null;
    const body = request.body orelse {
        if ((declared orelse 0) != 0) return lengthMismatch();
        return .{ .bytes = try allocator.alloc(u8, 0) };
    };
    const total = runtime.bounded(limits.body_total_ms);
    const ceiling = declared orelse limit;
    var stored: std.ArrayList(u8) = .empty;
    defer stored.deinit(allocator);
    if (declared) |size| try stored.ensureTotalCapacityPrecise(allocator, size);
    var buffer: [8192]u8 = undefined;
    for (0..r2.max_body_chunks + 1) |index| {
        const next = total.bounded(limits.body_idle_ms);
        try ready(next);
        const remaining = ceiling - stored.items.len;
        const output = buffer[0..@min(buffer.len, remaining + 1)];
        const step = try body.read(body.context, total.io, output, next.timeout);
        try ready(next);
        switch (step) {
            .eof => {
                if (declared != null and remaining != 0) return lengthMismatch();
                return .{ .bytes = try stored.toOwnedSlice(allocator) };
            },
            .chunk => |count| {
                if (index == r2.max_body_chunks) return .{ .refused = problem(413, "request body has too many chunks") };
                if (count > output.len) return .{ .refused = problem(400, "request body must be a byte stream") };
                if (count > limit - stored.items.len) return tooLarge();
                if (count > remaining) return lengthMismatch();
                const needed = stored.items.len + count;
                if (needed > stored.capacity) try stored.ensureTotalCapacityPrecise(allocator, @min(ceiling, @max(needed, stored.capacity *| 2)));
                stored.appendSliceAssumeCapacity(output[0..count]);
            },
        }
    }
    return .{ .refused = problem(413, "request body has too many chunks") };
}

fn ready(runtime: Runtime) Error!void {
    try runtime.io.checkCancel();
    if (runtime.timeout.toDurationFromNow(runtime.io)) |remaining| {
        if (remaining.raw.nanoseconds <= 0) return error.TransportFailed;
    }
}

fn validTarget(target: []const u8) bool {
    if (target.len == 0 or target.len > max_target_bytes or target[0] != '/' or !std.unicode.utf8ValidateSlice(target)) return false;
    for (target) |byte| if (byte < 0x20 or byte == 0x7f or byte == '?' or byte == '#' or byte == '\\') return false;
    return true;
}

fn decodeSegment(segment: []const u8, output: *[max_target_bytes]u8) ?[]const u8 {
    var i: usize = 0;
    var n: usize = 0;
    while (i < segment.len) : (n += 1) {
        if (segment[i] == '%') {
            if (segment.len - i < 3) return null;
            output[n] = hexByte(segment[i + 1], segment[i + 2]) orelse return null;
            i += 3;
        } else {
            output[n] = segment[i];
            i += 1;
        }
    }
    return if (std.unicode.utf8ValidateSlice(output[0..n])) output[0..n] else null;
}

fn headerValue(headers: []const remote.Header, name: []const u8) ?[]const u8 {
    var found: ?[]const u8 = null;
    for (headers) |header| {
        if (!std.ascii.eqlIgnoreCase(header.name, name)) continue;
        if (found != null) return ",";
        found = header.value;
    }
    return found;
}

fn mediaType(headers: []const remote.Header) []const u8 {
    const value = headerValue(headers, "content-type") orelse return "";
    return std.mem.trim(u8, value[0 .. std.mem.findScalar(u8, value, ';') orelse value.len], " \t");
}

fn isJson(media: []const u8) bool {
    if (std.ascii.eqlIgnoreCase(media, "application/json")) return true;
    const start = "application/";
    const end = "+json";
    if (media.len <= start.len + end.len or !std.ascii.startsWithIgnoreCase(media, start) or !std.ascii.endsWithIgnoreCase(media, end))
        return false;
    for (media[start.len .. media.len - end.len]) |byte| {
        if (!std.ascii.isAlphanumeric(byte) and std.mem.findScalar(u8, "!#$&^_.+-", byte) == null) return false;
    }
    return true;
}

fn problem(status: u16, comptime message: []const u8) Response {
    return .{ .status = status, .content_type = "application/json", .body = "{\"error\":\"" ++ message ++ "\"}" };
}

fn forbidden() Response {
    return problem(403, "this credential may read the cache but not publish to it");
}

fn busy(comptime reason: []const u8) Response {
    var response = problem(429, reason);
    response.retry_after = "1";
    return response;
}

fn throttled(comptime reason: []const u8) Response {
    var response = problem(429, reason);
    response.retry_after = "10";
    return response;
}

fn tooLarge() BodyResult {
    return .{ .refused = problem(413, "request body exceeds the configured bound") };
}

fn lengthMismatch() BodyResult {
    return .{ .refused = problem(400, "content-length does not match the request body") };
}
