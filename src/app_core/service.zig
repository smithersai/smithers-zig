//! One principal-bound catalog, projection and launch admission surface.
const std = @import("std");
const bounded = @import("../bounded_json.zig");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");
const identity = @import("principal.zig");
const auth = @import("credentials.zig");
const cause = @import("cause.zig");

const Allocator = std.mem.Allocator;
const Text = []const u8;
const Json = std.json.Value;

pub const CoreError = Allocator.Error || std.Io.Cancelable || error{
    NotFound,
    PersonOnly,
    ReceiptRequired,
    CapabilityExceeded,
    Unauthorized,
    InvalidPayload,
    ProvenanceMissing,
    OperationFailed,
    InvalidCursor,
    InvalidRegistration,
};
pub const tag = "@smthrs/app-core/CoreError";
pub const catalog_page_size = 64;
pub const protected_reason = "A protected act needs the person's confirmation.";

pub const payload_limits: bounded.Limits = .{
    .max_bytes = 65_536,
    .max_depth = 32,
    .max_members = 4_096,
    .max_nodes = 16_384,
    .max_string_bytes = 65_536,
    .max_key_bytes = 256,
};

pub fn reason(failure: CoreError) ?Text {
    return switch (failure) {
        error.OutOfMemory, error.Canceled => null,
        error.NotFound => "not_found",
        error.PersonOnly => "person_only",
        error.ReceiptRequired => "receipt_required",
        error.CapabilityExceeded => "capability_exceeded",
        error.Unauthorized => "unauthorized",
        error.InvalidPayload => "invalid_payload",
        error.ProvenanceMissing => "provenance_missing",
        error.OperationFailed => "operation_failed",
        error.InvalidCursor => "invalid_cursor",
        error.InvalidRegistration => "invalid_registration",
    };
}

pub const Metadata = struct {
    tag: Text,
    title: Text,
    description: ?Text = null,
    capabilities: []const Text = &.{},
};

pub const Registration = union(enum) {
    flow: struct {
        meta: Metadata,
        payload_schema: Json,
        person_only: ?Text = null,
        protected: bool = false,
        private: bool = false,
    },
    projection: struct {
        meta: Metadata,
        collection: Text,
    },
};

pub const Entry = struct {
    kind: enum { flow, query },
    tag: Text,
    title: Text,
    description: Text,
    payload: Json,
    capabilities: []const Text,
    person_only: ?Text,
    protected: bool,
    read_only: bool,

    pub fn delegable(entry: Entry) bool {
        return entry.person_only == null and !entry.protected;
    }

    pub fn jsonStringify(entry: Entry, stream: anytype) !void {
        try stream.beginObject();
        inline for (.{ "kind", "tag", "title", "description", "payload", "capabilities", "protected" }) |field| {
            try stream.objectField(field);
            try stream.write(@field(entry, field));
        }
        if (entry.person_only) |detail| {
            try stream.objectField("personOnly");
            try stream.write(detail);
        }
        try stream.objectField("readOnly");
        try stream.write(entry.read_only);
        try stream.endObject();
    }
};

const Record = struct {
    metadata_arena: *std.heap.ArenaAllocator,
    entry: Entry,
    stored_schema: bounded.Result,
    route: union(enum) { flow: bool, projection: Text, cause },
};

pub const CatalogPage = struct {
    arena: *std.heap.ArenaAllocator,
    entries: []const Entry,
    next: ?Text,

    pub fn deinit(value: *CatalogPage) void {
        identity.release(value.arena);
        value.* = undefined;
    }

    pub fn jsonStringify(value: CatalogPage, stream: anytype) !void {
        if (value.next) |next| {
            try stream.write(.{ .entries = value.entries, .next = next });
        } else {
            try stream.write(.{ .entries = value.entries });
        }
    }
};

pub const SchemaValidator = struct {
    context: ?*anyopaque,
    check: *const fn (?*anyopaque, Allocator, std.Io, Json, Json) CoreError!bool,
};

pub const StoredCause = struct { receipt: cause.Receipt, owner: ?Text = null };
pub const CauseLookup = struct { seq: u64, value: ?StoredCause };
pub const Rows = struct { seq: u64, values: []const Json };

pub const ProjectionStore = struct {
    context: ?*anyopaque,
    rows: *const fn (?*anyopaque, Allocator, std.Io, Text, ?Text) CoreError!Rows,
    provenance: *const fn (?*anyopaque, Allocator, std.Io, Text) CoreError!CauseLookup,
};

pub const Intent = struct { operation: Text, payload: ?Json = null, receipt: ?Text = null };
pub const Query = struct { query: Text, params: ?Json = null };

pub const Page = struct {
    arena: *std.heap.ArenaAllocator,
    rows: []const Json,
    cursor: Text,

    pub fn deinit(value: *Page) void {
        identity.release(value.arena);
        value.* = undefined;
    }

    pub fn jsonStringify(value: Page, stream: anytype) !void {
        try stream.write(.{ .rows = value.rows, .cursor = value.cursor });
    }
};

pub const Launch = struct {
    arena: *std.heap.ArenaAllocator,
    admitted: bounded.Result,
    authority: identity.Authority,
    operation: Text,
    payload: Json,
    prompt_hash: [32]u8,
    private: bool,
    protected: bool,

    pub fn deinit(launch: *Launch) void {
        launch.admitted.deinit();
        identity.release(launch.arena);
        launch.* = undefined;
    }
};

pub const Service = struct {
    arena: *std.heap.ArenaAllocator,
    allocator: Allocator,
    io: std.Io,
    credentials: *auth.Issuer,
    digest: crypto.Digest,
    validator: SchemaValidator,
    projections: ProjectionStore,
    mutex: std.Io.Mutex = .init,
    records: std.ArrayList(Record) = .empty,
    by_tag: std.StringHashMapUnmanaged(usize) = .empty,

    pub fn init(
        allocator: Allocator,
        io: std.Io,
        credentials: *auth.Issuer,
        digest: crypto.Digest,
        validator: SchemaValidator,
        projections: ProjectionStore,
        cause_caps: []const Text,
        registrations: []const Registration,
    ) CoreError!Service {
        const arena = try identity.own(allocator);
        var service: Service = .{
            .arena = arena,
            .allocator = allocator,
            .io = io,
            .credentials = credentials,
            .digest = digest,
            .validator = validator,
            .projections = projections,
        };
        errdefer service.deinit();
        const source = "{\"type\":\"object\",\"properties\":{\"ref\":{\"type\":\"string\",\"minLength\":1}}," ++
            "\"required\":[\"ref\"],\"additionalProperties\":false}";
        try service.registerQuery(.{
            .tag = cause.query,
            .title = "Cause of an output",
            .description = "The run, attempt and plan revision that produced an output.",
            .capabilities = cause_caps,
        }, source, .cause);
        for (registrations) |entry| try service.register(entry);
        return service;
    }

    pub fn deinit(service: *Service) void {
        for (service.records.items) |*record| {
            record.stored_schema.deinit();
            identity.release(record.metadata_arena);
        }
        identity.release(service.arena);
        service.* = undefined;
    }

    pub fn open(service: *Service, evidence: identity.Evidence) identity.Error!Bound {
        return service.bind(try service.credentials.mint(evidence));
    }

    pub fn bind(service: *Service, principal: auth.Principal) Bound {
        return .{ .handle = @ptrCast(service), .principal = principal };
    }

    pub fn confirm(
        service: *Service,
        allocator: Allocator,
        evidence: identity.Evidence,
        intent: Intent,
    ) (CoreError || identity.Error)!auth.Token {
        if (evidence != .person) return error.UnknownDoor;
        const principal = try service.credentials.mint(evidence);
        defer service.credentials.revoke(principal);
        var prepared = try service.bind(principal).prepare(allocator, intent);
        defer prepared.deinit();
        return service.credentials.receipt(principal, .{ .operation = prepared.operation, .target = prepared.prompt_hash });
    }

    pub fn register(service: *Service, item: Registration) CoreError!void {
        try service.mutex.lock(service.io);
        defer service.mutex.unlock(service.io);
        const meta = switch (item) {
            .flow => |flow| flow.meta,
            .projection => |projection| projection.meta,
        };
        if (!tagValid(meta.tag) or service.by_tag.contains(meta.tag)) return error.InvalidRegistration;
        switch (item) {
            .flow => |flow| {
                if (flow.payload_schema != .object or !stringFieldEquals(flow.payload_schema, "type", "object"))
                    return error.InvalidRegistration;
                var schema = try bounded.admit(service.allocator, flow.payload_schema, payload_limits, .{});
                errdefer schema.deinit();
                if (schema != .ok) return error.InvalidRegistration;
                const metadata = try identity.own(service.allocator);
                errdefer identity.release(metadata);
                const gpa = metadata.allocator();
                var entry = try ownedEntry(gpa, flow.meta, schema.ok.value);
                entry.kind = .flow;
                entry.read_only = false;
                entry.protected = flow.protected;
                if (flow.person_only) |detail| {
                    if (!identity.valid(detail)) return error.InvalidRegistration;
                    entry.person_only = try gpa.dupe(u8, detail);
                } else if (flow.protected) entry.person_only = protected_reason;
                try service.insert(.{
                    .metadata_arena = metadata,
                    .entry = entry,
                    .stored_schema = schema,
                    .route = .{ .flow = flow.private },
                });
            },
            .projection => |projection| {
                if (!identity.valid(projection.collection)) return error.InvalidRegistration;
                const source = "{\"type\":\"object\",\"properties\":{\"key\":{\"type\":\"string\",\"minLength\":1}}," ++
                    "\"additionalProperties\":false}";
                try service.registerQuery(projection.meta, source, .{ .projection = projection.collection });
            },
        }
    }

    fn registerQuery(service: *Service, meta: Metadata, schema_source: Text, route: @FieldType(Record, "route")) CoreError!void {
        const parsed = std.json.parseFromSlice(Json, service.allocator, schema_source, .{}) catch |failure| switch (failure) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidRegistration,
        };
        defer parsed.deinit();
        var schema = try bounded.admit(service.allocator, parsed.value, payload_limits, .{});
        errdefer schema.deinit();
        if (schema != .ok) return error.InvalidRegistration;
        const metadata = try identity.own(service.allocator);
        errdefer identity.release(metadata);
        const gpa = metadata.allocator();
        const entry = try ownedEntry(gpa, meta, schema.ok.value);
        const detached: @FieldType(Record, "route") = switch (route) {
            .projection => |name| .{ .projection = try gpa.dupe(u8, name) },
            else => route,
        };
        try service.insert(.{
            .metadata_arena = metadata,
            .entry = entry,
            .stored_schema = schema,
            .route = detached,
        });
    }

    fn insert(service: *Service, entry: Record) CoreError!void {
        if (service.by_tag.contains(entry.entry.tag)) return error.InvalidRegistration;
        const gpa = service.arena.allocator();
        try service.records.ensureUnusedCapacity(gpa, 1);
        try service.by_tag.put(gpa, entry.entry.tag, service.records.items.len);
        service.records.appendAssumeCapacity(entry);
    }

    fn lookup(service: *Service, entry: Text) CoreError!Record {
        try service.mutex.lock(service.io);
        defer service.mutex.unlock(service.io);
        const index = service.by_tag.get(entry) orelse return error.NotFound;
        return service.records.items[index];
    }
};

const BoundHandle = opaque {};

pub const Bound = struct {
    handle: *BoundHandle,
    principal: auth.Principal,

    fn engine(bound: Bound) *Service {
        return @ptrCast(@alignCast(bound.handle));
    }

    pub fn close(bound: Bound) void {
        bound.engine().credentials.revoke(bound.principal);
    }

    pub fn catalog(bound: Bound, allocator: Allocator, cursor: ?Text) CoreError!CatalogPage {
        const arena = try identity.own(allocator);
        errdefer identity.release(arena);
        const gpa = arena.allocator();
        var scratch = std.heap.ArenaAllocator.init(allocator);
        defer scratch.deinit();
        _ = try bound.who(scratch.allocator());
        const start = if (cursor) |value| decimal(value, 9) orelse return error.InvalidCursor else 0;
        const service = bound.engine();
        try service.mutex.lock(service.io);
        defer service.mutex.unlock(service.io);
        if (start > service.records.items.len) return error.InvalidCursor;
        const end = @min(service.records.items.len, start + catalog_page_size);
        const entries = try gpa.alloc(Entry, end - start);
        for (entries, service.records.items[start..end]) |*destination, record| {
            destination.* = try cloneEntry(gpa, record.entry);
        }
        return .{
            .arena = arena,
            .entries = entries,
            .next = if (end < service.records.items.len) try std.fmt.allocPrint(gpa, "{d}", .{end}) else null,
        };
    }

    pub fn read(bound: Bound, allocator: Allocator, query: Query) CoreError!Page {
        var scratch = std.heap.ArenaAllocator.init(allocator);
        defer scratch.deinit();
        const gpa = scratch.allocator();
        const principal = try bound.who(gpa);
        const service = bound.engine();
        const registered = try service.lookup(query.query);
        if (registered.route == .flow) return error.NotFound;
        try authorize(principal, registered.entry.capabilities);
        const params: Json = query.params orelse .{ .object = .empty };
        const store = service.projections;
        switch (registered.route) {
            .flow => return error.NotFound,
            .projection => |collection| {
                const key = try param(params, "key", false);
                const rows = try store.rows(store.context, gpa, service.io, collection, key);
                return page(allocator, rows.seq, rows.values);
            },
            .cause => {
                const reference = (try param(params, "ref", true)) orelse return error.InvalidPayload;
                const lookup = try store.provenance(store.context, gpa, service.io, reference);
                const stamped = lookup.value orelse return error.ProvenanceMissing;
                if (!identity.equal(stamped.receipt.output_ref, reference) or stamped.receipt.journal_seq > lookup.seq)
                    return error.OperationFailed;
                if (stamped.owner) |owner| {
                    if (!identity.equal(owner, principal.subject)) return error.Unauthorized;
                }
                const row = try projectJson(gpa, stamped.receipt);
                return page(allocator, lookup.seq, &.{row});
            },
        }
    }

    /// The caller can log a safe receipt refusal code. No token or payload is
    /// included in the error channel.
    pub fn admit(
        bound: Bound,
        allocator: Allocator,
        intent: Intent,
        receipt_refusal: ?*?Text,
    ) CoreError!Launch {
        if (receipt_refusal) |detail| detail.* = null;
        var launch = try bound.prepare(allocator, intent);
        errdefer launch.deinit();
        if (launch.protected) {
            const token = intent.receipt orelse return error.ReceiptRequired;
            bound.engine().credentials.redeem(token, bound.principal, .{
                .operation = launch.operation,
                .target = launch.prompt_hash,
            }) catch |failure| {
                if (failure == error.Canceled) return error.Canceled;
                if (failure == error.OutOfMemory) return error.OutOfMemory;
                if (receipt_refusal) |detail| detail.* = identity.reason(failure);
                return error.ReceiptRequired;
            };
        }
        return launch;
    }

    fn prepare(bound: Bound, allocator: Allocator, intent: Intent) CoreError!Launch {
        const arena = try identity.own(allocator);
        errdefer identity.release(arena);
        const gpa = arena.allocator();
        const principal = try bound.who(gpa);
        const service = bound.engine();
        const record = try service.lookup(intent.operation);
        if (record.route != .flow) return error.NotFound;
        const entry = record.entry;
        if (!entry.delegable() and principal.act != null) return error.PersonOnly;
        try authorize(principal, entry.capabilities);

        const input: Json = intent.payload orelse .{ .object = .empty };
        var normalized = try bounded.admit(allocator, input, payload_limits, .{});
        errdefer normalized.deinit();
        if (normalized != .ok or normalized.ok.value != .object) return error.InvalidPayload;
        const payload = normalized.ok.value;
        var scratch = std.heap.ArenaAllocator.init(allocator);
        defer scratch.deinit();
        const work = scratch.allocator();
        const schema = try cloneJson(work, entry.payload);
        const validation_payload = try cloneJson(work, payload);
        const validator = service.validator;
        if (!try validator.check(validator.context, work, service.io, schema, validation_payload)) return error.InvalidPayload;
        const hash = cause.promptHash(work, service.digest, entry.tag, payload) catch |failure| switch (failure) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.OperationFailed,
        };
        return .{
            .arena = arena,
            .admitted = normalized,
            .authority = principal,
            .operation = try gpa.dupe(u8, entry.tag),
            .payload = payload,
            .prompt_hash = hash,
            .private = record.route.flow,
            .protected = entry.protected,
        };
    }

    fn who(bound: Bound, allocator: Allocator) CoreError!identity.Authority {
        return (bound.engine().credentials.authority(allocator, bound.principal) catch |failure| switch (failure) {
            error.OutOfMemory => return error.OutOfMemory,
            error.Canceled => return error.Canceled,
            else => return error.Unauthorized,
        }) orelse return error.Unauthorized;
    }
};

fn authorize(principal: identity.Authority, required: []const Text) CoreError!void {
    for (required) |capability| {
        if (!identity.contains(principal.capabilities, capability)) return error.CapabilityExceeded;
    }
}

fn ownedEntry(allocator: Allocator, meta: Metadata, schema: Json) CoreError!Entry {
    if (!tagValid(meta.tag) or !identity.valid(meta.title)) return error.InvalidRegistration;
    const description = meta.description orelse meta.title;
    if (!identity.valid(description)) return error.InvalidRegistration;
    for (meta.capabilities) |capability| if (!identity.valid(capability)) return error.InvalidRegistration;
    return .{
        .kind = .query,
        .tag = try allocator.dupe(u8, meta.tag),
        .title = try allocator.dupe(u8, meta.title),
        .description = try allocator.dupe(u8, description),
        .capabilities = try identity.copyCapabilities(allocator, meta.capabilities),
        .payload = schema,
        .person_only = null,
        .protected = false,
        .read_only = true,
    };
}

fn cloneEntry(allocator: Allocator, source: Entry) CoreError!Entry {
    var result = try ownedEntry(allocator, .{
        .tag = source.tag,
        .title = source.title,
        .description = source.description,
        .capabilities = source.capabilities,
    }, try cloneJson(allocator, source.payload));
    result.kind = source.kind;
    result.person_only = if (source.person_only) |detail| try allocator.dupe(u8, detail) else null;
    result.protected = source.protected;
    result.read_only = source.read_only;
    return result;
}

fn tagValid(value: Text) bool {
    if (value.len == 0 or value.len > 256 or !std.ascii.isLower(value[0])) return false;
    var parts = std.mem.splitScalar(u8, value, '/');
    const first = parts.first();
    for (first[1..]) |byte| switch (byte) {
        'a'...'z', '0'...'9', '_', '-' => {},
        else => return false,
    };
    var depth: usize = 0;
    while (parts.next()) |part| {
        depth += 1;
        if (depth > 3 or part.len == 0 or !std.ascii.isAlphanumeric(part[0])) return false;
        for (part[1..]) |byte| switch (byte) {
            'A'...'Z', 'a'...'z', '0'...'9', '.', '_', '-' => {},
            else => return false,
        };
    }
    return true;
}

fn decimal(text: Text, max_digits: usize) ?usize {
    if (text.len == 0 or text.len > max_digits) return null;
    for (text) |byte| if (!std.ascii.isDigit(byte)) return null;
    return std.fmt.parseInt(usize, text, 10) catch null;
}

fn stringFieldEquals(object: Json, field: Text, expected: Text) bool {
    const value = object.object.get(field) orelse return false;
    return value == .string and identity.equal(value.string, expected);
}

fn param(object: Json, field: Text, required: bool) CoreError!?Text {
    if (object != .object or object.object.count() > 1) return error.InvalidPayload;
    const value = object.object.get(field) orelse {
        return if (required or object.object.count() != 0) error.InvalidPayload else null;
    };
    if (value != .string or value.string.len == 0 or !identity.valid(value.string)) return error.InvalidPayload;
    return value.string;
}

fn cloneJson(allocator: Allocator, value: Json) CoreError!Json {
    const serialized = canonical.serialize(allocator, value) catch |failure| switch (failure) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidPayload,
    };
    defer allocator.free(serialized);
    return parse(allocator, serialized);
}

fn projectJson(allocator: Allocator, value: anytype) CoreError!Json {
    const serialized = try std.json.Stringify.valueAlloc(allocator, value, .{});
    defer allocator.free(serialized);
    return parse(allocator, serialized);
}

fn parse(allocator: Allocator, bytes: Text) CoreError!Json {
    return std.json.parseFromSliceLeaky(Json, allocator, bytes, .{ .allocate = .alloc_always }) catch |failure| switch (failure) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidPayload,
    };
}

fn page(allocator: Allocator, sequence: u64, rows: []const Json) CoreError!Page {
    const arena = try identity.own(allocator);
    errdefer identity.release(arena);
    const gpa = arena.allocator();
    const copied = try gpa.alloc(Json, rows.len);
    for (copied, rows) |*slot, row| slot.* = try cloneJson(gpa, row);
    return .{ .arena = arena, .rows = copied, .cursor = try std.fmt.allocPrint(gpa, "{d}", .{sequence}) };
}
