//! Opt-in discovery projection for measured static Module flows.
const std = @import("std");
const registry = @import("../registry.zig");
const discovery = @import("discovery.zig");
const closure = @import("module_closure.zig");
const metadata = @import("module_metadata.zig");
const files = @import("module_resolver_files.zig");
const crypto = @import("../crypto.zig");
const unicode = @import("../capability/resource.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
const Error = registry.DiscoveryError;
const eq = std.mem.eql;

pub const Measure = struct {
    context: ?*anyopaque,
    /// A caller-authorized service supplies an owned closure for this exact
    /// candidate. It owns filesystem grants and the source authority boundary.
    measure: *const fn (?*anyopaque, Allocator, Io, discovery.Entry) anyerror!closure.Snapshot,
};

/// Adapter for callers that already own scoped read and static analysis ports.
pub const ScopedMeasure = struct {
    closure_service: closure.Service,

    pub fn port(self: *ScopedMeasure) Measure {
        return .{ .context = self, .measure = measure };
    }

    fn measure(context: ?*anyopaque, allocator: Allocator, io: Io, candidate: discovery.Entry) anyerror!closure.Snapshot {
        const self: *const ScopedMeasure = @ptrCast(@alignCast(context orelse return error.EntryUnavailable));
        const scope = boundary(candidate);
        if (!eq(u8, self.closure_service.resolver.root_label, scope)) return error.InvalidModulePath;
        const entry = under(scope, candidate.path) orelse return error.InvalidModulePath;
        if (entry.len == 0) return error.InvalidModulePath;
        return self.closure_service.measure(allocator, io, entry, candidate.content_digest);
    }
};

pub const Projector = struct {
    measure_closure: Measure,
    digest: crypto.Digest,
    limits: metadata.Limits = .{},

    pub fn service(self: *Projector) discovery.Projector {
        return .{ .context = self, .project = project };
    }

    fn project(context: ?*anyopaque, allocator: Allocator, io: Io, entry: discovery.Entry) Error!discovery.Projection {
        const self: *const Projector = @ptrCast(@alignCast(context orelse return error.Unknown));
        var state: Projection = .{ .allocator = allocator, .entry = entry };
        try io.checkCancel();
        if (!eq(u8, entry.filename, "flow.ts") and !eq(u8, entry.filename, "flow.vibe"))
            return state.refused(.unsupported_module_metadata, "Static module metadata is available for flow.ts and flow.vibe");
        if (!validEntry(entry)) return state.refused(.outside_root, "Module entry is outside its configured source authority");
        state.name = if (entry.source.naming == .path) entry.path_name else std.fs.path.basenamePosix(entry.directory);
        if (state.name == null or !files.validRelative(state.name.?))
            return state.refused(.invalid_name, "Module entry has no valid registry name");
        if (entry.source.naming == .path and !eq(u8, state.name.?, under(entry.root, entry.directory).?))
            return state.refused(.invalid_name, "Module entry name does not match its source-relative directory");
        const model = metadata.read(allocator, io, entry.metadata, self.limits) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |host| return host,
            else => return state.refused(.unsupported_module_metadata, "Module metadata could not be projected within its limits"),
        };
        for (model.issues) |issue| try state.report(issue);
        if (entry.source.naming == .path and model.declares_name and !eq(u8, state.name.?, model.declared_name orelse ""))
            try state.warn(.name_field_ignored, "Ignoring Flow.make name because this source uses path-derived names");
        model.checkAdmission() catch |err| {
            switch (err) {
                error.MissingDescription => if (model.issues.len == 0 or model.issues[0].code == .missing_declaration)
                    try state.warn(.missing_description, "Module flows require a literal description in the default Flow.make value"),
                error.InvalidBudget => {},
                error.UnverifiedModuleAuthority => try state.warn(.unprojectable_authority, "Module authority could not be verified from its static declaration"),
                error.UncheckedRuntimeMetadata => try state.warn(.unsupported_module_metadata, "Module metadata requires additional runtime evidence"),
            }
            return .{ .warnings = state.warnings.items };
        };

        const measure = self.measure_closure;
        var captured = measure.measure(measure.context, allocator, io, entry) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |host| return host,
            error.InvalidModulePath, error.UnsafeModulePath, error.PermissionDenied => return state.refused(.outside_root, "Module closure left its configured source authority"),
            error.EntryDigestChanged, error.ModuleFileChanged => return state.refused(.unreadable, "Module entry changed during closure measurement"),
            else => return state.refused(.unsupported_module_metadata, "Could not verify a static module closure"),
        };
        defer captured.deinit();
        if (captured.issues.len != 0) {
            for (captured.issues[0..@min(64, captured.issues.len)]) |issue| try state.closureIssue(issue);
            return .{ .warnings = state.warnings.items };
        }
        checkClosure(allocator, io, self.digest, entry, captured) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |host| return host,
            error.EntryDigestChanged => return state.refused(.unreadable, "Module metadata no longer matches the measured entry bytes"),
            error.InvalidModulePath => return state.refused(.outside_root, "Module closure left its configured source authority"),
            else => return state.refused(.unsupported_module_metadata, "Measured module imports do not match the detached closure"),
        };
        return .{ .descriptor = try encode(allocator, entry, state.name.?, model, captured), .warnings = state.warnings.items };
    }
};

const ClosureError = Error || crypto.DigestError || error{ EntryDigestChanged, InvalidModulePath, InvalidModuleClosure };

fn checkClosure(allocator: Allocator, io: Io, digest: crypto.Digest, entry: discovery.Entry, snapshot: closure.Snapshot) ClosureError!void {
    if (snapshot.modules.len == 0 or snapshot.modules.len - 1 != snapshot.imports.len or snapshot.imports.len > 512 or
        snapshot.host_imports.len > 32_768) return error.InvalidModuleClosure;
    const original = snapshot.modules[0];
    if (original.bytes.len > registry.max_entry_bytes or !eq(u8, original.path, entry.path) or
        !eq(u8, &snapshot.entry_digest, &entry.content_digest) or
        !std.mem.startsWith(u8, original.bytes, entry.metadata) or
        !eq(u8, &try digest.digest(original.bytes), &entry.content_digest)) return error.EntryDigestChanged;

    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const a = scratch.allocator();
    const scope = boundary(entry);
    var known: std.StringHashMapUnmanaged([64]u8) = .empty;
    var bytes_remaining: usize = 16 * 1024 * 1024;
    for (snapshot.modules[1..]) |module| {
        try io.checkCancel();
        if (module.path.len > Io.Dir.max_path_bytes or !absolute(module.path) or under(scope, module.path) == null)
            return error.InvalidModulePath;
        if (eq(u8, module.path, entry.path) or module.bytes.len > bytes_remaining) return error.InvalidModuleClosure;
        bytes_remaining -= module.bytes.len;
        const relative = try std.fs.path.relativeAllocPosix(a, "/", entry.directory, module.path);
        const pin = try known.getOrPut(a, relative);
        if (pin.found_existing or relative.len == 0) return error.InvalidModuleClosure;
        pin.value_ptr.* = try digest.digest(module.bytes);
    }
    var previous: ?[]const u8 = null;
    var text_budget: usize = 512 * 1024;
    for (snapshot.imports) |dependency| {
        try io.checkCancel();
        if (dependency.path.len > text_budget) return error.InvalidModuleClosure;
        text_budget -= dependency.path.len;
        try sorted(dependency.path, &previous);
        const measured = known.fetchRemove(dependency.path) orelse return error.InvalidModuleClosure;
        if (!eq(u8, &measured.value, &dependency.digest)) return error.InvalidModuleClosure;
    }
    previous = null;
    for (snapshot.host_imports) |name| {
        try io.checkCancel();
        if (name.len > text_budget) return error.InvalidModuleClosure;
        text_budget -= name.len;
        try sorted(name, &previous);
    }
}

fn sorted(next: []const u8, previous: *?[]const u8) ClosureError!void {
    if (next.len == 0 or next.len > Io.Dir.max_path_bytes or !std.unicode.utf8ValidateSlice(next) or std.mem.indexOfScalar(u8, next, 0) != null)
        return error.InvalidModuleClosure;
    if (previous.*) |prior| if (unicode.utf16Order(prior, next) != .lt) return error.InvalidModuleClosure;
    previous.* = next;
}

fn boundary(entry: discovery.Entry) []const u8 {
    return entry.source.confinement_root orelse entry.root;
}

fn absolute(path: []const u8) bool {
    return path.len != 0 and path[0] == '/' and (path.len == 1 or files.validRelative(path[1..]));
}

fn under(root: []const u8, path: []const u8) ?[]const u8 {
    if (eq(u8, root, path)) return "";
    if (root.len == 1 and root[0] == '/' and absolute(path)) return path[1..];
    if (!std.mem.startsWith(u8, path, root) or path.len <= root.len or path[root.len] != '/') return null;
    return path[root.len + 1 ..];
}

fn validEntry(entry: discovery.Entry) bool {
    const scope = boundary(entry);
    return absolute(scope) and absolute(entry.root) and absolute(entry.path) and absolute(entry.directory) and
        eq(u8, entry.root, entry.source.root) and under(scope, entry.root) != null and
        under(entry.root, entry.directory) != null and entry.path.len <= Io.Dir.max_path_bytes and
        eq(u8, std.fs.path.dirnamePosix(entry.path) orelse "", entry.directory) and
        eq(u8, std.fs.path.basenamePosix(entry.path), entry.filename);
}

const Projection = struct {
    allocator: Allocator,
    entry: discovery.Entry,
    name: ?[]const u8 = null,
    warnings: std.ArrayList(registry.Warning) = .empty,

    fn warn(state: *Projection, code: registry.WarningCode, message: []const u8) Error!void {
        // Avoid one selected source drowning the catalog in diagnostics.
        if (state.warnings.items.len >= 64) return;
        try state.warnings.append(state.allocator, .{ .code = code, .path = state.entry.path, .name = state.name, .message = message });
    }

    fn refused(state: *Projection, code: registry.WarningCode, message: []const u8) Error!discovery.Projection {
        try state.warn(code, message);
        return .{ .warnings = state.warnings.items };
    }

    fn report(state: *Projection, issue: metadata.Issue) Error!void {
        const code: registry.WarningCode = switch (issue.code) {
            .missing_description => .missing_description,
            .invalid_budget => .invalid_budget,
            else => .unsupported_module_metadata,
        };
        const message: []const u8 = switch (issue.code) {
            .missing_declaration => "Could not statically read the default Flow.make declaration",
            .missing_description => "Module flows require a literal description in the default Flow.make value",
            .invalid_budget => "Flow.make budget must declare valid ceilings and an allowed policy; flow refused",
            .unreadable_payload => "Payload schema cannot be projected statically; retaining its module locator",
            .unreadable_capabilities => "Capabilities must be a string-literal array for discovery; using the conservative wildcard",
            .unverified_delegation => "Flow authority cannot be projected statically; using the conservative wildcard",
            .ambiguous_member => "Object spread or computed properties make schemas and authority unprojectable",
            .unreadable_effects, .unreadable_effect_member, .unknown_effect_member => "Effects must be statically projectable; using conservative effects",
            .invalid_effect_policy => "Effects mode and conflict policy must be string literals; using conservative effects",
            .under_classified_tier => "Effect tier under-classifies declared authority; using the inferred tier",
            .invalid_effect_tier => "Effects tier must be sealed, compensable, or irreversible; using irreversible",
            .invalid_model_visibility => "Model invocation visibility must be a boolean literal",
            .invalid_model => "Model selection must be a literal seat name or a list of seat names",
            .unchecked_runtime_field, .undeclared_record_key => "Module declaration contains an unchecked metadata field",
        };
        try state.warn(code, message);
    }

    fn closureIssue(state: *Projection, issue: closure.Issue) Error!void {
        const reason = switch (issue.reason) {
            .resolution => |problem| switch (problem.reason) {
                .outside_authority => return state.warn(.outside_root, "Module import leaves its configured source authority"),
                else => "Module import could not be pinned",
            },
            .computed, .runtime_project_module => "A runtime module load cannot be admitted from this static closure",
            .unparsed => "Module source contains syntax the static analyzer could not finish",
            .native_addon => "A native addon cannot be admitted from this static closure",
            .ambiguous_package_import, .mapped_static_alias, .mapped_mdx_runtime => "Module mapping has no coherent retained static target",
        };
        try state.warn(.unsupported_module_metadata, reason);
    }
};

const Pin = struct { path: []const u8, contentDigest: []const u8 };
const SchemaRef = struct { _tag: []const u8, path: ?[]const u8 = null, field: ?[]const u8 = null, document: ?Json = null };
fn Option(comptime Value: type) type {
    return struct {
        _tag: []const u8,
        value: ?Value,

        fn init(value: ?Value) @This() {
            return .{ ._tag = if (value == null) "None" else "Some", .value = value };
        }
    };
}

fn encode(allocator: Allocator, entry: discovery.Entry, name: []const u8, result: metadata.Metadata, snapshot: closure.Snapshot) Error!Json {
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const a = scratch.allocator();
    const pins = try a.alloc(Pin, snapshot.imports.len);
    for (pins, snapshot.imports) |*output, *dependency| output.* = .{ .path = dependency.path, .contentDigest = &dependency.digest };
    const body = struct {
        _tag: []const u8 = "Module",
        path: []const u8,
        prompt: ?bool,
        contentDigest: []const u8,
        imports: ?[]const Pin,
        hostImports: ?[]const []const u8,
    }{
        .path = entry.path,
        .prompt = if (result.prompt) true else null,
        .contentDigest = &entry.content_digest,
        .imports = if (pins.len == 0) null else pins,
        .hostImports = if (snapshot.host_imports.len == 0) null else snapshot.host_imports,
    };
    const input: SchemaRef = if (result.has_input)
        .{ ._tag = "Module", .path = entry.path, .field = "input", .document = result.input_document }
    else
        .{ ._tag = "None" };
    const output: SchemaRef = if (result.has_output) .{ ._tag = "Module", .path = entry.path, .field = "output" } else .{ ._tag = "None" };
    const budget = if (result.budget == .declared) result.budget.declared else null;
    const bytes = try std.json.Stringify.valueAlloc(a, .{
        .name = name,
        .description = result.description.?,
        .body = body,
        .input = input,
        .output = output,
        .model = Option(Json).init(result.model),
        .placement = Option(@import("../core/placement.zig").Name).init(result.placement),
        .flows = result.flows,
        .capabilities = result.capabilities,
        .effects = result.effects,
        .budget = budget,
        .modelInvocable = result.model_invocable,
        .path = entry.path,
        .frontmatter = Json{ .object = .empty },
        .provenance = .{ .source = entry.source.name, .root = entry.root },
    }, .{ .emit_null_optional_fields = false });
    const wire = std.json.parseFromSliceLeaky(Json, allocator, bytes, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.Unknown,
    };
    const descriptor = registry.Descriptor.decodeWire(allocator, wire) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.Unknown,
    };
    return descriptor.value;
}

test {
    _ = @import("module_projector_conformance.zig");
}
