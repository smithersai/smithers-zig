//! Checks contribution data against injected host facts before publishing any of it.
const std = @import("std");
const model = @import("contribution.zig");
const manifest = @import("manifest.zig");
const data = @import("json_data.zig");
const schema = @import("json_schema.zig");
const bind = @import("bind.zig");
const keys = @import("keys.zig");
const when = @import("when.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;
const Names = std.StringHashMapUnmanaged(void);
const Error = Allocator.Error || Io.Cancelable;
pub const maximum_header_entries = 6;

pub const State = struct {
    slash: Names = .{},
    owned: model.Catalog = .{},
    owners: std.StringHashMapUnmanaged([]const u8) = .{},
    versions: std.StringHashMapUnmanaged([]const u8) = .{},
    header: usize = 0,
    plugins: std.ArrayList(model.Active) = .empty,
    views: std.ArrayList(model.View) = .empty,
    slots: std.ArrayList(model.Slot) = .empty,
    commands: std.ArrayList(model.Command) = .empty,
    keys: std.ArrayList(model.Keybinding) = .empty,

    pub fn finish(state: *State) model.Contributions {
        std.mem.sortUnstable(model.Slot, state.slots.items, {}, struct {
            fn less(_: void, left: model.Slot, right: model.Slot) bool {
                const location = std.mem.order(u8, text(left.raw, "slot"), text(right.raw, "slot"));
                if (location != .eq) return location == .lt;
                const a = data.number(left.raw.object.get("order") orelse .null) orelse 0;
                const b = data.number(right.raw.object.get("order") orelse .null) orelse 0;
                if (a != b) return a < b;
                return std.mem.order(u8, text(left.raw, "id"), text(right.raw, "id")) == .lt;
            }
        }.less);
        return .{
            .plugins = state.plugins.items,
            .views = state.views.items,
            .slots = state.slots.items,
            .commands = state.commands.items,
            .keybindings = state.keys.items,
        };
    }
};

pub fn apply(allocator: Allocator, arena: Allocator, shared: Allocator, io: Io, host: model.HostFacts, candidate: model.Candidate, raw: Json, state: *State) Error!?model.Refusal {
    var temporary: std.heap.ArenaAllocator = .init(allocator);
    defer temporary.deinit();
    var check: Check = .{
        .allocator = allocator,
        .arena = arena,
        .scratch = temporary.allocator(),
        .io = io,
        .host = host,
        .candidate = candidate,
        .manifest = raw,
        .state = state,
        .id = text(raw, "id"),
        .defs = object(raw, "$defs").object,
        .uses = list(raw, "uses"),
    };
    check.run() catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Canceled => return error.Canceled,
        error.Refused => {
            var failure = check.failure.?;
            if (failure.path) |path| failure.path = try arena.dupe(u8, path);
            failure.detail = try arena.dupe(u8, failure.detail);
            return failure;
        },
    };
    try check.publish(shared, state);
    return null;
}

const Check = struct {
    const CheckError = Error || error{Refused};
    allocator: Allocator,
    arena: Allocator,
    scratch: Allocator,
    io: Io,
    host: model.HostFacts,
    candidate: model.Candidate,
    manifest: Json,
    state: *const State,
    id: []const u8,
    defs: std.json.ObjectMap,
    uses: []const Json,
    budget: schema.Budget = .{},
    failure: ?model.Refusal = null,
    own: model.Catalog = .{},
    ids: Names = .{},
    slash: Names = .{},
    header: usize = 0,
    views: std.ArrayList(model.View) = .empty,
    slots: std.ArrayList(model.Slot) = .empty,
    commands: std.ArrayList(model.Command) = .empty,
    keybindings: std.ArrayList(model.Keybinding) = .empty,

    fn run(check: *Check) CheckError!void {
        if (reserved(check.id)) return check.stop(.reserved, "id", "the id is reserved for the core");
        const points = object(check.manifest, "contributes");
        for ([_]model.Point{ .views, .slots, .commands, .keybindings, .flows }) |point| {
            const name = @tagName(point);
            if (list(points, name).len != 0 and !check.host.points.contains(point)) {
                const path = try data.fieldPath(check.scratch, "contributes", name, 0);
                return check.stop(.unsupported_point, path, try check.format("the host does not implement {s}", .{name}));
            }
        }
        for ([_][]const u8{ "cards", "settings", "triggers", "hooks", "taps", "modelRoles", "records" }) |name| {
            if (list(points, name).len == 0) continue;
            const path = try data.fieldPath(check.scratch, "contributes", name, 0);
            return check.stop(.unsupported_point, path, try check.format("this loader does not fold {s} yet; loadable points: views, slots, commands, keybindings, flows", .{name}));
        }
        const owning = check.candidate.flows.len != 0 or list(check.manifest, "flows").len != 0 or list(check.manifest, "owns").len != 0;
        if (owning and !check.host.points.contains(.flows))
            return check.stop(.unsupported_point, "flows", "the host does not load plugin flows");
        if (list(check.manifest, "skills").len != 0)
            return check.stop(.unsupported_point, "skills", "the host does not load plugin skills");
        try check.flows();
        for (check.defs.keys(), check.defs.values()) |name, declaration| {
            const path = try data.fieldPath(check.scratch, "$defs", name, 0);
            var resolved = try check.resolve(check.allocator, declaration, path);
            resolved.deinit();
        }
        try check.collectViews(list(points, "views"));
        try check.collectSlots(list(points, "slots"));
        try check.collectCommands(list(points, "commands"));
        try check.collectKeys(list(points, "keybindings"));
    }

    fn flows(check: *Check) CheckError!void {
        for (check.candidate.flows) |flow| {
            if (reserved(namespace(flow.tag)))
                return check.stop(.reserved, "flows", try check.format("{s} is in a reserved namespace", .{flow.tag}));
            if (check.host.catalog.get(flow.tag)) |existing| {
                return check.stop(.conflict, "flows", try check.format("{s} {s}", .{
                    flow.tag, if (existing.system) "is a system flow, never owned by a plugin" else "already has an owner",
                }));
            }
            if (check.own.contains(flow.tag))
                return check.stop(.conflict, "flows", try check.format("{s} already has an owner", .{flow.tag}));
            try check.own.put(check.scratch, flow.tag, flow.facts);
        }
        const requires = object(object(check.manifest, "requires"), "plugins").object;
        for (check.uses, 0..) |value, ordinal| {
            const tag = value.string;
            if (!check.host.catalog.contains(tag)) {
                if (check.state.owners.get(tag)) |owner| {
                    if (!std.mem.eql(u8, check.id, owner) and !requires.contains(owner))
                        return check.stop(.missing_dependency, try data.indexPath(check.scratch, "uses", ordinal), try check.format("{s} must be declared in requires.plugins", .{owner}));
                }
            }
            if (check.known(tag) == null)
                return check.stop(.undeclared_use, try data.indexPath(check.scratch, "uses", ordinal), try check.format("{s} is not a known flow", .{tag}));
        }
        const ceiling = list(check.manifest, "capabilities");
        for (ceiling, 0..) |capability, ordinal| {
            if (!check.host.tier_cap.allows(check.host.tier_cap.context, check.candidate.tier, capability.string))
                return check.stop(.capability_exceeded, try data.indexPath(check.scratch, "capabilities", ordinal), try check.format("the {s} tier may not declare this capability", .{@tagName(check.candidate.tier)}));
        }
        for (check.candidate.flows) |flow| try check.checkCeiling(ceiling, flow.tag, flow.facts, "flows");
        for (check.uses, 0..) |tag, ordinal| {
            try check.checkCeiling(ceiling, tag.string, check.known(tag.string).?, try data.indexPath(check.scratch, "uses", ordinal));
        }
        const reasons = object(check.manifest, "userOnly").object;
        var required: usize = 0;
        for (check.candidate.flows) |flow| {
            if (flow.model_invocable) continue;
            if (!reasons.contains(flow.tag))
                return check.stop(.invalid, "userOnly", "userOnly names exactly the owned flows that are not model-invocable");
            required += 1;
        }
        if (reasons.count() != required)
            return check.stop(.invalid, "userOnly", "userOnly names exactly the owned flows that are not model-invocable");
    }

    fn checkCeiling(check: *Check, ceiling: []const Json, tag: []const u8, flow: model.FlowFacts, at: []const u8) CheckError!void {
        for (flow.capabilities) |capability| {
            if (!contains(ceiling, capability))
                return check.stop(.capability_exceeded, at, try check.format("{s} needs a capability outside the plugin's ceiling", .{tag}));
        }
    }

    fn known(check: *const Check, tag: []const u8) ?model.FlowFacts {
        return check.own.get(tag) orelse check.state.owned.get(tag) orelse check.host.catalog.get(tag);
    }

    fn flowOf(check: *Check, tag: []const u8, path: []const u8) CheckError!model.FlowFacts {
        if (check.own.contains(tag) or contains(check.uses, tag)) return check.known(tag).?;
        return check.stop(.undeclared_use, path, try check.format("{s} is neither owned nor in uses", .{tag}));
    }

    fn atLeast(check: *Check, declaration: Json, facts: model.FlowFacts, at: []const u8, tag: []const u8) CheckError!void {
        const declared = std.meta.stringToEnum(model.Minimum, text(declaration, "minimum")).?;
        if (@backingInt(declared) < @backingInt(facts.minimum))
            return check.stop(.minimum_below_flow, try check.field(at, "minimum"), try check.format("{s} needs {s}", .{ tag, @tagName(facts.minimum) }));
    }

    fn resolve(check: *Check, allocator: Allocator, raw: Json, path: []const u8) CheckError!schema.Resolved {
        const result = try schema.resolveAdmitted(allocator, check.scratch, check.io, raw, check.defs, path, &check.budget);
        return switch (result) {
            .ok => |resolved| resolved,
            .refused => |failure| check.refused(failure),
        };
    }

    fn claim(check: *Check, id: []const u8, path: []const u8) CheckError!void {
        if (!model.ownNamespace(check.id, id)) {
            if (reserved(namespace(id))) return check.stop(.reserved, path, "the namespace is reserved for the core");
            return check.stop(.invalid, path, try check.format("a contribution id starts with {s}/", .{check.id}));
        }
        const entry = try check.ids.getOrPut(check.scratch, id);
        if (entry.found_existing) return check.stop(.conflict, path, try check.format("{s} is taken", .{id}));
    }

    fn render(check: *Check, raw: Json, at: []const u8) CheckError!void {
        if (check.candidate.tier != .@"built-in" and data.hasText(object(raw, "render").object.get("kind"), "component"))
            return check.stop(.unsupported_point, try check.field(at, "render"), "a component renders only for a built-in plugin");
    }

    fn rows(check: *Check, raw: Json, at: []const u8, collect: bool) CheckError![]const schema.Schema {
        var schemas: std.ArrayList(schema.Schema) = .empty;
        const reads = list(raw, "reads");
        for (reads, 0..) |query, index| {
            if (check.host.queries.get(query.string)) |row| {
                if (collect) try schemas.append(check.scratch, row);
            } else if (!model.ownNamespace(check.id, query.string)) {
                return check.stop(.invalid, try data.indexPath(check.scratch, try check.field(at, "reads"), index), try check.format("{s} is not a query this plugin may read", .{query.string}));
            }
        }
        return schemas.items;
    }

    fn collectViews(check: *Check, values: []const Json) CheckError!void {
        var routes: Names = .{};
        for (values, 0..) |raw, ordinal| {
            const at = try data.indexPath(check.scratch, "contributes.views", ordinal);
            try check.claim(text(raw, "id"), try check.field(at, "id"));
            const scope = text(raw, "scope");
            const route = try check.format("{s}:{s}", .{ scope, text(raw, "path") });
            if ((try routes.getOrPut(check.scratch, route)).found_existing)
                return check.stop(.conflict, try check.field(at, "path"), try check.format("another {s} view has this path", .{scope}));
            try check.render(raw, at);
            const rows_read = try check.rows(raw, at, true);
            const events = try check.collectEvents(raw, at, rows_read);
            try check.views.append(check.arena, .{ .plugin = check.id, .tier = check.candidate.tier, .raw = raw, .events = events });
        }
    }

    fn collectSlots(check: *Check, values: []const Json) CheckError!void {
        for (values, 0..) |raw, ordinal| {
            const at = try data.indexPath(check.scratch, "contributes.slots", ordinal);
            try check.claim(text(raw, "id"), try check.field(at, "id"));
            try check.render(raw, at);
            _ = try check.rows(raw, at, false);
            const events = try check.collectEvents(raw, at, &.{});
            if (raw.object.get("when")) |source| {
                if ((try when.parse(check.scratch, source.string)) == .failure)
                    return check.stop(.invalid, try check.field(at, "when"), "the condition is outside the when grammar");
            }
            if (data.hasText(raw.object.get("slot"), "shell.header")) {
                if (check.state.header + check.header >= maximum_header_entries)
                    return check.stop(.conflict, try check.field(at, "slot"), "the header holds at most 6 entries");
                check.header += 1;
            }
            try check.slots.append(check.arena, .{ .plugin = check.id, .tier = check.candidate.tier, .raw = raw, .events = events });
        }
    }

    fn collectEvents(check: *Check, parent: Json, parent_path: []const u8, rows_read: []const schema.Schema) CheckError![]const model.Event {
        const values = list(parent, "events");
        const result = try check.arena.alloc(model.Event, values.len);
        const slot = parent.object.contains("slot");
        const events_path = try check.field(parent_path, "events");
        for (values, result, 0..) |raw, *event, ordinal| {
            const at = try data.indexPath(check.scratch, events_path, ordinal);
            const name = text(raw, "name");
            for (result[0..ordinal]) |previous| {
                if (std.mem.eql(u8, previous.name, name))
                    return check.stop(.conflict, try check.field(at, "name"), "the event is declared twice");
            }
            if (slot and (check.candidate.tier != .@"built-in" or !data.hasText(object(parent, "render").object.get("kind"), "component")))
                return check.stop(.unsupported_point, at, "only built-in component slots dispatch events");
            if (raw.object.contains("local")) {
                if (slot) return check.stop(.invalid, at, "slot events must run a flow");
                event.* = .{ .name = name, .action = .local };
                continue;
            }

            const payload: ?schema.Schema = if (raw.object.get("payload")) |declared|
                (try check.resolve(check.arena, declared, try check.field(at, "payload"))).schema()
            else
                null;
            const tag = text(raw, "flow");
            const facts = try check.flowOf(tag, try check.field(at, "flow"));
            try check.atLeast(parent, facts, parent_path, tag);
            const args = object(raw, "args");
            const args_path = try check.field(at, "args");
            const references = try check.parseReferences(args, args_path);
            for (references) |reference| {
                try check.checkEventReference(reference, args_path, rows_read, payload, slot);
            }
            if (facts.payload) |target|
                try check.checkEventPayload(args, args_path, target, tag, references);
            event.* = .{ .name = name, .action = .{ .flow = .{ .tag = tag, .args = args, .payload = payload, .person_only = facts.person_only } } };
        }
        return result;
    }

    fn checkEventReference(check: *Check, ref: bind.Reference, args_path: []const u8, rows_read: []const schema.Schema, payload: ?schema.Schema, slot: bool) CheckError!void {
        const path = try data.prefixPath(check.scratch, args_path, ref.at);
        var steps: [bind.maximum_segments]schema.Segment = undefined;
        for (ref.path, steps[0..ref.path.len]) |segment, *step| {
            step.* = switch (segment) {
                .field => |name| .{ .field = name },
                .index => |index| .{ .index = index },
                .event => .{ .index = 0 },
            };
        }
        const candidates: []const schema.Schema = switch (ref.root) {
            .item => rows_read,
            .event => if (payload) |present| &.{present} else &.{},
            .key => &.{},
        };
        var named = keyIndex(ref);
        if (ref.path.len != 0) {
            for (candidates) |row| {
                if (try row.at(check.scratch, steps[0..ref.path.len]) != null) {
                    named = true;
                    break;
                }
            }
        }
        if ((slot and ref.root != .event) or !named)
            return check.stop(.invalid, path, "the reference reaches no field of the reads or the payload");
        for (ref.path) |segment| {
            if (segment != .event) continue;
            if (payload) |checked| {
                if (try checked.property(check.scratch, segment.event) != null) continue;
            }
            return check.stop(.invalid, path, "the index names no field of the event's payload");
        }
    }

    fn checkEventPayload(check: *Check, args: Json, args_path: []const u8, payload: schema.Schema, tag: []const u8, references: []const bind.Reference) CheckError!void {
        for (args.object.keys(), args.object.values()) |key, value| {
            const path = try check.field(args_path, key);
            const target = try payload.property(check.scratch, key) orelse
                return check.stop(.invalid, path, try check.format("{s} takes no such field", .{tag}));
            var literal = true;
            for (references) |reference| {
                if (underField(reference.at, key)) {
                    literal = false;
                    break;
                }
            }
            if (literal and try target.validate(check.allocator, check.scratch, value) != null)
                return check.stop(.invalid, path, try check.format("the value fails {s}'s payload", .{tag}));
        }
        if (payload.object.get("required")) |required| {
            for (required.array.items) |field_value| {
                if (!args.object.contains(field_value.string))
                    return check.stop(.invalid, args_path, try check.format("{s} requires a field the args leave unfilled", .{tag}));
            }
        }
    }

    fn collectCommands(check: *Check, values: []const Json) CheckError!void {
        for (values, 0..) |raw, ordinal| {
            const at = try data.indexPath(check.scratch, "contributes.commands", ordinal);
            try check.claim(text(raw, "id"), try check.field(at, "id"));
            const tag = text(raw, "flow");
            const tag_path = try check.field(at, "flow");
            const facts = try check.flowOf(tag, tag_path);
            if (facts.person_only and check.candidate.tier != .@"built-in")
                return check.stop(.invalid, tag_path, try check.format("{s} is person-only: only a built-in's command runs it", .{tag}));
            try check.atLeast(raw, facts, at, tag);
            const args = object(raw, "args");
            const args_path = try check.field(at, "args");
            if ((try check.parseReferences(args, args_path)).len > 0)
                return check.stop(.invalid, args_path, "a command's args are fixed");
            if (facts.payload) |payload| {
                if (try payload.validate(check.allocator, check.scratch, args)) |failure|
                    return check.stop(.invalid, args_path, try check.format("the args fail {s}'s payload at {s}", .{ tag, failure }));
            }
            if (raw.object.get("slash")) |slash| {
                const name = text(slash, "name");
                if (check.slash.contains(name) or check.state.slash.contains(name))
                    return check.stop(.conflict, try check.field(try check.field(at, "slash"), "name"), "the slash command is taken");
                try check.slash.put(check.scratch, name, {});
            }
            try check.commands.append(check.arena, .{ .plugin = check.id, .tier = check.candidate.tier, .raw = raw });
        }
    }

    fn collectKeys(check: *Check, values: []const Json) CheckError!void {
        for (values, 0..) |raw, ordinal| {
            const at = try data.indexPath(check.scratch, "contributes.keybindings", ordinal);
            const key = text(raw, "key");
            const strokes = switch (keys.parse(key)) {
                .ok => |parsed| parsed,
                .failure => |failure| return check.stop(.invalid, try check.field(at, "key"), failure),
            };
            const source = raw.object.get("when") orelse Json{ .string = "" };
            const when_path = try check.field(at, "when");
            const condition = switch (try when.parse(check.arena, source.string)) {
                .ok => |parsed| parsed,
                .failure => |failure| return check.stop(.invalid, when_path, failure),
            };
            var binding: model.Keybinding = .{ .plugin = check.id, .tier = check.candidate.tier, .key = key, .strokes = strokes, .condition = condition, .action = undefined };
            if (raw.object.get("command")) |command| {
                for (check.commands.items) |known_command| {
                    if (std.mem.eql(u8, text(known_command.raw, "id"), command.string)) break;
                } else return check.stop(.invalid, try check.field(at, "command"), try check.format("{s} is not one of this plugin's commands", .{command.string}));
                binding.action = .{ .command = command.string };
            } else {
                const view_id = condition.view() orelse return check.stop(.invalid, when_path, "an event key names its view with view ==");
                const event_name = text(raw, "event");
                const event = try check.keyEvent(view_id, event_name, at, when_path);
                const fields = object(raw, "fields");
                try check.checkKeyFields(strokes, event, fields, try check.field(at, "fields"));
                binding.action = .{ .event = .{
                    .view = view_id,
                    .name = event_name,
                    .fields = fields,
                    .person_only = event.action == .flow and event.action.flow.person_only,
                } };
            }
            try check.keybindings.append(check.arena, binding);
        }
    }

    fn keyEvent(check: *Check, view_id: []const u8, name: []const u8, at: []const u8, when_path: []const u8) CheckError!model.Event {
        for (check.views.items) |view| {
            if (!std.mem.eql(u8, text(view.raw, "id"), view_id)) continue;
            for (view.events) |event| if (std.mem.eql(u8, event.name, name)) return event;
            return check.stop(.invalid, try check.field(at, "event"), try check.format("{s} declares no such event", .{view_id}));
        }
        return check.stop(.invalid, when_path, try check.format("{s} is not a view this plugin declares", .{view_id}));
    }

    fn checkKeyFields(check: *Check, strokes: keys.Keys, event: model.Event, fields: Json, path: []const u8) CheckError!void {
        const names = fields.object.keys();
        const targets = try check.scratch.alloc(schema.Schema, names.len);
        for (names, targets) |name, *target| {
            const payload = if (event.action == .flow) event.action.flow.payload else null;
            target.* = if (payload) |resolved| (try resolved.property(check.scratch, name)) orelse
                return check.stop(.invalid, try check.field(path, name), "the event's payload has no such field") else return check.stop(.invalid, try check.field(path, name), "the event's payload has no such field");
        }
        const references = try check.parseReferences(fields, path);
        for (references) |reference| {
            const written = try data.prefixPath(check.scratch, path, reference.at);
            if (!keyIndex(reference)) return check.stop(.invalid, written, "a key fills fields only from $key.index");
            if (!strokes.hasDigit()) return check.stop(.invalid, written, "$key.index needs a digit key");
        }
        if (names.len == 0) return;
        const count: usize = if (references.len == 0) 1 else 9;
        for (0..count) |index| {
            var filled = try bind.bind(check.allocator, check.scratch, check.io, fields, .{ .key_index = @floatFromInt(index) });
            defer filled.deinit();
            if (filled != .ok) return check.stop(.invalid, path, filled.failure);
            for (names, targets) |name, target| {
                if (try target.validate(check.allocator, check.scratch, filled.ok.value.object.get(name).?) != null)
                    return check.stop(.invalid, try check.field(path, name), "the field fails the event's payload");
            }
        }
    }

    fn parseReferences(check: *Check, value: Json, path: []const u8) CheckError![]const bind.Reference {
        const parsed = try bind.references(check.allocator, check.scratch, check.io, value, path);
        return switch (parsed) {
            .ok => |result| result,
            .refused => |refusal| check.refused(refusal),
        };
    }

    fn publish(check: *const Check, shared: Allocator, state: *State) Allocator.Error!void {
        var slashes = check.slash.keyIterator();
        while (slashes.next()) |name| try state.slash.put(shared, name.*, {});
        var ownership = check.own.iterator();
        while (ownership.next()) |entry| try state.owned.put(shared, entry.key_ptr.*, entry.value_ptr.*);
        const version = text(check.manifest, "version");
        try state.versions.put(shared, check.id, version);
        state.header += check.header;
        const owns = try check.arena.alloc([]const u8, check.candidate.flows.len);
        for (check.candidate.flows, owns) |flow, *entry| entry.* = try check.arena.dupe(u8, flow.tag);
        try state.plugins.append(check.arena, .{
            .id = check.id,
            .version = version,
            .title = text(check.manifest, "title"),
            .tier = check.candidate.tier,
            .capabilities = try strings(check.arena, list(check.manifest, "capabilities")),
            .uses = try strings(check.arena, check.uses),
            .owns = owns,
        });
        try state.views.appendSlice(check.arena, check.views.items);
        try state.slots.appendSlice(check.arena, check.slots.items);
        try state.commands.appendSlice(check.arena, check.commands.items);
        try state.keys.appendSlice(check.arena, check.keybindings.items);
    }

    fn stop(check: *Check, reason: model.Reason, path: []const u8, detail: []const u8) error{Refused} {
        return check.refused(.{ .reason = reason, .path = path, .detail = detail });
    }

    fn refused(check: *Check, refusal: model.Refusal) error{Refused} {
        check.failure = refusal;
        return error.Refused;
    }

    fn format(check: *Check, comptime template: []const u8, args: anytype) Allocator.Error![]const u8 {
        return std.fmt.allocPrint(check.scratch, template, args);
    }

    fn field(check: *Check, at: []const u8, name: []const u8) Allocator.Error![]const u8 {
        return data.fieldPath(check.scratch, at, name, 0);
    }
};

fn object(value: Json, key: []const u8) Json {
    return value.object.get(key) orelse .{ .object = .{} };
}

fn text(value: Json, key: []const u8) []const u8 {
    return value.object.get(key).?.string;
}

fn list(value: Json, key: []const u8) []const Json {
    return if (value.object.get(key)) |present| present.array.items else &.{};
}

fn contains(values: []const Json, expected: []const u8) bool {
    for (values) |value| if (std.mem.eql(u8, value.string, expected)) return true;
    return false;
}

fn reserved(id: []const u8) bool {
    for (manifest.reserved) |name| if (std.mem.eql(u8, name, id)) return true;
    return false;
}

fn namespace(tag: []const u8) []const u8 {
    return tag[0 .. std.mem.findScalar(u8, tag, '/') orelse tag.len];
}

fn keyIndex(reference: bind.Reference) bool {
    return reference.root == .key and reference.path.len == 1 and reference.path[0] == .field and
        std.mem.eql(u8, reference.path[0].field, "index");
}

fn underField(path: []const u8, field: []const u8) bool {
    if (!std.mem.startsWith(u8, path, field)) return false;
    return path.len == field.len or path[field.len] == '.' or path[field.len] == '[';
}

fn strings(arena: Allocator, values: []const Json) Allocator.Error![]const []const u8 {
    const result = try arena.alloc([]const u8, values.len);
    for (values, result) |value, *entry| entry.* = value.string;
    return result;
}
