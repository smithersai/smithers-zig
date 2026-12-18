//! Flow presentation from a generated factory projection.
const std = @import("std");
const home = @import("home.zig");
const calendar = @import("../triggers/calendar.zig");
const schedule = @import("../triggers/schedule.zig");
const text = @import("../text_decode.zig");

const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Object = std.json.ObjectMap;

pub const Entry = struct {
    id: []const u8,
    summary: ?[]const u8,
    featured: bool,
};

/// Owns the returned slice. Entry text borrows from the admitted document.
pub fn read(allocator: Allocator, document: Json) (Allocator.Error || error{InvalidFactoryProjection})![]Entry {
    if (document != .object) return error.InvalidFactoryProjection;
    const fields = document.object;
    const flows = fields.get("flows") orelse return error.InvalidFactoryProjection;
    if (flows != .array or !home.plain(get(fields, "summary"), 140, true) or
        !array(get(fields, "on"), rule) or !github(get(fields, "github"))) return error.InvalidFactoryProjection;
    if (fields.get("apiVersion")) |version| if (integer(version) != 1) return error.InvalidFactoryProjection;
    if (!optional(fields, "lifecycle", lifecycle) or !optional(fields, "policy", policy) or
        !optional(fields, "machine", machine) or !optional(fields, "issueViews", issueViews) or
        !optional(fields, "issueTransitions", issueTransitions) or
        !optional(fields, "contributes", contributes)) return error.InvalidFactoryProjection;
    const result = try allocator.alloc(Entry, flows.array.items.len);
    errdefer allocator.free(result);
    for (flows.array.items, result) |value, *entry| {
        entry.* = (try parseEntry(allocator, value)) orelse return error.InvalidFactoryProjection;
    }
    return result;
}

fn parseEntry(allocator: Allocator, value: Json) Allocator.Error!?Entry {
    if (value != .object) return null;
    const fields = value.object;
    const id = string(get(fields, "id")) orelse return null;
    const summary = fields.get("summary") orelse return null;
    const featured = get(fields, "featured");
    const model = fields.get("model") orelse return null;
    if (id.len == 0 or (summary != .null and summary != .string) or featured != .bool or
        get(fields, "description") != .string or !oneOf(get(fields, "kind"), &.{ "ts", "mdx", "skill" }) or
        !nonempty(get(fields, "path")) or !array(get(fields, "capabilities"), isString) or
        !optional(fields, "flows", strings) or
        get(fields, "modelInvocable") != .bool) return null;
    if (model != .null and model != .string and (model != .array or model.array.items.len == 0 or !strings(model))) return null;
    if (fields.get("view")) |view| if (!(try home.flowView(allocator, view))) return null;
    return .{ .id = id, .summary = if (summary == .null) null else summary.string, .featured = featured.bool };
}

fn get(fields: Object, name: []const u8) Json {
    return fields.get(name) orelse .null;
}

fn string(value: Json) ?[]const u8 {
    return if (value == .string) value.string else null;
}

fn isString(value: Json) bool {
    return value == .string;
}

fn nonempty(value: Json) bool {
    return value == .string and value.string.len != 0;
}

fn integer(value: Json) ?i64 {
    return switch (value) {
        .integer => value.integer,
        .float => |number| if (@abs(number) <= 9_007_199_254_740_991 and @trunc(number) == number) @intFromFloat(number) else null,
        else => null,
    };
}

fn int(value: Json) bool {
    const number = integer(value) orelse return false;
    return @abs(number) <= 9_007_199_254_740_991;
}

fn oneOf(value: Json, choices: []const []const u8) bool {
    const sample = string(value) orelse return false;
    for (choices) |choice| if (std.mem.eql(u8, sample, choice)) return true;
    return false;
}

fn optional(fields: Object, name: []const u8, comptime check: fn (Json) bool) bool {
    return check(fields.get(name) orelse return true);
}

fn optionalChoice(fields: Object, name: []const u8, choices: []const []const u8) bool {
    return oneOf(fields.get(name) orelse return true, choices);
}

fn array(value: Json, comptime check: fn (Json) bool) bool {
    if (value != .array) return false;
    for (value.array.items) |item| if (!check(item)) return false;
    return true;
}

fn strings(value: Json) bool {
    return array(value, isString);
}

fn lowerDigit(byte: u8) bool {
    return std.ascii.isLower(byte) or std.ascii.isDigit(byte);
}

fn slug(value: Json) bool {
    const id = string(value) orelse return false;
    if (id.len == 0 or id.len > 64 or !lowerDigit(id[0])) return false;
    for (id[1..]) |byte| if (!lowerDigit(byte) and byte != '-') return false;
    return true;
}

fn flowId(value: Json) bool {
    const id = string(value) orelse return false;
    if (id.len == 0 or id.len > 256) return false;
    var parts = std.mem.splitScalar(u8, id, '/');
    while (parts.next()) |part| {
        if (part.len == 0 or std.mem.eql(u8, part, ".") or std.mem.eql(u8, part, "..")) return false;
        for (part) |byte| if (!std.ascii.isAlphanumeric(byte) and std.mem.indexOfScalar(u8, "_.-", byte) == null) return false;
    }
    return true;
}

fn event(value: Json) bool {
    const name = string(value) orelse return false;
    if ((std.unicode.calcWtf16LeLen(name) catch return false) > 256) return false;
    const colon = std.mem.indexOfScalar(u8, name, ':') orelse name.len;
    if (colon != name.len and (colon + 1 == name.len or std.mem.indexOfAny(u8, name[colon + 1 ..], "\r\n") != null)) return false;
    var parts = std.mem.splitScalar(u8, name[0..colon], '.');
    while (parts.next()) |part| {
        if (part.len == 0 or !std.ascii.isLower(part[0])) return false;
        for (part[1..]) |byte| if (!lowerDigit(byte) and byte != '_') return false;
    }
    return true;
}

fn rule(value: Json) bool {
    if (value != .object) return false;
    const fields = value.object;
    const flow = get(fields, "flow");
    if (!flowId(flow) and (flow != .array or flow.array.items.len == 0 or !array(flow, flowId))) return false;
    if (fields.get("payload")) |payload| if (payload != .object) return false;
    return event(get(fields, "event")) and optional(fields, "description", home.title);
}

fn github(value: Json) bool {
    if (value != .object) return false;
    const fields = value.object;
    const mirror = get(fields, "mirror");
    const changes = get(fields, "changes");
    const pushes = oneOf(mirror, &.{"push"});
    if (!oneOf(mirror, &.{ "push", "pull", "none" }) or !oneOf(changes, &.{ "land", "send-upstream", "none" }) or
        !oneOf(get(fields, "issues"), &.{ "read", "two-way", "none" }) or
        (oneOf(changes, &.{"land"}) and !pushes) or (oneOf(changes, &.{"send-upstream"}) and pushes)) return false;
    if (fields.get("protectedPaths")) |paths| if (!array(paths, protectedPath)) return false;
    if (fields.get("reviewerAgents")) |logins| if (!array(logins, trimmed)) return false;
    if (fields.get("maintainers")) |logins| if (!array(logins, trimmed)) return false;
    if (fields.get("agentIssueSources")) |sources| if (!array(sources, agentSource)) return false;
    if (fields.get("dailyTokens")) |limit| if (!int(limit) or integer(limit).? <= 0) return false;
    if (fields.get("todoSince")) |since| {
        const date = string(since) orelse return false;
        if (date.len < 17 or date[10] != 'T' or text.trimWhitespace(date).len != date.len or date[0] == '+' or date[0] == '-') return false;
        if (!std.mem.endsWith(u8, date, "Z")) {
            if (date.len < 22) return false;
            const zone = date[date.len - 6 ..];
            if ((zone[0] != '+' and zone[0] != '-') or !clock(zone[1..])) return false;
        }
        if (calendar.parseIso(date) == null) return false;
    }
    return true;
}

fn trimmed(value: Json) bool {
    const sample = string(value) orelse return false;
    const view = std.unicode.Wtf8View.init(sample) catch return false;
    var points = view.iterator();
    var last = points.nextCodepoint() orelse return false;
    if (text.isWhitespace(last)) return false;
    while (points.nextCodepoint()) |point| last = point;
    return !text.isWhitespace(last);
}

fn protectedPath(value: Json) bool {
    if (!trimmed(value) or value.string[0] == '/') return false;
    var parts = std.mem.splitScalar(u8, value.string, '/');
    while (parts.next()) |part| if (std.mem.eql(u8, part, "..")) return false;
    return true;
}

fn agentSource(value: Json) bool {
    return oneOf(value, &.{ "run", "linear", "trial" });
}

fn lifecycle(value: Json) bool {
    if (value != .object) return false;
    const tests = get(value.object, "tests");
    if (tests != .object) return false;
    const artifact = get(tests.object, "artifact");
    return artifact == .object and get(artifact.object, "blocking") == .bool and oneOf(get(artifact.object, "run"), &.{ "ci", "never" });
}

fn policy(value: Json) bool {
    if (value != .object or value.object.count() != 3) return false;
    const classification = get(value.object, "lifecycle");
    const notifications = get(value.object, "notifications");
    const approvals = get(value.object, "approvals");
    const classes = &.{ "evergreen", "artifact" };
    if (classification != .object or classification.object.count() != 2 or
        !oneOf(get(classification.object, "docs"), classes) or !oneOf(get(classification.object, "tests"), classes) or
        approvals != .object or approvals.object.count() != 2 or !oneOf(get(approvals.object, "approve"), &.{"person"}) or
        !oneOf(get(approvals.object, "merge"), &.{"person"}) or notifications != .object or notifications.object.count() != 1) return false;
    const quiet = get(notifications.object, "quietHours");
    return quiet == .array and quiet.array.items.len <= 24 and array(quiet, quietHours);
}

fn quietHours(value: Json) bool {
    if (value != .object or value.object.count() != 3) return false;
    const start = string(get(value.object, "start")) orelse return false;
    const end = string(get(value.object, "end")) orelse return false;
    return clock(start) and clock(end) and !std.mem.eql(u8, start, end) and oneOf(get(value.object, "timeZone"), &.{"UTC"});
}

fn clock(time: []const u8) bool {
    if (time.len != 5 or time[2] != ':') return false;
    for (time, 0..) |byte, index| if (index != 2 and !std.ascii.isDigit(byte)) return false;
    return (time[0] < '2' or (time[0] == '2' and time[1] < '4')) and time[3] < '6';
}

fn machine(value: Json) bool {
    if (value != .object) return false;
    return optional(value.object, "vcpus", int) and optional(value.object, "memoryMiB", int) and optional(value.object, "tools", strings);
}

fn issueViews(value: Json) bool {
    return array(value, issueView);
}

fn issueView(value: Json) bool {
    if (value != .object) return false;
    const fields = value.object;
    return slug(get(fields, "id")) and home.title(get(fields, "title")) and optional(fields, "labels", strings) and
        optionalChoice(fields, "state", &.{ "open", "closed", "fixed", "verified", "all" });
}

fn issueTransitions(value: Json) bool {
    return array(value, issueTransition);
}

fn issueTransition(value: Json) bool {
    if (value != .object) return false;
    const fields = value.object;
    return slug(get(fields, "id")) and home.title(get(fields, "title")) and isString(get(fields, "to")) and
        optional(fields, "from", isString) and optionalChoice(fields, "actor", &.{ "person", "anyone" });
}

fn contributes(value: Json) bool {
    return value == .object and array(get(value.object, "triggers"), trigger);
}

fn trigger(value: Json) bool {
    if (value != .object) return false;
    const fields = value.object;
    if (!oneOf(get(fields, "on"), &.{ "github.push", "github.pull_request", "manual", "cron" }) or
        !nonempty(get(fields, "flow")) or !nonempty(get(fields, "title")) or
        !optional(fields, "branches", patterns) or !optional(fields, "tags", patterns) or
        !optional(fields, "cron", cron) or !optional(fields, "timezone", nonempty) or
        !optionalChoice(fields, "overlap", &.{ "skip", "buffer-one", "supersede" }) or
        !optionalChoice(fields, "catchUp", &.{ "none", "one", "all" })) return false;
    if (fields.get("actions")) |actions| if (actions != .array or actions.array.items.len > 32 or !array(actions, nonempty)) return false;
    if (fields.get("maxCatchUp")) |limit| {
        const count = integer(limit) orelse return false;
        if (count < 0 or count > schedule.max_catch_up_limit) return false;
    }
    return true;
}

fn patterns(value: Json) bool {
    return value == .array and value.array.items.len <= 32 and array(value, pattern);
}

fn pattern(value: Json) bool {
    if (!nonempty(value)) return false;
    return (std.unicode.calcWtf16LeLen(value.string) catch return false) <= 255;
}

fn cron(value: Json) bool {
    const expression = string(value) orelse return false;
    var parts = std.mem.splitScalar(u8, expression, ' ');
    var count: usize = 0;
    while (parts.next()) |part| : (count += 1) {
        if (part.len == 0) return false;
        const view = std.unicode.Wtf8View.init(part) catch return false;
        var iterator = view.iterator();
        while (iterator.nextCodepoint()) |point| if (text.isWhitespace(point)) return false;
    }
    return count == 5;
}

test "factory catalog admits repository preferences and rejects malformed siblings" {
    const allocator = std.testing.allocator;
    const parsed = try std.json.parseFromSlice(Json, allocator,
        \\{"summary":"Project","flows":[
        \\ {"id":"tests","description":"Tests","summary":"Run checks","featured":true,"kind":"ts",
        \\  "path":".smithers/flows/tests/flow.ts","capabilities":[],"model":["primary","fallback"],"modelInvocable":true,
        \\  "view":[{"type":"app","flow":"tests","title":"Test","picture":"review"}]}
        \\],"on":[{"event":"label.added:try tests","flow":["tests"]}],
        \\"github":{"mirror":"push","issues":"two-way","changes":"land","todoSince":"2025-01-01T12:30:00+01:00",
        \\"dailyTokens":200,"protectedPaths":["src/"],"reviewerAgents":["reviewer"],"agentIssueSources":["trial"]},
        \\"lifecycle":{"tests":{"artifact":{"blocking":false,"run":"never"}}},
        \\"policy":{"lifecycle":{"docs":"evergreen","tests":"artifact"},
        \\"approvals":{"approve":"person","merge":"person"},"notifications":{"quietHours":[{"start":"23:00","end":"05:00","timeZone":"UTC"}]}},
        \\"machine":{"vcpus":4,"memoryMiB":2048,"tools":["zig"]},
        \\"issueViews":[{"id":"needs-review","title":"Needs review","state":"open","labels":["review"]}],
        \\"issueTransitions":[{"id":"close","title":"Close","to":"closed","actor":"person"}],
        \\"contributes":{"triggers":[{"on":"manual","flow":"tests","title":"Run checks","overlap":"buffer-one"}]}}
    , .{});
    defer parsed.deinit();
    const entries = try read(allocator, parsed.value);
    defer allocator.free(entries);
    try std.testing.expectEqual(@as(usize, 1), entries.len);
    try std.testing.expectEqualStrings("tests", entries[0].id);
    try std.testing.expectEqualStrings("Run checks", entries[0].summary.?);
    try std.testing.expect(entries[0].featured);

    const flows = parsed.value.object.get("flows").?.array.items;
    flows[0].object.getPtr("model").?.* = .{ .bool = true };
    try std.testing.expectError(error.InvalidFactoryProjection, read(allocator, parsed.value));
}
