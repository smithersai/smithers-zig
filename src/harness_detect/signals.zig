//! Decodes only displayable account hints from bounded, host-injected reads.
const std = @import("std");
const detect = @import("../harness_detect.zig");
const json = @import("../rpc/json.zig");
const display = @import("display.zig");
const object_order = @import("../bounded_json/object_order.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Json = std.json.Value;

pub const Signal = struct { status: detect.Status = .@"binary-only", account: ?detect.Account = null };

pub fn readSignal(owned: Allocator, allocator: Allocator, io: Io, host: detect.HarnessHost, id: detect.Id, account_files: bool) detect.Error!Signal {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const reader: Reader = .{ .scratch = arena.allocator(), .owned = owned, .host = host, .io = io, .account_files = account_files };
    return switch (id) {
        .claude => reader.claude(),
        .codex => reader.codex(),
        .gemini => reader.gemini(),
        .kimi => reader.kimi(),
        .opencode => reader.opencode(null, detect.opencode_credentials),
        .@"opencode-kimi" => reader.opencode("kimi-for-coding", &.{"KIMI_API_KEY"}),
        .@"opencode-cerebras" => reader.opencode("cerebras", &.{"CEREBRAS_API_KEY"}),
        .crush => reader.crush(),
        .amp => reader.amp(),
        .@"cursor-agent" => reader.cursor(),
        .hermes => reader.hermes(),
        .pi => reader.labelFromJson(try reader.join(&.{ host.home, ".pi", "agent", "auth.json" })),
    };
}

const Reader = struct {
    scratch: Allocator,
    owned: Allocator,
    host: detect.HarnessHost,
    io: Io,
    account_files: bool,

    fn join(reader: Reader, parts: []const []const u8) Allocator.Error![]const u8 {
        return detect.path(reader.scratch, reader.host.pathKind(), parts);
    }

    fn dir(reader: Reader, name: []const u8, fallback: []const u8) Allocator.Error![]const u8 {
        const value = detect.lookup(reader.host.env, name, false) orelse return fallback;
        if (!detect.absolute(reader.host.pathKind(), value)) return fallback;
        return reader.join(&.{value});
    }

    fn xdg(reader: Reader, data: bool) Allocator.Error![]const u8 {
        if (data) return reader.dir("XDG_DATA_HOME", try reader.join(&.{ reader.host.home, ".local", "share" }));
        return reader.dir("XDG_CONFIG_HOME", try reader.join(&.{ reader.host.home, ".config" }));
    }

    fn exists(reader: Reader, path: []const u8) detect.Error!bool {
        if (!reader.account_files) return false;
        const is_account = reader.host.account_is_file orelse reader.host.is_file;
        return is_account(reader.host.context, reader.io, path) catch |err| switch (err) {
            error.HostUnavailable => false,
            error.OutOfMemory, error.Canceled => |host_error| return host_error,
        };
    }

    fn read(reader: Reader, path: []const u8) detect.Error!Json {
        if (!reader.account_files) return .null;
        const text = reader.host.read_text(reader.host.context, reader.scratch, reader.io, path, detect.credential_max_bytes) catch |err| switch (err) {
            error.HostUnavailable => return .null,
            error.OutOfMemory, error.Canceled => |host_error| return host_error,
        } orelse return .null;
        return parse(reader.scratch, text);
    }

    fn claude(reader: Reader) detect.Error!Signal {
        const home = reader.host.home;
        const state = try reader.read(try reader.join(&.{ try reader.dir("CLAUDE_CONFIG_DIR", home), ".claude.json" }));
        const oauth = field(state, "oauthAccount");
        if (oauth == .object or oauth == .array) {
            return reader.signed(string(field(oauth, "emailAddress")), string(field(oauth, "organizationName")));
        }
        const config = try reader.dir("CLAUDE_CONFIG_DIR", try reader.join(&.{ home, ".claude" }));
        if (try reader.exists(try reader.join(&.{ config, ".credentials.json" }))) return .{ .status = .@"signed-in" };
        return reader.envKey(&.{"ANTHROPIC_API_KEY"}) orelse .{};
    }

    fn codex(reader: Reader) detect.Error!Signal {
        const root = try reader.dir("CODEX_HOME", try reader.join(&.{ reader.host.home, ".codex" }));
        const auth = try reader.read(try reader.join(&.{ root, "auth.json" }));
        const tokens = field(auth, "tokens");
        const id_token = string(field(tokens, "id_token"));
        if (try detect.decodeJwtClaims(reader.scratch, id_token)) |decoded| {
            var claims = decoded;
            defer claims.deinit();
            const email = string(claims.object.get("email") orelse .null);
            if (nonEmpty(email)) return reader.signed(email, "");
        }
        if (nonEmpty(id_token) or nonEmpty(string(field(tokens, "access_token")))) return .{ .status = .@"signed-in" };
        if (nonEmpty(string(field(auth, "OPENAI_API_KEY")))) return key("auth.json OPENAI_API_KEY");
        return reader.envKey(&.{"OPENAI_API_KEY"}) orelse .{};
    }

    fn gemini(reader: Reader) detect.Error!Signal {
        const root = try reader.dir("GEMINI_DIR", try reader.join(&.{ reader.host.home, ".gemini" }));
        if (try reader.exists(try reader.join(&.{ root, "oauth_creds.json" }))) {
            const accounts = try reader.read(try reader.join(&.{ root, "google_accounts.json" }));
            const email = string(field(accounts, "active"));
            if (!nonEmpty(email)) return .{ .status = .@"signed-in" };
            return reader.signed(email, "");
        }
        return reader.envKey(&.{ "GEMINI_API_KEY", "GOOGLE_API_KEY" }) orelse .{};
    }

    fn kimi(reader: Reader) detect.Error!Signal {
        const root = try reader.dir("KIMI_SHARE_DIR", try reader.join(&.{ reader.host.home, ".kimi" }));
        if (try reader.exists(try reader.join(&.{ root, "credentials", "kimi-code.json" }))) return reader.signed("", "kimi-code");
        return .{};
    }

    fn opencode(reader: Reader, provider: ?[]const u8, names: []const []const u8) detect.Error!Signal {
        const auth = try reader.read(try reader.join(&.{ try reader.xdg(true), "opencode", "auth.json" }));
        if (provider) |id| {
            if (deep(field(auth, id), 0)) return reader.signed("", id);
            return reader.envKey(names) orelse .{};
        }
        if (auth == .object) {
            var providers: std.ArrayList([]const u8) = .empty;
            var signed_in = false;
            const order = try object_order.indices(reader.scratch, auth.object.keys());
            defer if (order) |indices| reader.scratch.free(indices);
            for (0..auth.object.count()) |n| {
                const i = if (order) |indices| indices[n] else n;
                if (!deep(auth.object.values()[i], 0)) continue;
                signed_in = true;
                const label = try display.sanitize(reader.scratch, auth.object.keys()[i]);
                if (label.len != 0) try providers.append(reader.scratch, label);
            }
            if (signed_in) return reader.signed("", try std.mem.join(reader.scratch, ", ", providers.items));
        }
        return reader.envKey(names) orelse .{};
    }

    fn crush(reader: Reader) detect.Error!Signal {
        if (reader.envKey(&.{ "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY", "OPENROUTER_API_KEY" })) |value| return value;
        const data = try reader.join(&.{ try reader.xdg(true), "crush", "providers.json" });
        const signal = try reader.labelFromJson(data);
        if (signal.status == .@"signed-in") return signal;
        return reader.labelFromJson(try reader.join(&.{ try reader.xdg(false), "crush", "crush.json" }));
    }

    fn amp(reader: Reader) detect.Error!Signal {
        if (reader.envKey(&.{"AMP_API_KEY"})) |value| return value;
        return reader.labelFromJson(try reader.join(&.{ try reader.xdg(false), "amp", "secrets.json" }));
    }

    fn cursor(reader: Reader) detect.Error!Signal {
        if (reader.envKey(&.{"CURSOR_API_KEY"})) |value| return value;
        const auth = if (reader.host.pathKind() == .darwin)
            try reader.join(&.{ reader.host.home, ".cursor", "auth.json" })
        else
            try reader.join(&.{ try reader.xdg(false), "cursor", "auth.json" });
        return reader.labelFromJson(auth);
    }

    fn hermes(reader: Reader) detect.Error!Signal {
        const root = try reader.join(&.{ reader.host.home, ".hermes" });
        const signal = try reader.labelFromJson(try reader.join(&.{ root, "auth.json" }));
        if (signal.status == .@"signed-in") return signal;
        const config = try reader.join(&.{ root, "config.yaml" });
        if (try reader.exists(config)) return reader.signed("", try reader.shortPath(config));
        return .{};
    }

    fn envKey(reader: Reader, names: []const []const u8) ?Signal {
        for (names) |name| if (nonEmpty(detect.lookup(reader.host.env, name, false) orelse "")) return key(name);
        return null;
    }

    fn signed(reader: Reader, email: []const u8, label: []const u8) Allocator.Error!Signal {
        return .{ .status = .@"signed-in", .account = .{
            .email = try accountValue(reader.owned, email),
            .label = try accountValue(reader.owned, label),
        } };
    }

    fn labelFromJson(reader: Reader, path: []const u8) detect.Error!Signal {
        if (!deep(try reader.read(path), 0)) return .{};
        return reader.signed("", try reader.shortPath(path));
    }

    fn shortPath(reader: Reader, value: []const u8) Allocator.Error![]const u8 {
        const home = reader.host.home;
        const sep: u8 = if (reader.host.pathKind() == .win32) '\\' else '/';
        if (value.len <= home.len or !std.mem.startsWith(u8, value, home) or value[home.len] != sep) return value;
        return std.mem.concat(reader.scratch, u8, &.{ "~", value[home.len..] });
    }
};

fn accountValue(allocator: Allocator, value: []const u8) Allocator.Error!?[]const u8 {
    const clean = display.trim(display.limit(try display.sanitize(allocator, value), detect.account_max_length));
    return if (clean.len == 0) null else clean;
}

fn field(value: Json, name: []const u8) Json {
    return if (value == .object) value.object.get(name) orelse .null else .null;
}

fn string(value: Json) []const u8 {
    return if (value == .string) value.string else "";
}

fn nonEmpty(value: []const u8) bool {
    return display.trim(value).len != 0;
}

fn key(name: []const u8) Signal {
    return .{ .status = .@"api-key", .account = .{ .label = name } };
}

fn deep(value: Json, depth: u8) bool {
    if (depth > 8) return false;
    switch (value) {
        .string => |text| return nonEmpty(text),
        .object => |object| for (object.values()) |entry| {
            if (deep(entry, depth + 1)) return true;
        },
        .array => |array| for (array.items) |entry| {
            if (deep(entry, depth + 1)) return true;
        },
        else => {},
    }
    return false;
}

fn parse(allocator: Allocator, text: []const u8) Allocator.Error!Json {
    json.preflight(allocator, text, .{ .max_frame = detect.credential_max_bytes, .max_depth = 32, .max_tokens = 32768 }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .null,
    };
    return std.json.parseFromSliceLeaky(Json, allocator, text, .{ .duplicate_field_behavior = .use_last }) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => .null,
    };
}
