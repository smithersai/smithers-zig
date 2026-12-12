//! Explicit local deployment of the native result-only build cache.
const builtin = @import("builtin");
const std = @import("std");
const smithers = @import("smithers");
const shutdown = @import("serve_shutdown.zig");

const Io = std.Io;
const Owner = smithers.artifacts.hosted_cache.Owner;
const default_port = 7332;
const connections = 8;

const help =
    \\Usage: smithers-zig serve-cache --cache-root <directory> --sqlite-library <library> --namespace <name>
    \\                               [--host <loopback>] [--port <port>]
    \\The cache root must be an existing private directory at an absolute path.
    \\Provide an absolute path to a trusted SQLite library with JSON support, version 3.35 or newer.
    \\The listener defaults to 127.0.0.1:7332. Use port 0 for a system-assigned port.
    \\CACHE_READ_TOKEN and CACHE_WRITE_TOKEN require distinct lowercase SHA-256 verifier digests.
    \\Optional CACHE_READ_NAMESPACE_PREFIX limits reads to action keys under one namespace ending in /.
    \\
;

const Arguments = struct {
    root: []const u8,
    library: []const u8,
    namespace: []const u8,
    address: Io.net.IpAddress,

    fn parse(args: []const []const u8) !Arguments {
        var root: ?[]const u8 = null;
        var library: ?[]const u8 = null;
        var namespace: ?[]const u8 = null;
        var host: ?[]const u8 = null;
        var port_text: ?[]const u8 = null;
        var index: usize = 0;
        while (index < args.len) : (index += 1) {
            const flag = args[index];
            const names = [_][]const u8{ "--cache-root", "--sqlite-library", "--namespace", "--host", "--port" };
            const fields = [_]*?[]const u8{ &root, &library, &namespace, &host, &port_text };
            const field = selected: {
                for (names, fields) |name, pointer| {
                    if (std.mem.eql(u8, name, flag)) break :selected pointer;
                }
                return error.InvalidCacheArguments;
            };
            index += 1;
            if (field.* != null or index == args.len or args[index].len == 0 or std.mem.startsWith(u8, args[index], "--"))
                return error.InvalidCacheArguments;
            field.* = args[index];
        }
        const directory = root orelse return error.CacheRootRequired;
        if (!std.fs.path.isAbsolute(directory)) return error.InvalidCacheRoot;
        const sqlite_library = library orelse return error.CacheSqliteLibraryRequired;
        if (!std.fs.path.isAbsolute(sqlite_library)) return error.InvalidCacheSqliteLibrary;
        const cache_namespace = namespace orelse return error.CacheNamespaceRequired;
        if (!smithers.build_infra.admission.validKey(cache_namespace)) return error.InvalidCacheNamespace;
        const port: u16 = if (port_text) |text| parsed: {
            for (text) |byte| if (!std.ascii.isDigit(byte)) return error.InvalidCachePort;
            break :parsed std.fmt.parseInt(u16, text, 10) catch return error.InvalidCachePort;
        } else default_port;
        return .{
            .root = directory,
            .library = sqlite_library,
            .namespace = cache_namespace,
            .address = try loopback(host orelse "localhost", port),
        };
    }
};

pub fn run(init: std.process.Init, output: *Io.Writer, args: []const []const u8) !u8 {
    if (args.len == 1 and std.mem.eql(u8, args[0], "--help")) {
        try output.writeAll(help);
        return 0;
    }
    const arguments = try Arguments.parse(args);
    if (comptime builtin.os.tag != .linux and builtin.os.tag != .macos) return error.UnsupportedBackend;

    const env = init.environ_map;
    const read_hash = env.get("CACHE_READ_TOKEN") orelse return error.CacheReadVerifierRequired;
    const write_hash = env.get("CACHE_WRITE_TOKEN") orelse return error.CacheWriteVerifierRequired;
    _ = try smithers.build_infra.policy.Verifiers.fromHex(read_hash, write_hash);
    const io = init.io;
    const root = try Io.Dir.openDirAbsolute(io, arguments.root, .{ .follow_symlinks = false });
    defer root.close(io);
    var library = try smithers.sqlite.Library.open(arguments.library);
    defer library.close();
    const signals = try shutdown.Signals.install();
    defer signals.deinit();
    var socket = try arguments.address.listen(io, .{ .kernel_backlog = 64 });
    defer socket.deinit(io);
    const owner = try Owner.open(init.gpa, .{
        .io = io,
        .digest = .standard,
        .sqlite_library = &library,
        .root = root,
        .socket = &socket,
        .observer = .{ .context = null, .observe = storageEvent },
    }, .{
        .authority = .{
            .namespace = arguments.namespace,
            .read_token_hash = read_hash,
            .write_token_hash = write_hash,
            .read_namespace_prefix = env.get("CACHE_READ_NAMESPACE_PREFIX") orelse "",
        },
        .listener_options = .{ .observer = .{ .context = null, .failed = requestFailure } },
    });
    errdefer owner.close() catch |err| std.log.warn("cache close failed: {t}", .{err});

    try output.print("smithers-zig serve-cache listening on http://{f}\n", .{owner.address()});
    try output.flush();
    const code = try signals.runTask(io, Owner.run, .{ owner, connections });
    try owner.close();
    return code;
}

fn loopback(text: []const u8, port: u16) !Io.net.IpAddress {
    if (std.ascii.eqlIgnoreCase(text, "localhost")) return .{ .ip4 = .loopback(port) };
    const address = Io.net.IpAddress.parse(text, port) catch return error.InvalidCacheHost;
    const allowed = switch (address) {
        .ip4 => |ip| std.mem.eql(u8, &ip.bytes, &Io.net.Ip4Address.loopback(0).bytes),
        .ip6 => |ip| std.mem.eql(u8, &ip.bytes, &Io.net.Ip6Address.loopback(0).bytes),
    };
    if (!allowed) return error.InvalidCacheHost;
    return address;
}

fn storageEvent(_: ?*anyopaque, event: smithers.artifacts.Observation) void {
    std.log.warn("cache storage {t}: {t}", .{ event.event, event.cause });
}

fn requestFailure(_: ?*anyopaque, stage: smithers.artifacts.hosted_listener.Stage, err: anyerror) void {
    std.log.warn("cache listener {t}: {t}", .{ stage, err });
}
