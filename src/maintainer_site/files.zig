//! Checked read-only attachment access with a held descriptor and POSIX root admission.
const std = @import("std");

const Allocator = std.mem.Allocator;
const Arena = std.heap.ArenaAllocator;
pub const maximum_bytes = 64 * 1024 * 1024;
const maximum_path_bytes = 4096;
pub const HostError = Allocator.Error || std.Io.Cancelable;
pub const IoError = HostError || error{ NotFound, Unreadable, Unsupported, Changed };
pub const Platform = enum { linux, darwin, unsupported };
pub const Handle = usize;
pub const Root = struct { path: []const u8, real: []const u8 };
pub const Identity = struct {
    kind: enum { regular, symlink, directory, other },
    device: u64,
    inode: u64,
    size: u64,
    changed_ns: ?i128 = null,
};
pub const OpenMode = enum { no_follow_leaf, no_follow_any };
pub const Driver = struct {
    context: ?*anyopaque,
    platform: Platform,
    realpath: *const fn (?*anyopaque, Allocator, std.Io, []const u8) IoError![]const u8,
    lstat: *const fn (?*anyopaque, std.Io, []const u8) IoError!Identity,
    /// Opens a nonblocking, read-only descriptor with the requested
    /// platform no-follow behavior.
    open: *const fn (?*anyopaque, std.Io, []const u8, OpenMode) IoError!Handle,
    fstat: *const fn (?*anyopaque, std.Io, Handle) IoError!Identity,
    /// Linux supplies the kernel path of the held descriptor.
    opened_path: *const fn (?*anyopaque, Allocator, std.Io, Handle) IoError![]const u8,
    pread: *const fn (?*anyopaque, std.Io, Handle, u64, []u8) IoError!usize,
    close: *const fn (?*anyopaque, std.Io, Handle) void,
};

pub const Reason = enum { path_required, unsupported, outside_roots, restricted_segment, secret_name, not_found, not_file, too_large, changed, unreadable };
pub const Refusal = struct {
    reason: Reason,
    segment: ?[]const u8 = null,

    pub fn status(item: Refusal) u16 {
        return switch (item.reason) {
            .path_required => 400,
            .not_found, .not_file => 404,
            .too_large => 413,
            else => 403,
        };
    }
};

pub fn Result(comptime T: type) type {
    return union(enum) { ok: T, refused: Refusal };
}

pub const Resolver = struct {
    driver: Driver,
    /// The host supplies one set of resolved roots for this authorization.
    /// Relative requests start in roots[0], the repository root.
    roots: []const Root,
    home: ?[]const u8 = null,

    /// The result owns the descriptor. Read from it and deinitialize it.
    pub fn resolve(resolver: Resolver, allocator: Allocator, io: std.Io, requested: []const u8) HostError!Result(Opened) {
        if (!validPath(requested)) return deny(.path_required);
        const driver = resolver.driver;
        if (driver.platform == .unsupported) return deny(.unsupported);
        if (resolver.roots.len == 0) return deny(.outside_roots);
        for (resolver.roots) |root| {
            if (!canonical(root.path) or !canonical(root.real)) return deny(.outside_roots);
        }
        try io.checkCancel();
        var scratch: Arena = .init(allocator);
        defer scratch.deinit();
        const arena = scratch.allocator();
        const target = if (std.mem.startsWith(u8, requested, "~/")) blk: {
            const home = resolver.home orelse return deny(.outside_roots);
            if (!canonical(home)) return deny(.outside_roots);
            break :blk try std.fs.path.resolveAllocPosix(arena, &.{ home, requested[2..] });
        } else if (requested[0] == '/')
            try std.fs.path.resolveAllocPosix(arena, &.{requested})
        else
            try std.fs.path.resolveAllocPosix(arena, &.{ resolver.roots[0].path, requested });
        const asked = relativeTo(resolver.roots, target, .asked) orelse return deny(.outside_roots);
        if (refusalFor(asked)) |refusal| return .{ .refused = refusal };
        const real = driver.realpath(driver.context, arena, io, target) catch |err| switch (err) {
            error.OutOfMemory, error.Canceled => |host| return host,
            else => return deny(.not_found),
        };
        if (!canonical(real)) return deny(.changed);
        const relative = relativeTo(resolver.roots, real, .real) orelse return deny(.outside_roots);
        if (refusalFor(relative)) |refusal| return .{ .refused = refusal };
        const seen = driver.lstat(driver.context, io, real) catch |err| return fromIo(err);
        if (seen.kind == .symlink) return deny(.changed);
        if (seen.kind != .regular) return deny(.not_file);
        if (seen.size > maximum_bytes) return deny(.too_large);
        const mode: OpenMode = if (driver.platform == .darwin) .no_follow_any else .no_follow_leaf;
        const handle = driver.open(driver.context, io, real, mode) catch |err| return fromIo(err);
        var owns = true;
        defer if (owns) driver.close(driver.context, io, handle);
        const stat = driver.fstat(driver.context, io, handle) catch |err| return fromIo(err);
        if (stat.kind != .regular or stat.device != seen.device or stat.inode != seen.inode) return deny(.changed);
        if (stat.size > maximum_bytes) return deny(.too_large);
        if (driver.platform == .linux) {
            const opened = driver.opened_path(driver.context, arena, io, handle) catch |err| return fromIo(err);
            if (!canonical(opened) or std.mem.endsWith(u8, opened, " (deleted)")) return deny(.changed);
            const suffix = relativeTo(resolver.roots, opened, .real) orelse return deny(.outside_roots);
            if (refusalFor(suffix)) |refusal| return .{ .refused = refusal };
        }
        const stable = try allocator.dupe(u8, real);
        owns = false;
        return .{ .ok = .{ .allocator = allocator, .driver = driver, .io = io, .handle = handle, .real = stable, .stat = stat } };
    }
};

pub const Opened = struct {
    allocator: Allocator,
    driver: Driver,
    io: std.Io,
    handle: Handle,
    real: []const u8,
    stat: Identity,

    pub fn deinit(file: *Opened) void {
        file.driver.close(file.driver.context, file.io, file.handle);
        file.allocator.free(file.real);
        file.* = undefined;
    }

    /// Reads only the held descriptor, bounded by its size at admission.
    pub fn read(file: Opened, offset: u64, buffer: []u8) IoError!usize {
        try file.io.checkCancel();
        const count = if (offset >= file.stat.size) 0 else @min(file.stat.size - offset, buffer.len);
        if (count == 0) return 0;
        const n = try file.driver.pread(file.driver.context, file.io, file.handle, offset, buffer[0..count]);
        if (n > count) return error.Unreadable;
        return n;
    }

    /// Reads the accepted file once; early EOF signals that the file changed.
    pub fn readAll(file: Opened, allocator: Allocator) IoError![]u8 {
        const buffer = try allocator.alloc(u8, @intCast(file.stat.size));
        errdefer allocator.free(buffer);
        var offset: usize = 0;
        while (offset < buffer.len) {
            const count = try file.read(offset, buffer[offset..]);
            if (count == 0) return error.Changed;
            offset += count;
        }
        return buffer;
    }
};

fn deny(reason: Reason) Result(Opened) {
    return .{ .refused = .{ .reason = reason } };
}

fn fromIo(err: IoError) HostError!Result(Opened) {
    return switch (err) {
        error.OutOfMemory, error.Canceled => |host| host,
        error.NotFound => deny(.not_found),
        error.Unreadable => deny(.unreadable),
        error.Unsupported => deny(.unsupported),
        error.Changed => deny(.changed),
    };
}

fn relativeTo(roots: []const Root, target: []const u8, mode: enum { asked, real }) ?[]const u8 {
    for (roots) |root| {
        if (under(root.real, target)) |relative| return relative;
        if (mode == .asked) {
            if (under(root.path, target)) |relative| return relative;
        }
    }
    return null;
}

fn under(root: []const u8, path: []const u8) ?[]const u8 {
    if (std.mem.eql(u8, root, path)) return "";
    if (root.len == 1 and root[0] == '/') return if (path.len != 0 and path[0] == '/') path[1..] else null;
    if (path.len <= root.len or path[root.len] != '/' or !std.mem.startsWith(u8, path, root)) return null;
    return path[root.len + 1 ..];
}

fn validPath(path: []const u8) bool {
    return path.len != 0 and path.len <= maximum_path_bytes and
        std.mem.indexOfScalar(u8, path, 0) == null and std.unicode.utf8ValidateSlice(path);
}

fn canonical(path: []const u8) bool {
    if (!validPath(path) or path[0] != '/') return false;
    if (path.len == 1) return true;
    var segments = std.mem.splitScalar(u8, path[1..], '/');
    while (segments.next()) |part| {
        if (part.len == 0 or oneOf(part, &.{ ".", ".." })) return false;
    }
    return true;
}

pub fn refusalFor(path: []const u8) ?Refusal {
    const restricted = [_][]const u8{ ".jj", ".git", "node_modules", ".ssh", ".gnupg", ".aws", ".docker", ".kube" };
    var segments = std.mem.splitScalar(u8, path, '/');
    while (segments.next()) |segment| {
        for (restricted) |name| {
            if (std.mem.eql(u8, segment, name)) return .{ .reason = .restricted_segment, .segment = name };
        }
        if (secretSegment(segment) or (segments.peek() == null and secretLeaf(segment)))
            return .{ .reason = .secret_name };
    }
    return null;
}

fn secretLeaf(name: []const u8) bool {
    if (std.ascii.findIgnoreCase(name, "secret") == null and std.ascii.findIgnoreCase(name, "token") == null and
        std.ascii.findIgnoreCase(name, "passwd") == null and std.ascii.findIgnoreCase(name, "password") == null) return false;
    const code = [_][]const u8{ ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".go", ".rs", ".md", ".mdx", ".css", ".html", ".swift", ".zig", ".py", ".sql" };
    const media = [_][]const u8{ ".gif", ".png", ".jpg", ".jpeg", ".webp", ".avif", ".svg", ".mp4", ".webm", ".mov", ".m4v" };
    const extension = std.fs.path.extension(name);
    return !oneOf(extension, &code) and !oneOf(extension, &media) and !ends(name, ".chapters.json");
}

fn secretSegment(name: []const u8) bool {
    if (starts(name, ".env") or starts(name, ".dev.vars") or starts(name, ".yarnrc")) return true;
    const literals = [_][]const u8{ ".npmrc", ".netrc", ".pypirc", ".htpasswd", ".pgpass", "credentials", "id_rsa", "id_rsa.pub", "id_dsa", "id_dsa.pub", "id_ecdsa", "id_ecdsa.pub", "id_ed25519", "id_ed25519.pub" };
    if (oneOf(name, &literals)) return true;
    if (starts(name, "credentials.") and name.len > "credentials.".len) {
        for (name["credentials.".len..]) |byte| {
            if (!std.ascii.isAlphanumeric(byte) and byte != '-' and byte != '_') break;
        } else return true;
    }
    const extensions = [_][]const u8{ ".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".tfstate", ".tfstate.backup", ".tfvars", ".kdbx", ".gpg", ".asc", ".age" };
    for (extensions) |suffix| if (ends(name, suffix)) return true;
    if (ends(name, ".json") and (starts(name, "serviceaccount") or starts(name, "service-account") or starts(name, "service_account"))) return true;
    for ([_][]const u8{ "privatekey", "private-key", "private_key" }) |part| {
        if (std.ascii.findIgnoreCase(name, part) != null) return true;
    }
    return false;
}

fn oneOf(value: []const u8, list: []const []const u8) bool {
    for (list) |item| if (std.ascii.eqlIgnoreCase(value, item)) return true;
    return false;
}
fn starts(text: []const u8, prefix: []const u8) bool {
    return text.len >= prefix.len and std.ascii.eqlIgnoreCase(text[0..prefix.len], prefix);
}
fn ends(text: []const u8, suffix: []const u8) bool {
    return text.len >= suffix.len and std.ascii.eqlIgnoreCase(text[text.len - suffix.len ..], suffix);
}

pub const Range = struct {
    status_code: u16,
    start: u64,
    len: u64,
    size: u64,

    pub fn contentRange(range: Range, allocator: Allocator) Allocator.Error!?[]u8 {
        return switch (range.status_code) {
            206 => try std.fmt.allocPrint(allocator, "bytes {d}-{d}/{d}", .{ range.start, range.start + range.len - 1, range.size }),
            416 => try std.fmt.allocPrint(allocator, "bytes */{d}", .{range.size}),
            else => null,
        };
    }
};

pub fn chooseRange(size: u64, header: ?[]const u8) Range {
    const full: Range = .{ .status_code = 200, .start = 0, .len = size, .size = size };
    const request = std.mem.trim(u8, header orelse return full, " \t\r\n");
    if (!std.mem.startsWith(u8, request, "bytes=")) return full;
    const bounds = request["bytes=".len..];
    const dash = std.mem.indexOfScalar(u8, bounds, '-') orelse return full;
    const beginning = bounds[0..dash];
    const ending = bounds[dash + 1 ..];
    if (beginning.len == 0 and ending.len == 0) return full;
    const first = if (beginning.len == 0) null else decimal(beginning) orelse return full;
    const last = if (ending.len == 0) null else decimal(ending) orelse return full;
    const start = first orelse size -| last.?;
    const end = @min(size -| 1, if (first == null) size -| 1 else last orelse size -| 1);
    if (start >= size or start > end) return .{ .status_code = 416, .start = 0, .len = 0, .size = size };
    return .{ .status_code = 206, .start = start, .len = end - start + 1, .size = size };
}

fn decimal(text: []const u8) ?u64 {
    for (text) |byte| if (!std.ascii.isDigit(byte)) return null;
    return std.fmt.parseInt(u64, text, 10) catch |err| switch (err) {
        error.Overflow => std.math.maxInt(u64),
        else => null,
    };
}

pub const asset_policy = "sandbox allow-scripts; default-src 'none'; script-src 'unsafe-inline' 'self'; style-src 'unsafe-inline' 'self'; img-src 'self' data:; form-action 'none'; base-uri 'none'";
pub fn contentType(path: []const u8) []const u8 {
    const values = .{
        .{ ".gif", "image/gif" },                        .{ ".png", "image/png" },               .{ ".jpg", "image/jpeg" },                    .{ ".jpeg", "image/jpeg" },
        .{ ".webp", "image/webp" },                      .{ ".avif", "image/avif" },             .{ ".svg", "image/svg+xml" },                 .{ ".mp4", "video/mp4" },
        .{ ".webm", "video/webm" },                      .{ ".mov", "video/quicktime" },         .{ ".m4v", "video/mp4" },                     .{ ".html", "text/html; charset=utf-8" },
        .{ ".htm", "text/html; charset=utf-8" },         .{ ".css", "text/css; charset=utf-8" }, .{ ".js", "text/javascript; charset=utf-8" }, .{ ".mjs", "text/javascript; charset=utf-8" },
        .{ ".json", "application/json; charset=utf-8" },
    };
    const extension = std.fs.path.extension(path);
    inline for (values) |pair| {
        if (std.ascii.eqlIgnoreCase(extension, pair[0])) return pair[1];
    }
    return "text/plain; charset=utf-8";
}
