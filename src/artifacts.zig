//! Verified content-addressed bytes and interchangeable artifact storage adapters.
const std = @import("std");
const crypto = @import("crypto.zig");
const contract = @import("artifacts/store.zig");

pub const filesystem = @import("artifacts/filesystem.zig");
pub const memory = @import("artifacts/memory.zig");
pub const combined = @import("artifacts/combined.zig");
pub const remote = @import("artifacts/remote.zig");
pub const remote_http = @import("artifacts/remote_http.zig");
pub const r2 = @import("artifacts/r2.zig");
pub const action_cache = @import("artifacts/action_cache.zig");
pub const d1_action_cache = @import("artifacts/d1_action_cache.zig");
pub const hosted_authority = @import("artifacts/hosted_authority.zig");
pub const hosted_listener = @import("artifacts/hosted_listener.zig");
pub const hosted_cache = @import("artifacts/hosted_cache.zig");
pub const http_server = @import("artifacts/http_server.zig");
pub const immutable = @import("artifacts/immutable.zig");
pub const ArtifactStoreError = contract.ArtifactStoreError;
pub const ArtifactStoreErrorCode = contract.ArtifactStoreErrorCode;
pub const ArtifactMissing = contract.ArtifactMissing;
pub const ArtifactCorruption = contract.ArtifactCorruption;
pub const Digest = contract.Digest;
pub const Read = contract.Read;
pub const Runtime = contract.Runtime;
pub const Store = contract.Store;
pub const DownloadPolicy = contract.DownloadPolicy;
pub const Observer = contract.Observer;
pub const Observation = contract.Observation;

pub fn runtime(io: std.Io, digest: crypto.Digest) Runtime {
    return .{ .io = io, .hash = .{ .context = digest.context, .hash_fn = digest.sha256_fn } };
}

pub const testing = struct {
    pub const d1SqliteConformance = @import("artifacts/d1/conformance.zig").sqliteConformance;
    pub const hostedCacheSqliteConformance = @import("artifacts/hosted_cache_conformance.zig").sqliteConformance;
    pub const remoteHttpTlsConformance = @import("artifacts/remote_http_conformance.zig").tlsConformance;
};

test {
    _ = @import("artifacts/d1/conformance.zig");
    _ = @import("artifacts/hosted_authority_conformance.zig");
    _ = @import("artifacts/hosted_listener_conformance.zig");
    _ = @import("artifacts/r2_conformance.zig");
    _ = @import("artifacts/remote_http_conformance.zig");
    _ = @import("artifacts/http_server_conformance.zig");
}

test "memory CAS keeps owned bytes and batches only distinct missing addresses" {
    const allocator = std.testing.allocator;
    const rt = runtime(std.testing.io, .standard);
    var owned = memory.MemoryStore.init(allocator);
    defer owned.deinit();
    const store = owned.store();
    var input = "the bytes a build step produced".*;
    const address = try store.put(rt, allocator, &input);
    const name = address.text();
    try std.testing.expectEqualStrings("6bb29e0869012afcfc246886c647422236e0b7d3419d3dc4ded8da758a4dfeb3", &name);
    input[0] = 'A';
    const first = try store.get(rt, allocator, &name);
    defer first.deinit(allocator);
    try std.testing.expectEqualStrings("the bytes a build step produced", first.found);
    first.found[0] = 'a';
    const second = try store.get(rt, allocator, &name);
    defer second.deinit(allocator);
    try std.testing.expectEqualStrings("the bytes a build step produced", second.found);

    const absent = try rt.hash.hash("absent");
    const missing = try store.findMissing(rt, allocator, &.{ &name, &absent.text(), &absent.text() });
    defer allocator.free(missing);
    try std.testing.expectEqual(@as(usize, 1), missing.len);
    try std.testing.expect(absent.eql(missing[0]));
    try std.testing.expectError(error.InvalidDigest, store.has(rt, allocator, "../../outside"));
    const missing_receipt = (try store.getAddress(rt, allocator, absent)).missing;
    try std.testing.expectEqual(ArtifactMissing{ .digest = absent }, missing_receipt);
}

test "filesystem CAS detects corruption, atomically heals and respects the sweep fence" {
    const allocator = std.testing.allocator;
    const rt = runtime(std.testing.io, .standard);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var files = try filesystem.FileStore.open(rt, tmp.dir, filesystem.default_directory, .{});
    defer files.deinit(rt);
    const store = files.store();
    const address = try store.put(rt, allocator, "artifact");
    const name = address.text();
    var buf: [67]u8 = undefined;
    const relative = try std.fmt.bufPrint(&buf, "{s}/{s}", .{ name[0..2], &name });
    try files.root.writeFile(rt.io, .{ .sub_path = relative, .data = "different" });
    const corrupt = try store.getAddress(rt, allocator, address);
    try std.testing.expect(address.eql(corrupt.corruption.recorded_digest));
    try std.testing.expect((try rt.hash.hash("different")).eql(corrupt.corruption.measured_digest));
    try std.testing.expect(address.eql(try store.put(rt, allocator, "artifact")));
    try std.testing.expect(address.eql(try store.put(rt, allocator, "artifact")));
    const healed = try store.getAddress(rt, allocator, address);
    defer healed.deinit(allocator);
    try std.testing.expectEqualStrings("artifact", healed.found);

    const listed = try files.list(rt, allocator);
    defer allocator.free(listed);
    try std.testing.expectEqual(@as(usize, 1), listed.len);
    try std.testing.expect(address.eql(listed[0].address));
    try std.testing.expect((try files.deleteIfOlder(rt, address, .zero)) == .retained);
    {
        const lease = (try files.tryBackupLease(rt)).?;
        defer lease.release(rt);
        try std.testing.expect((try files.deleteIfOlder(rt, address, listed[0].last_modified)) == .backup_active);
    }
    try std.testing.expect((try files.deleteIfOlder(rt, address, listed[0].last_modified)) == .removed);
    try std.testing.expect((try store.getAddress(rt, allocator, address)) == .missing);
}

test "filesystem inventory leaves an unpublished store absent and reports invalid roots" {
    const t = std.testing;
    const rt = runtime(t.io, .standard);
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const inventory = filesystem.FileStore.inventory;
    const empty = try inventory(rt, t.allocator, tmp.dir, filesystem.default_directory);
    defer t.allocator.free(empty);
    try t.expectEqual(0, empty.len);
    try t.expectError(error.FileNotFound, tmp.dir.statFile(t.io, ".flows", .{}));

    try tmp.dir.createDir(t.io, ".flows", .default_dir);
    const missing = try inventory(rt, t.allocator, tmp.dir, filesystem.default_directory);
    defer t.allocator.free(missing);
    try t.expectEqual(0, missing.len);
    try t.expectError(error.FileNotFound, tmp.dir.statFile(t.io, ".flows/objects", .{}));
    try t.expectError(error.InvalidConfiguration, inventory(rt, t.allocator, tmp.dir, "../objects"));
    try tmp.dir.writeFile(t.io, .{ .sub_path = ".flows/objects", .data = "file" });
    try t.expectError(error.Unavailable, inventory(rt, t.allocator, tmp.dir, filesystem.default_directory));
}

test "filesystem inventory closes every acquired handle when a directory open is canceled" {
    const t = std.testing;
    const Dir = std.Io.Dir;
    const Probe = struct {
        stop: usize,
        opened: usize = 0,
        closed: usize = 0,

        fn open(ctx: ?*anyopaque, parent: Dir, name: []const u8, options: Dir.OpenOptions) Dir.OpenError!Dir {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (self.opened == self.stop) return error.Canceled;
            const dir = try t.io.vtable.dirOpenDir(t.io.userdata, parent, name, options);
            self.opened += 1;
            return dir;
        }

        fn close(ctx: ?*anyopaque, dirs: []const Dir) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.closed += dirs.len;
            t.io.vtable.dirClose(t.io.userdata, dirs);
        }
    };
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(t.io, ".flows", .default_dir);
    var table = t.io.vtable.*;
    table.dirOpenDir = Probe.open;
    table.dirClose = Probe.close;
    for (0..3) |stop| {
        var probe = Probe{ .stop = stop };
        const rt = runtime(.{ .userdata = &probe, .vtable = &table }, .standard);
        try t.expectError(error.Canceled, filesystem.FileStore.inventory(rt, t.allocator, tmp.dir, filesystem.default_directory));
        try t.expectEqual(stop, probe.opened);
        try t.expectEqual(probe.opened, probe.closed);
    }
}

test "filesystem inventory lists canonical blobs once and preserves host timestamps" {
    const t = std.testing;
    const rt = runtime(t.io, .standard);
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const objects = "custom/cache";
    const files = try filesystem.FileStore.open(rt, tmp.dir, objects, .{});
    defer files.deinit(rt);
    const payload = "from the build";
    const address = try rt.hash.hash(payload);
    const name = address.text();
    const fan = name[0..2];
    try files.root.createDir(t.io, fan, .default_dir);
    const dir = try files.root.openDir(t.io, fan, .{});
    defer dir.close(t.io);
    try dir.writeFile(t.io, .{ .sub_path = &name, .data = payload });
    const before = try dir.statFile(t.io, &name, .{});
    // An interrupted publication, a malformed name, and a valid digest in
    // the wrong directory must never become sweep candidates.
    var scratch: [96]u8 = undefined;
    const temporary = try std.fmt.bufPrint(&scratch, "{s}.tmp-1", .{&name});
    try dir.writeFile(t.io, .{ .sub_path = temporary, .data = "temp" });
    try dir.writeFile(t.io, .{ .sub_path = fan, .data = "short" });
    var other = name;
    other[0] = if (name[0] == 'a') 'b' else 'a';
    try dir.writeFile(t.io, .{ .sub_path = &other, .data = "wrong" });
    try files.root.writeFile(t.io, .{ .sub_path = "README", .data = "notes" });
    if (@import("builtin").os.tag != .windows) {
        // A literal backslash in one POSIX filename is not a path separator.
        const alias = try std.fmt.bufPrint(&scratch, "{s}\\{s}", .{ fan, &name });
        try files.root.writeFile(t.io, .{ .sub_path = alias, .data = "unrelated" });
    }

    var failing = t.FailingAllocator.init(t.allocator, .{ .fail_index = 0 });
    try t.expectError(error.OutOfMemory, filesystem.FileStore.inventory(rt, failing.allocator(), tmp.dir, objects));
    const listed = try filesystem.FileStore.inventory(rt, t.allocator, tmp.dir, objects);
    defer t.allocator.free(listed);
    try t.expectEqual(1, listed.len);
    try t.expect(listed[0].address.eql(address));
    try t.expectEqual(payload.len, listed[0].size_bytes);
    try t.expectEqual(before.mtime, listed[0].last_modified);
    const after = try dir.statFile(t.io, &name, .{});
    try t.expectEqual(before.mtime, after.mtime);
}

test "filesystem CAS refuses links and traversal at every path boundary" {
    const allocator = std.testing.allocator;
    const rt = runtime(std.testing.io, .standard);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(rt.io, "outside", .default_dir);
    try tmp.dir.symLink(rt.io, "outside", "objects", .{ .is_directory = true });
    try std.testing.expectError(error.Unavailable, filesystem.FileStore.open(rt, tmp.dir, "objects", .{}));
    try std.testing.expectError(error.InvalidConfiguration, filesystem.FileStore.open(rt, tmp.dir, "../objects", .{}));

    var files = try filesystem.FileStore.open(rt, tmp.dir, "store", .{});
    defer files.deinit(rt);
    const store = files.store();
    const address = try rt.hash.hash("artifact");
    const name = address.text();
    try files.root.symLink(rt.io, "../outside", name[0..2], .{ .is_directory = true });
    try std.testing.expectError(error.Unavailable, store.getAddress(rt, allocator, address));
    try std.testing.expectError(error.Unavailable, store.put(rt, allocator, "artifact"));
}

test "combined download policy controls write-back and uploaded blobs remain visible" {
    const allocator = std.testing.allocator;
    const rt = runtime(std.testing.io, .standard);
    var local = memory.MemoryStore.init(allocator);
    defer local.deinit();
    var shared = memory.MemoryStore.init(allocator);
    defer shared.deinit();
    var both = try combined.CombinedStore.init(.{
        .local = local.store(),
        .remote = shared.store(),
        .download_policy = .minimal,
    });
    var store = both.store();
    const address = try shared.store().put(rt, allocator, "managed remote");
    const name = address.text();
    const first = try store.get(rt, allocator, &name);
    defer first.deinit(allocator);
    try std.testing.expectEqualStrings("managed remote", first.found);
    try std.testing.expect(!try local.store().has(rt, allocator, &name));
    both.options.download_policy = .toplevel;
    store = both.store();
    const second = try store.get(rt, allocator, &name);
    defer second.deinit(allocator);
    try std.testing.expect(try local.store().has(rt, allocator, &name));
    const upload = try store.put(rt, allocator, "uploaded");
    try std.testing.expect(try shared.store().has(rt, allocator, &upload.text()));
}

test "remote CAS validates configuration, resumes chunks and verifies downloads" {
    const Harness = struct {
        calls: usize = 0,

        fn request(
            ctx: *anyopaque,
            _: std.Io,
            allocator: std.mem.Allocator,
            req: remote.Request,
        ) ArtifactStoreError!remote.Response {
            const harness: *@This() = @ptrCast(@alignCast(ctx));
            defer harness.calls += 1;
            if (req.timeout != .deadline) return error.InvalidConfiguration;
            if (!std.mem.startsWith(u8, req.url, "https://cache.example.test/cas/")) return error.InvalidConfiguration;
            const range = blk: {
                for (req.headers) |header| {
                    if (std.mem.eql(u8, header.name, "content-range")) break :blk header.value;
                }
                break :blk "";
            };
            for (req.headers) |header| {
                if (std.ascii.eqlIgnoreCase(header.name, "content-length")) return error.InvalidConfiguration;
            }
            switch (harness.calls) {
                0 => if (req.method == .head) return .{ .status = 404 },
                1 => if (req.method == .put and req.body.len == 0 and std.mem.eql(u8, range, "bytes */6")) {
                    return .{ .status = 308, .range = try allocator.dupe(u8, "bytes=0-1") };
                },
                2 => if (std.mem.eql(u8, req.body, "cd") and std.mem.eql(u8, range, "bytes 2-3/6")) {
                    return .{ .status = 308 };
                },
                3 => if (std.mem.eql(u8, req.body, "ef") and std.mem.eql(u8, range, "bytes 4-5/6")) {
                    return .{ .status = 201 };
                },
                4 => if (req.method == .head) return .{ .status = 200, .content_length = 6 },
                5 => if (req.method == .get) return .{ .status = 200, .body = try allocator.dupe(u8, "wrong") },
                6 => if (req.method == .head) return .{ .status = 307 },
                else => {},
            }
            return error.InvalidConfiguration;
        }
    };

    const allocator = std.testing.allocator;
    const rt = runtime(std.testing.io, .standard);
    var harness: Harness = .{};
    const transport: remote.Transport = .{ .context = &harness, .exchange = Harness.request };
    try std.testing.expectError(error.InvalidConfiguration, remote.RemoteStore.init(allocator, transport, .{
        .endpoint = "http://cache.example.test",
    }));
    try std.testing.expectError(error.InvalidConfiguration, remote.RemoteStore.init(allocator, transport, .{
        .endpoint = "https://cache.example.test?",
    }));
    var http = try remote.RemoteStore.init(allocator, transport, .{
        .endpoint = "https://cache.example.test/",
        .headers = &.{.{ .name = "Content-Length", .value = "10000" }},
        .chunk_bytes = 2,
    });
    defer http.deinit();
    const store = http.store();
    const address = try store.put(rt, allocator, "abcdef");
    try std.testing.expectEqual(@as(usize, 5), harness.calls);
    const read = try store.getAddress(rt, allocator, address);
    try std.testing.expect(address.eql(read.corruption.recorded_digest));
    try std.testing.expectError(error.TransportFailed, store.has(rt, allocator, &address.text()));
    try std.testing.expectEqual(@as(usize, 7), harness.calls);
}

test "remote CAS batches existence requests and constrains the returned addresses" {
    const Harness = struct {
        calls: usize = 0,

        fn request(
            ctx: *anyopaque,
            _: std.Io,
            allocator: std.mem.Allocator,
            req: remote.Request,
        ) ArtifactStoreError!remote.Response {
            const harness: *@This() = @ptrCast(@alignCast(ctx));
            const Shape = struct { digests: []const []const u8 };
            const decoded = std.json.parseFromSlice(Shape, allocator, req.body, .{}) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidConfiguration,
            };
            defer decoded.deinit();
            const expected: usize = if (harness.calls == 0) 1000 else 2;
            if (req.method != .post or decoded.value.digests.len != expected) return error.InvalidConfiguration;
            harness.calls += 1;
            const first = decoded.value.digests[0];
            const unknown = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
            return .{ .status = 200, .body = try std.fmt.allocPrint(
                allocator,
                "{{\"missing\":[\"{s}\",\"{s}\",\"{s}\"]}}",
                .{ first, unknown, first },
            ) };
        }
    };
    const allocator = std.testing.allocator;
    const rt = runtime(std.testing.io, .standard);
    var harness: Harness = .{};
    var http = try remote.RemoteStore.init(allocator, .{ .context = &harness, .exchange = Harness.request }, .{
        .endpoint = "http://127.0.0.1:8080",
    });
    defer http.deinit();
    var names: [1002][64]u8 = undefined;
    var args: [1002][]const u8 = undefined;
    for (&names, &args, 0..) |*name, *arg, i| {
        var address: Digest = .{ .bytes = std.mem.zeroes([32]u8) };
        std.mem.writeInt(u64, address.bytes[0..8], @intCast(i), .big);
        name.* = address.text();
        arg.* = name;
    }
    const found = try http.store().findMissing(rt, allocator, &args);
    defer allocator.free(found);
    try std.testing.expectEqual(@as(usize, 2), harness.calls);
    try std.testing.expectEqual(@as(usize, 2), found.len);
    try std.testing.expectEqualStrings(args[0], &found[0].text());
    try std.testing.expectEqualStrings(args[1000], &found[1].text());
}

test "immutable cache separates namespaced keys and evicts least recently used entries" {
    const allocator = std.testing.allocator;
    const rt = runtime(std.testing.io, .standard);
    var backing = immutable.MemoryCache.init(allocator, .{ .max_entries = 2 });
    defer backing.deinit();
    const cache = backing.cache();
    const a: immutable.Key = .{ .namespace = "repo.blob", .parts = &.{ "one", "two" } };
    const b: immutable.Key = .{ .namespace = "repo.blob", .parts = &.{"one,two"} };
    const c: immutable.Key = .{ .namespace = "repo.tree", .parts = &.{ "one", "two" } };
    const entry: immutable.Entry = .{ .bytes = "a", .metadata = &.{.{ .name = "type", .value = "json" }} };
    try std.testing.expectEqual(immutable.PutOutcome.stored, try cache.put(rt, allocator, a, entry));
    try std.testing.expectEqual(immutable.PutOutcome.stored, try cache.put(rt, allocator, b, .{ .bytes = "b" }));
    const accessed = (try cache.get(rt, allocator, a)).?;
    defer accessed.deinit(allocator);
    try std.testing.expectEqualStrings("json", accessed.value.metadata[0].value);
    try std.testing.expectEqual(immutable.PutOutcome.stored, try cache.put(rt, allocator, c, .{ .bytes = "c" }));
    try std.testing.expectEqual(null, try cache.get(rt, allocator, b));
    try std.testing.expectError(error.InvalidNamespace, cache.get(rt, allocator, .{
        .namespace = "sensitive value",
        .parts = &.{},
    }));
    var limit: [immutable.max_metadata_bytes + 1]u8 = undefined;
    @memset(&limit, 'a');
    try std.testing.expectEqual(immutable.PutOutcome.too_large, try cache.put(rt, allocator, b, .{
        .bytes = "b",
        .metadata = &.{.{ .name = "type", .value = &limit }},
    }));
}
