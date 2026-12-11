//! Transactional synthetic host used by the local conformance tests.
const std = @import("std");
const policy = @import("policy.zig");
const service = @import("service.zig");

pub const operator_token = "local operator fixture";
pub const legacy_bug = "{\"title\":\"A conservative fixture\",\"platform\":{\"os\":\"example\",\"extra\":true},\"connectionLabel\":\"private-setting-label\",\"runs\":null,\"extra\":17}";
pub const demo = "{\"firstName\":\"  Demo \u{a0}\",\"lastName\":\"Example\",\"workEmail\":\"demo@example.test\",\"message\":\" A walkthrough, please. \",\"submissionId\":\"fixture-submission-one\",\"ignored\":true}";
pub const same_demo = "{\"submissionId\":\"fixture-submission-one\",\"message\":\"A walkthrough, please.\",\"workEmail\":\"demo@example.test\",\"lastName\":\"Example\",\"firstName\":\"Demo\"}";
pub const changed_demo = "{\"submissionId\":\"fixture-submission-one\",\"message\":\"A different question.\",\"workEmail\":\"demo@example.test\",\"lastName\":\"Example\",\"firstName\":\"Demo\"}";

const Stored = struct {
    meta: service.Meta,
    bytes: [384]u8 = undefined,
    len: usize = 0,

    pub fn body(record: *const Stored) []const u8 {
        return record.bytes[0..record.len];
    }
};

const Hash = [32]u8;
const Counters = struct {
    hour: u64 = 0,
    global: u32 = 0,
    entries: [128]struct { client: Hash, value: u32 } = undefined,
    clients: usize = 0,
};

const State = struct {
    records: [128]Stored = undefined,
    record_count: usize = 0,
    receipts: [32]struct { key: Hash, value: service.DemoReceipt } = undefined,
    receipt_count: usize = 0,
    quotas: [2]Counters = .{ .{}, .{} },
};

pub const Host = struct {
    const Fault = enum { none, limiter, insert, receipt, lost_reply, read };

    io: std.Io,
    gate: std.Io.Mutex = .init,
    logs_gate: std.Io.Mutex = .init,
    state: State = .{},
    stamp: u64 = 1_735_689_600_000,
    entropy_calls: usize = 0,
    constant_entropy: bool = false,
    transactions: usize = 0,
    reads: usize = 0,
    logs: [256]service.Log = undefined,
    events: usize = 0,
    fault: Fault = .none,
    reverse_list: bool = false,

    pub fn worker(host: *Host) !service.Worker {
        return .{
            .allocator = std.testing.allocator,
            .io = host.io,
            .store = .{ .context = host, .transact = transact, .read_meta = read, .list_meta = list },
            .clock = .{ .context = host, .now_ms = now },
            .entropy = .{ .context = host, .fill = entropy },
            .digest = .standard,
            .redactor = .structural,
            .operator = try .init(.standard, operator_token),
            .diagnostics = .{ .context = host, .emit = emit },
        };
    }

    pub fn submit(worker_value: service.Worker, kind: policy.Kind, bytes: []const u8, peer: ?[]const u8, operator: ?[]const u8) service.Error!service.Intake {
        var source: std.Io.Reader = .fixed(bytes);
        const request: service.Submission = .{ .body = .{ .reader = &source }, .trusted_peer = peer, .operator_header = operator };
        return switch (kind) {
            .bug => worker_value.submitBug(request),
            .demo => worker_value.submitDemo(request),
        };
    }

    fn now(context: ?*anyopaque, _: std.Io) u64 {
        const host: *Host = @ptrCast(@alignCast(context.?));
        return host.stamp;
    }

    fn entropy(context: ?*anyopaque, _: std.Io, out: *[16]u8) std.Io.RandomSecureError!void {
        const host: *Host = @ptrCast(@alignCast(context.?));
        const counter = host.entropy_calls;
        host.entropy_calls += 1;
        var bits = if (host.constant_entropy) 0 else counter;
        for (out) |*byte| {
            byte.* = @truncate(bits & 31);
            bits >>= 5;
        }
    }

    fn emit(context: ?*anyopaque, log: service.Log) void {
        const host: *Host = @ptrCast(@alignCast(context.?));
        host.logs_gate.lockUncancelable(host.io);
        defer host.logs_gate.unlock(host.io);
        if (host.events >= host.logs.len) return;
        host.logs[host.events] = log;
        host.events += 1;
    }

    fn transact(context: ?*anyopaque, io: std.Io, work: service.Work) service.StoreError!void {
        const host: *Host = @ptrCast(@alignCast(context.?));
        try host.gate.lock(io);
        defer host.gate.unlock(io);
        host.transactions += 1;
        var tx: Tx = .{ .state = host.state, .fault = host.fault };
        try work.run(work.context, .{
            .context = &tx,
            .lookup_receipt = Tx.lookup,
            .charge = Tx.charge,
            .insert = Tx.insert,
            .save_receipt = Tx.save,
        });
        host.state = tx.state;
        if (host.fault == .lost_reply) return error.StorageUnavailable;
    }

    fn read(context: ?*anyopaque, io: std.Io, kind: policy.Kind, id: policy.Id) service.StoreError!?service.Meta {
        const host: *Host = @ptrCast(@alignCast(context.?));
        try host.gate.lock(io);
        defer host.gate.unlock(io);
        host.reads += 1;
        if (host.fault == .read) return error.StorageUnavailable;
        for (host.state.records[0..host.state.record_count]) |*entry| {
            if (entry.meta.kind == kind and std.mem.eql(u8, &entry.meta.id, &id)) return entry.meta;
        }
        return null;
    }

    fn list(context: ?*anyopaque, io: std.Io, kind: policy.Kind, now_value: u64, cursor: ?policy.Id, output: []service.Meta) service.StoreError!usize {
        const host: *Host = @ptrCast(@alignCast(context.?));
        try host.gate.lock(io);
        defer host.gate.unlock(io);
        host.reads += 1;
        if (host.fault == .read) return error.StorageUnavailable;
        var ordered: [128]service.Meta = undefined;
        var count: usize = 0;
        for (host.state.records[0..host.state.record_count]) |*entry| {
            const meta = entry.meta;
            if (meta.kind != kind or (meta.expires_at orelse std.math.maxInt(u64)) <= now_value) continue;
            if (cursor) |after| {
                if (std.mem.order(u8, &after, &meta.id) != .lt) continue;
            }
            ordered[count] = meta;
            count += 1;
        }
        std.mem.sort(service.Meta, ordered[0..count], {}, less);
        count = @min(count, output.len);
        @memcpy(output[0..count], ordered[0..count]);
        if (host.reverse_list) std.mem.reverse(service.Meta, output[0..count]);
        return count;
    }

    fn less(_: void, left: service.Meta, right: service.Meta) bool {
        return std.mem.order(u8, &left.id, &right.id) == .lt;
    }
};

const Tx = struct {
    state: State,
    fault: Host.Fault,

    fn lookup(context: ?*anyopaque, key: Hash) service.StoreError!?service.DemoReceipt {
        const tx: *Tx = @ptrCast(@alignCast(context.?));
        for (tx.state.receipts[0..tx.state.receipt_count]) |entry| {
            if (std.mem.eql(u8, &entry.key, &key)) return entry.value;
        }
        return null;
    }

    fn charge(context: ?*anyopaque, request: service.Charge) service.StoreError!service.Admission {
        const tx: *Tx = @ptrCast(@alignCast(context.?));
        if (tx.fault == .limiter) return error.RateLimiterUnavailable;
        const quotas = &tx.state.quotas[@backingInt(request.kind)];
        if (request.hour > quotas.hour) quotas.* = .{ .hour = request.hour };
        if (quotas.global >= request.global_limit) return .global_limit;
        for (quotas.entries[0..quotas.clients]) |*entry| {
            if (!std.mem.eql(u8, &entry.client, &request.client)) continue;
            if (entry.value >= request.client_limit) return .client_limit;
            entry.value += 1;
            quotas.global += 1;
            return .admitted;
        }
        if (quotas.clients >= quotas.entries.len) return error.RateLimiterUnavailable;
        quotas.entries[quotas.clients] = .{ .client = request.client, .value = 1 };
        quotas.clients += 1;
        quotas.global += 1;
        return .admitted;
    }

    fn insert(context: ?*anyopaque, record: service.Record) service.StoreError!void {
        const tx: *Tx = @ptrCast(@alignCast(context.?));
        if (tx.fault == .insert) return error.StorageUnavailable;
        if (tx.state.record_count >= tx.state.records.len) return error.StorageUnavailable;
        for (tx.state.records[0..tx.state.record_count]) |*entry| {
            if (entry.meta.kind == record.meta.kind and std.mem.eql(u8, &entry.meta.id, &record.meta.id)) return error.IdCollision;
        }
        const slot = &tx.state.records[tx.state.record_count];
        if (record.body.len > slot.bytes.len) return error.StorageUnavailable;
        slot.meta = record.meta;
        slot.len = record.body.len;
        @memcpy(slot.bytes[0..slot.len], record.body);
        tx.state.record_count += 1;
    }

    fn save(context: ?*anyopaque, key: Hash, receipt: service.DemoReceipt) service.StoreError!void {
        const tx: *Tx = @ptrCast(@alignCast(context.?));
        if (tx.fault == .receipt) return error.StorageUnavailable;
        for (tx.state.receipts[0..tx.state.receipt_count]) |*entry| {
            if (!std.mem.eql(u8, &entry.key, &key)) continue;
            entry.value = receipt;
            return;
        }
        if (tx.state.receipt_count >= tx.state.receipts.len) return error.StorageUnavailable;
        tx.state.receipts[tx.state.receipt_count] = .{ .key = key, .value = receipt };
        tx.state.receipt_count += 1;
    }
};
