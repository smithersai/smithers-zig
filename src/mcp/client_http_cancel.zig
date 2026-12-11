//! Session-owned best-effort MCP cancellation over the same guarded egress.
const std = @import("std");
const http = @import("client_http.zig");
const Redacted = @import("../secrets/binding.zig").Redacted;

const Allocator = std.mem.Allocator;
const Io = std.Io;
const max_body = 150;
const max_token = 16 * 1024;
const max_session = 4096;
const max_protocol = 128;

pub const default_capacity = 16;
pub const maximum_capacity = 64;
pub const Terminal = enum { expired, redirected, protocol };

pub const Queue = struct {
    allocator: Allocator,
    io: Io,
    egress: http.Transport,
    endpoint: Redacted,
    authorization: ?http.Token,
    slots: []Item,
    mutex: Io.Mutex = .init,
    changed: Io.Condition = .init,
    task: ?Io.Future(void) = null,
    head: usize = 0,
    count: usize = 0,
    closed: bool = false,
    failure: ?Terminal = null,

    pub fn init(allocator: Allocator, io: Io, egress: http.Transport, endpoint: Redacted, authorization: ?http.Token, capacity: usize) Allocator.Error!*Queue {
        const queue = try allocator.create(Queue);
        errdefer allocator.destroy(queue);
        const slots = try allocator.alloc(Item, capacity);
        errdefer allocator.free(slots);
        queue.* = .{ .allocator = allocator, .io = io, .egress = egress, .endpoint = endpoint, .authorization = authorization, .slots = slots };
        return queue;
    }

    /// Admission neither waits for the worker nor asks for credentials. Any contention is a dropped advisory.
    pub fn offer(queue: *Queue, cancellation: http.Cancellation) bool {
        if (cancellation.body.len == 0 or cancellation.body.len > max_body) return false;
        if (!std.mem.eql(u8, queue.endpoint.reveal(), cancellation.endpoint.reveal())) return false;
        const session = if (cancellation.headers.session) |id| id.reveal() else null;
        if (session) |id| if (id.len > max_session) return false;
        const protocol = cancellation.headers.protocol;
        if (protocol) |version| if (version.len > max_protocol) return false;
        if (!queue.mutex.tryLock()) return false;
        defer queue.mutex.unlock(queue.io);
        if (queue.closed or queue.count == queue.slots.len) return false;
        // Idle sessions need no worker. Concurrent never runs this task on the notifying caller.
        if (queue.task == null) queue.task = queue.io.concurrent(run, .{queue}) catch return false;
        const queued = &queue.slots[(queue.head + queue.count) % queue.slots.len];
        queued.body_len = cancellation.body.len;
        @memcpy(queued.body[0..queued.body_len], cancellation.body);
        queued.session_len = if (session) |id| id.len else null;
        if (session) |id| @memcpy(queued.session[0..id.len], id);
        queued.protocol_len = if (protocol) |version| version.len else null;
        if (protocol) |version| @memcpy(queued.protocol[0..version.len], version);
        queued.deadline = cancellation.deadline;
        queue.count += 1;
        queue.changed.signal(queue.io);
        return true;
    }

    pub fn terminal(queue: *Queue) ?Terminal {
        queue.mutex.lockUncancelable(queue.io);
        defer queue.mutex.unlock(queue.io);
        return queue.failure;
    }

    /// Closes admission from any caller without joining the owning worker.
    pub fn seal(queue: *Queue) void {
        queue.mutex.lockUncancelable(queue.io);
        defer queue.mutex.unlock(queue.io);
        queue.closed = true;
        queue.changed.broadcast(queue.io);
    }

    /// Cancellation stops or joins the outstanding call before freeing its authorization and endpoint lifetimes.
    pub fn stop(queue: *Queue) void {
        queue.seal();
        if (queue.task) |*task| task.cancel(queue.io);
        queue.clear();
    }

    pub fn destroy(queue: *Queue) void {
        queue.stop();
        const allocator = queue.allocator;
        allocator.free(queue.slots);
        allocator.destroy(queue);
    }

    fn clear(queue: *Queue) void {
        queue.mutex.lockUncancelable(queue.io);
        defer queue.mutex.unlock(queue.io);
        for (0..queue.count) |offset| queue.slots[(queue.head + offset) % queue.slots.len].wipe();
        queue.count = 0;
    }

    fn run(queue: *Queue) void {
        while (true) {
            var record = (queue.take() catch return) orelse return;
            defer record.wipe();
            if (queue.send(&record)) |failure| {
                queue.mutex.lockUncancelable(queue.io);
                queue.failure = failure;
                queue.closed = true;
                queue.mutex.unlock(queue.io);
                queue.clear();
                return;
            }
        }
    }

    fn take(queue: *Queue) Io.Cancelable!?Item {
        try queue.mutex.lock(queue.io);
        defer queue.mutex.unlock(queue.io);
        while (queue.count == 0 and !queue.closed) try queue.changed.wait(queue.io, &queue.mutex);
        if (queue.closed) return null;
        const queued = &queue.slots[queue.head];
        const item = queued.*;
        queued.wipe();
        queue.head = (queue.head + 1) % queue.slots.len;
        queue.count -= 1;
        return item;
    }

    fn send(queue: *Queue, item: *const Item) ?Terminal {
        if (!live(queue.io, item.deadline)) return null;
        var scratch: std.heap.ArenaAllocator = .init(queue.allocator);
        defer scratch.deinit();
        const allocator = scratch.allocator();
        const bearer = if (queue.authorization) |token|
            token.get(token.context, allocator, queue.io, item.deadline) catch return null
        else
            null;
        if (bearer) |credential| if (!visible(credential.reveal())) return null;
        if (!live(queue.io, item.deadline)) return null;
        queue.mutex.lockUncancelable(queue.io);
        const closed = queue.closed;
        queue.mutex.unlock(queue.io);
        if (closed) return null;

        const request: http.Request = .{
            .endpoint = queue.endpoint,
            .method = .post,
            .headers = .{
                .session = if (item.session_len) |len| Redacted.init(item.session[0..len]) else null,
                .protocol = if (item.protocol_len) |len| item.protocol[0..len] else null,
            },
            .bearer = bearer,
            .body = item.body[0..item.body_len],
            .deadline = item.deadline,
        };
        const response = queue.egress.send(queue.egress.context, allocator, queue.io, request) catch return null;
        var complete = false;
        defer if (response.body) |body| {
            const protection = queue.io.swapCancelProtection(.blocked);
            defer _ = queue.io.swapCancelProtection(protection);
            body.finish(body.context, queue.io, complete);
        };
        if (response.status == 404 and request.headers.session != null) return .expired;
        if (response.status == 0 or (response.status >= 300 and response.status < 400)) return .redirected;
        if (response.status != 202) return .protocol;
        if (response.body) |body| {
            var byte: [1]u8 = undefined;
            if (!live(queue.io, item.deadline)) return null;
            if ((body.read(body.context, queue.io, &byte, item.deadline) catch return null) != 0) return .protocol;
        }
        complete = true;
        return null;
    }
};

const Item = struct {
    body: [max_body]u8,
    session: [max_session]u8,
    protocol: [max_protocol]u8,
    body_len: usize,
    session_len: ?usize,
    protocol_len: ?usize,
    deadline: Io.Timeout,

    fn wipe(item: *Item) void {
        std.crypto.secureZero(u8, &item.body);
        std.crypto.secureZero(u8, &item.session);
        std.crypto.secureZero(u8, &item.protocol);
    }
};

fn live(io: Io, deadline: Io.Timeout) bool {
    io.checkCancel() catch return false;
    return deadline == .deadline and deadline.deadline.clock == .awake and deadline.deadline.untilNow(io).raw.nanoseconds < 0;
}

fn visible(token: []const u8) bool {
    if (token.len == 0 or token.len > max_token) return false;
    for (token) |byte| if (byte <= ' ' or byte >= 0x7f) return false;
    return true;
}
