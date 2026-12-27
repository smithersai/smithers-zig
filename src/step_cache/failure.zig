//! The pinned CacheStoreError vocabulary: a stable code and a public message.
const std = @import("std");
const model = @import("model.zig");

const Writer = std.Io.Writer;

/// Why a store refused. Text is borrowed until the reporter returns. No
/// variant carries a payload, a header or a URL, which may hold a credential.
pub const Failure = union(enum) {
    key_digest,
    provenance: Provenance,
    bound: Bound,
    entry,
    value: struct { field: Field, complaint: []const u8 },
    configuration: Setting,
    repeated_candidate,
    stored_row,
    stored_value: struct { field: StoredField, fault: StoredFault },
    /// Raised only by the native snapshot store, which has no upstream form.
    snapshot,
    constraint,
    persistence,
    provenance_vanished,
    entry_vanished,
    transport: struct { operation: Operation, reason: ?Reason = null },
    body: struct { reason: ?Reason = null },
    status: struct { operation: Operation, status: u16 },
    oversized: struct { received: u64, bound: u64 },
    deadline,
    wire_entry,
    wire_key: struct { requested: []const u8, received: []const u8 },
    unavailable: Method,

    pub const Provenance = enum { recorded_by, eviction_fence, rebuild_candidate };
    pub const Bound = enum { max_age_ms, older_than_ms };
    pub const Field = enum { result, meta, entry };
    pub const StoredField = enum { result_json, meta_json };
    pub const StoredFault = union(enum) { oversized, malformed, refused: []const u8 };
    pub const Setting = enum { options, endpoint, protocol, authority, request_timeout, max_response_bytes };
    pub const Operation = enum { get, put, evict };
    pub const Method = enum { get, put, evict, sweep_expired };

    /// The HTTP client's reason tag and a stable code, each when known.
    pub const Reason = struct {
        tag: ?enum { TransportError, DecodeError, EmptyBodyError } = null,
        code: ?[]const u8 = null,
    };

    pub fn code(failure: Failure) model.CacheStoreErrorCode {
        return switch (failure) {
            .key_digest, .provenance, .bound, .entry, .value, .configuration, .repeated_candidate => .invalid_cache,
            .stored_row, .stored_value, .snapshot, .wire_entry, .wire_key => .decode_failed,
            .constraint => .constraint,
            .persistence, .transport, .body, .status, .oversized, .deadline => .persistence_failed,
            .provenance_vanished, .entry_vanished, .unavailable => .unknown,
        };
    }

    pub fn toError(failure: Failure) model.CacheStoreError {
        return switch (failure.code()) {
            .invalid_cache => error.InvalidCache,
            .constraint => error.Constraint,
            .decode_failed => error.DecodeFailed,
            .persistence_failed => error.PersistenceFailed,
            .unknown => error.Unknown,
        };
    }

    /// Writes the public message, so `{f}` prints it.
    pub fn format(failure: Failure, writer: *Writer) Writer.Error!void {
        switch (failure) {
            .key_digest => try writer.writeAll("keyDigest violates the cache-key contract"),
            .provenance => |selector| try writer.print("{s} violates the provenance contract", .{switch (selector) {
                .recorded_by => "recordedBy",
                .eviction_fence => "eviction fence",
                .rebuild_candidate => "rebuild candidate",
            }}),
            .bound => |bound| try writer.print("{s} must be a non-negative safe integer", .{switch (bound) {
                .max_age_ms => "maxAgeMs",
                .older_than_ms => "olderThanMs",
            }}),
            .entry => try writer.writeAll("cache entry violates the persistence contract"),
            .value => |refusal| try writer.print("{s} {s}", .{
                switch (refusal.field) {
                    .result => "result",
                    .meta => "meta",
                    .entry => "cache entry",
                },
                refusal.complaint,
            }),
            .configuration => |setting| try writer.print("remote cache {s} is invalid", .{switch (setting) {
                .options => "options",
                .endpoint => "endpoint",
                .protocol => "endpoint protocol",
                .authority => "endpoint authority",
                .request_timeout => "requestTimeout",
                .max_response_bytes => "maxResponseBytes",
            }}),
            .repeated_candidate => try writer.writeAll("rebuild candidates name one key twice"),
            .stored_row => try writer.writeAll("could not decode flows_step_cache row"),
            .stored_value => |stored| switch (stored.fault) {
                .oversized => try writer.print("{t} exceeds the {d}-byte limit", .{ stored.field, model.maximum_json_bytes }),
                .malformed => try writer.print("could not decode {t}", .{stored.field}),
                .refused => |complaint| try writer.print("{t} {s}", .{ stored.field, complaint }),
            },
            .snapshot => try writer.writeAll("could not decode the step cache snapshot"),
            .constraint, .persistence => try writer.writeAll("cache persistence failed"),
            .provenance_vanished => try writer.writeAll("cache provenance disappeared during put"),
            .entry_vanished => try writer.writeAll("cache entry disappeared during put"),
            .transport => |refusal| {
                try writer.print("the remote cache tier refused {s}", .{noun(refusal.operation)});
                try writeReason(writer, refusal.reason);
            },
            .body => |refusal| {
                try writer.writeAll("the remote cache tier refused a lookup body");
                try writeReason(writer, refusal.reason);
            },
            .status => |answer| try writer.print("the remote cache tier answered {s} with HTTP {d}", .{ noun(answer.operation), answer.status }),
            .oversized => |size| try writer.print("the remote cache tier returned {d} bytes, past the {d}-byte bound", .{ size.received, size.bound }),
            .deadline => try writer.writeAll("the remote cache tier did not finish within its configured deadline"),
            .wire_entry => try writer.writeAll("the remote cache tier returned an entry that is not a bounded CacheEntry"),
            .wire_key => |keys| try writer.print("the remote cache tier answered {s} with an entry for {s}", .{ keys.requested, keys.received }),
            .unavailable => |method| try writer.print("{s} is unavailable", .{switch (method) {
                .get => "get",
                .put => "put",
                .evict => "evict",
                .sweep_expired => "sweepExpired",
            }}),
        }
    }

    fn noun(operation: Operation) []const u8 {
        return switch (operation) {
            .get => "a lookup",
            .put => "a publication",
            .evict => "an eviction",
        };
    }

    fn writeReason(writer: *Writer, reason: ?Reason) Writer.Error!void {
        const known = reason orelse return;
        if (known.tag) |tag| {
            try writer.print(" ({t}", .{tag});
            if (known.code) |text| try writer.print(" {s}", .{text});
            try writer.writeByte(')');
        } else if (known.code) |text| try writer.print(" ({s})", .{text});
    }
};

/// Receives each refusal a store raises, before the operation returns the
/// matching error. Cancellation, exhausted memory and a refusal raised by a
/// host callback pass through unreported.
pub const Reporter = struct {
    context: ?*anyopaque,
    failed: *const fn (?*anyopaque, Failure) void,

    pub fn refuse(reporter: ?Reporter, failure: Failure) model.CacheStoreError {
        if (reporter) |sink| sink.failed(sink.context, failure);
        return failure.toError();
    }
};
