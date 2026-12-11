//! Optional persistent-origin storage with content-free refusal reporting.
const std = @import("std");

pub const NativeError = error{
    SecurityError,
    NotAllowedError,
    InvalidStateError,
    QuotaExceededError,
    NotSupportedError,
    UnknownError,
};

pub const Manager = struct {
    context: ?*anyopaque,
    persist: *const fn (?*anyopaque, std.Io) (std.Io.Cancelable || NativeError)!bool,
};

pub const Observer = struct {
    context: ?*anyopaque,
    refused: *const fn (?*anyopaque, NativeError) void,
};

pub fn persist(io: std.Io, manager: ?Manager, observer: ?Observer) std.Io.Cancelable!bool {
    const storage = manager orelse return false;
    return storage.persist(storage.context, io) catch |failure| {
        if (failure == error.Canceled) return error.Canceled;
        const reason: NativeError = @errorCast(failure);
        if (observer) |log| log.refused(log.context, reason);
        return false;
    };
}
