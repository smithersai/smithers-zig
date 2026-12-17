//! Narrow dynamically loaded libpq bindings. The caller selects trusted code.
const std = @import("std");
const builtin = @import("builtin");
const database = @import("../database.zig");

pub const Handle = opaque {};
pub const Result = opaque {};
pub const Cancel = opaque {};
const CString = [*:0]const u8;

pub const Poll = enum(c_int) { failed = 0, reading = 1, writing = 2, ok = 3, active = 4, _ };
pub const Transaction = enum(c_int) { idle = 0, active = 1, open = 2, aborted = 3, unknown = 4, _ };
pub const Status = enum(c_int) {
    empty = 0,
    command = 1,
    tuples = 2,
    bad_response = 5,
    nonfatal = 6,
    fatal = 7,
    single = 9,
    _,
};

pub const Api = struct {
    PQlibVersion: *const fn () callconv(.c) c_int,
    PQconnectStart: *const fn (CString) callconv(.c) ?*Handle,
    PQconnectStartParams: *const fn ([*:null]const ?CString, [*:null]const ?CString, c_int) callconv(.c) ?*Handle,
    PQconnectPoll: *const fn (*Handle) callconv(.c) Poll,
    PQfinish: *const fn (*Handle) callconv(.c) void,
    PQsocket: *const fn (*const Handle) callconv(.c) c_int,
    PQstatus: *const fn (*const Handle) callconv(.c) c_int,
    PQtransactionStatus: *const fn (*const Handle) callconv(.c) Transaction,
    PQsetnonblocking: *const fn (*Handle, c_int) callconv(.c) c_int,
    PQsetNoticeReceiver: *const fn (*Handle, ?Notice, ?*anyopaque) callconv(.c) ?Notice,
    PQsendQueryParams: *const fn (*Handle, CString, c_int, [*]const u32, [*]const ?[*]const u8, [*]const c_int, [*]const c_int, c_int) callconv(.c) c_int,
    PQsetSingleRowMode: *const fn (*Handle) callconv(.c) c_int,
    PQflush: *const fn (*Handle) callconv(.c) c_int,
    PQconsumeInput: *const fn (*Handle) callconv(.c) c_int,
    PQisBusy: *const fn (*Handle) callconv(.c) c_int,
    PQgetResult: *const fn (*Handle) callconv(.c) ?*Result,
    PQresultStatus: *const fn (*const Result) callconv(.c) Status,
    PQresultErrorField: *const fn (*const Result, c_int) callconv(.c) ?CString,
    PQcmdStatus: *const fn (*Result) callconv(.c) CString,
    PQcmdTuples: *const fn (*Result) callconv(.c) CString,
    PQnfields: *const fn (*const Result) callconv(.c) c_int,
    PQntuples: *const fn (*const Result) callconv(.c) c_int,
    PQfname: *const fn (*const Result, c_int) callconv(.c) ?CString,
    PQftype: *const fn (*const Result, c_int) callconv(.c) u32,
    PQgetisnull: *const fn (*const Result, c_int, c_int) callconv(.c) c_int,
    PQgetlength: *const fn (*const Result, c_int, c_int) callconv(.c) c_int,
    PQgetvalue: *const fn (*const Result, c_int, c_int) callconv(.c) ?[*]const u8,
    PQclear: *const fn (*Result) callconv(.c) void,
};

const Notice = *const fn (?*anyopaque, *const Result) callconv(.c) void;

pub const CancelApi = struct {
    PQcancelCreate: *const fn (*Handle) callconv(.c) ?*Cancel,
    PQcancelStart: *const fn (*Cancel) callconv(.c) c_int,
    PQcancelPoll: *const fn (*Cancel) callconv(.c) Poll,
    PQcancelSocket: *const fn (*const Cancel) callconv(.c) c_int,
    PQcancelFinish: *const fn (*Cancel) callconv(.c) void,
};

pub const Library = struct {
    dynamic: std.DynLib,
    api: Api,
    cancel: ?CancelApi,

    /// `path` names trusted operator-managed code. Close all clients first.
    pub fn open(path: []const u8) database.DatabaseError!Library {
        if (!builtin.link_libc or !std.fs.path.isAbsolute(path)) return error.UnsupportedBackend;
        var dynamic = std.DynLib.open(path) catch return error.UnsupportedBackend;
        errdefer dynamic.close();
        const api = load(Api, &dynamic) orelse return error.UnsupportedBackend;
        return .{ .dynamic = dynamic, .api = api, .cancel = load(CancelApi, &dynamic) };
    }

    pub fn close(library: *Library) void {
        library.dynamic.close();
        library.* = undefined;
    }
};

fn load(comptime Table: type, dynamic: *std.DynLib) ?Table {
    var api: Table = undefined;
    const info = @typeInfo(Table).@"struct";
    inline for (info.field_names, info.field_types) |name, Pointer| {
        @field(api, name) = dynamic.lookup(Pointer, name) orelse return null;
    }
    return api;
}
