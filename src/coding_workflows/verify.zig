//! Retained commits and check receipts from `.smithers/flows/coding/verify-schema.ts`.
const std = @import("std");
const canonical = @import("../canonical.zig");
const crypto = @import("../crypto.zig");
const model = @import("model.zig");
const Allocator = std.mem.Allocator;
const eql = model.eql;

pub const Error = Allocator.Error || std.Io.Cancelable || canonical.CanonicalError || crypto.DigestError || error{ InvalidReceipt, InvalidSchema };
pub const max_checks = 64;

pub const VerifyInput = struct { source: model.StackBase, checks: []const model.Check, writes: []const []const u8 };
pub const VerifyResult = struct {
    status: enum { passed, failed },
    failed: []const []const u8,
    receipts: []const model.Receipt,

    /// The caller owns the encoded durable `VerifyResult` payload.
    pub fn encode(result: VerifyResult, allocator: Allocator) Error![]u8 {
        if (!result.valid()) return error.InvalidReceipt;
        return std.json.Stringify.valueAlloc(allocator, result, json_options);
    }

    /// The caller deinitializes the parsed result. No fields borrow the input.
    pub fn decode(allocator: Allocator, bytes: []const u8) Error!std.json.Parsed(VerifyResult) {
        var scratch = std.heap.ArenaAllocator.init(allocator);
        defer scratch.deinit();
        const json = std.json.parseFromSliceLeaky(std.json.Value, scratch.allocator(), bytes, .{}) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidReceipt,
        };
        if (!wireShape(VerifyResult, json)) return error.InvalidReceipt;
        var parsed = std.json.parseFromValue(VerifyResult, allocator, json, .{ .ignore_unknown_fields = true }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidReceipt,
        };
        errdefer parsed.deinit();
        if (!parsed.value.valid()) return error.InvalidReceipt;
        return parsed;
    }

    fn valid(result: VerifyResult) bool {
        for (result.failed) |id| if (!std.unicode.utf8ValidateSlice(id)) return false;
        for (result.receipts) |receipt| if (!receipt.valid()) return false;
        return true;
    }
};

// Effect Struct checks token kinds before conversion. Zig's JSON decoder also
// accepts enum ordinals, numeric strings, byte arrays and explicit nulls.
fn wireShape(comptime T: type, value: std.json.Value) bool {
    if (T == []const u8) return value == .string;
    return switch (@typeInfo(T)) {
        .int => switch (value) {
            .integer => |integer| integer >= -9007199254740991 and integer <= 9007199254740991,
            .float => |float| @floor(float) == float and @abs(float) <= 9007199254740991,
            else => false,
        },
        .@"enum" => value == .string and std.meta.stringToEnum(T, value.string) != null,
        .optional => |optional| wireShape(optional.child, value),
        .pointer => |pointer| matchArray(pointer.child, value),
        .@"struct" => |info| blk: {
            if (value != .object) break :blk false;
            inline for (info.field_names, info.field_types, info.field_attrs) |name, Field, attrs| {
                if (value.object.get(name)) |field| {
                    if (!wireShape(Field, field)) break :blk false;
                } else if (attrs.defaultValue(Field) == null) break :blk false;
            }
            break :blk true;
        },
        else => @compileError("Unexpected coding receipt field type " ++ @typeName(T)),
    };
}

fn matchArray(comptime Item: type, value: std.json.Value) bool {
    if (value != .array) return false;
    for (value.array.items) |item| if (!wireShape(Item, item)) return false;
    return true;
}

pub const VerifyOutcome = union(enum) { result: VerifyResult, refused: model.CodingError };
pub const Report = struct {
    arena: std.heap.ArenaAllocator,
    outcome: VerifyOutcome,

    pub fn deinit(report: *Report) void {
        report.arena.deinit();
        report.* = undefined;
    }
};

pub const VerifyEvidence = struct {
    context: ?*anyopaque = null,
    /// Returns a pre-recorded lookup for this ref. Nested data live in the call arena.
    source: ?*const fn (?*anyopaque, Allocator, std.Io, model.StackBase) ReadError!Source = null,
    /// Returns the ordered, already-recorded check receipts. Nested data live in the call arena.
    checks: *const fn (?*anyopaque, Allocator, std.Io, VerifyInput, model.Implementation) ReadError![]const model.Receipt,

    pub const Source = union(enum) { resolved: model.Revision, unresolved, missing, changed };
    pub const ReadError = Allocator.Error || std.Io.Cancelable || error{ EvidenceUnavailable, InvalidReceipt };
};

/// The source and every nested field in the result outlive the reader's call.
pub fn verify(allocator: Allocator, io: std.Io, digest: crypto.Digest, reader: VerifyEvidence, input: VerifyInput) Error!Report {
    try io.checkCancel();
    var owner = std.heap.ArenaAllocator.init(allocator);
    errdefer owner.deinit();
    const outcome = try readVerification(owner.allocator(), io, digest, reader, input);
    return .{ .arena = owner, .outcome = outcome };
}

fn readVerification(allocator: Allocator, io: std.Io, digest: crypto.Digest, reader: VerifyEvidence, input: VerifyInput) Error!VerifyOutcome {
    if (!input.source.valid() or input.checks.len > max_checks or !model.texts(input.writes)) return error.InvalidSchema;
    for (input.checks) |check| if (!check.valid()) return error.InvalidSchema;
    if (verifyChecksRefusal(input.checks)) |fault| return .{ .refused = fault };
    const source = reader.source orelse return .{ .refused = .{
        .code = .source_refused,
        .message = "This workspace's native helper cannot import a stack commit (source_refused: verify_import_unavailable)",
    } };
    const observed = source(reader.context, allocator, io, input.source) catch |err| switch (err) {
        error.OutOfMemory, error.Canceled => |failure| return failure,
        error.EvidenceUnavailable, error.InvalidReceipt => return sourceFailure(.source_unavailable, @errorName(err), allocator),
    };
    const head = switch (observed) {
        .resolved => |revision| if (revision.valid() and eql(revision.commitId, input.source.commitId)) revision else return unresolved(),
        .unresolved => return unresolved(),
        .missing => return sourceFailure(.source_missing, "source_missing", allocator),
        .changed => return sourceFailure(.source_changed, "source_changed", allocator),
    };
    const atoms = [_]model.Revision{head};
    const implementation = verifyImplementation(&atoms, input.writes);
    try io.checkCancel();
    const receipts = if (input.checks.len == 0) &.{} else reader.checks(reader.context, allocator, io, input, implementation) catch |err| switch (err) {
        error.OutOfMemory, error.Canceled => |failure| return failure,
        error.EvidenceUnavailable => return .{ .refused = .{ .code = .unavailable, .message = "Verification check receipts could not be read" } },
        error.InvalidReceipt => return invalidReceipt(),
    };
    for (receipts) |receipt| if (!receipt.valid()) return invalidReceipt();
    return verifySummary(allocator, digest, input.checks, implementation, receipts);
}

fn sourceFailure(code: model.CodingError.Code, message: []const u8, allocator: Allocator) Error!VerifyOutcome {
    return .{ .refused = try .format(allocator, code, "The stack commit could not be imported: {s}", .{message}) };
}

fn unresolved() VerifyOutcome {
    return .{ .refused = .{
        .code = .source_refused,
        .message = "The stack commit was not imported as a resolved commit (source_refused: verify_import_unresolved)",
    } };
}

fn invalidReceipt() VerifyOutcome {
    return .{ .refused = .{ .code = .invalid_receipt, .message = "Verification check receipt could not be decoded" } };
}

pub fn verifyImplementation(head: *const [1]model.Revision, writes: []const []const u8) model.Implementation {
    return .{
        .change = "mythical-candidate",
        .parent = head[0],
        .atoms = head,
        .head = head[0],
        .reads = &.{},
        .writes = writes,
    };
}

pub fn verifyChecksRefusal(checks: []const model.Check) ?model.CodingError {
    for (checks, 0..) |check, index| {
        for (checks[0..index]) |prior| {
            if (eql(check.id, prior.id)) return .{ .code = .invalid_request, .message = "Verification checks repeat an id" };
        }
    }
    return null;
}

pub const json_options: std.json.Stringify.Options = .{ .emit_null_optional_fields = false };

/// This allocation owns all temporary JSON tokens. The caller owns the final bytes.
pub fn canonicalBytes(allocator: Allocator, value: anytype) Error![]u8 {
    var scratch = std.heap.ArenaAllocator.init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const encoded = try std.json.Stringify.valueAlloc(arena, value, json_options);
    const json = std.json.parseFromSliceLeaky(std.json.Value, arena, encoded, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidSchema,
    };
    return canonical.serialize(allocator, json);
}

pub fn checkInputDigest(allocator: Allocator, digest: crypto.Digest, implementation: model.Implementation, check: model.Check) Error![71]u8 {
    const bytes = try canonicalBytes(allocator, .{ .version = 1, .implementation = implementation, .check = check });
    defer allocator.free(bytes);
    return "sha256:".* ++ try digest.digest(bytes);
}

pub fn receiptMatches(allocator: Allocator, digest: crypto.Digest, implementation: model.Implementation, check: model.Check, receipt: model.Receipt) Error!bool {
    if (!receiptIdentity(implementation, check, receipt)) return false;
    const input = try checkInputDigest(allocator, digest, implementation, check);
    return eql(receipt.inputDigest, &input);
}

fn receiptIdentity(implementation: model.Implementation, check: model.Check, receipt: model.Receipt) bool {
    return eql(receipt.change, implementation.change) and eql(receipt.checkId, check.id) and eql(receipt.target, check.target) and
        receipt.tier == check.tier and eql(receipt.commitId, implementation.head.commitId) and eql(receipt.treeId, implementation.head.treeId);
}

/// Failure IDs use authored order. Receipts keep their original order and borrow input.
/// Use an arena for the failure IDs and any typed refusal message.
pub fn verifySummary(allocator: Allocator, digest: crypto.Digest, checks: []const model.Check, implementation: model.Implementation, receipts: []const model.Receipt) Error!VerifyOutcome {
    var failures = std.ArrayList([]const u8).empty;
    defer failures.deinit(allocator);
    for (checks) |check| {
        var first = true;
        var passed = false;
        var input: ?[71]u8 = null;
        for (receipts) |receipt| {
            if (!receiptIdentity(implementation, check, receipt)) continue;
            if (input == null) input = try checkInputDigest(allocator, digest, implementation, check);
            if (!eql(receipt.inputDigest, &input.?)) continue;
            if (first) {
                if (try receipt.outage(allocator)) |fault| return .{ .refused = fault };
                first = false;
            }
            if (receipt.status == .passed and receipt.findings.len == 0) {
                passed = true;
                break;
            }
        }
        if (check.required and !passed) try failures.append(allocator, check.id);
    }
    return .{ .result = .{
        .status = if (failures.items.len == 0) .passed else .failed,
        .failed = try failures.toOwnedSlice(allocator),
        .receipts = receipts,
    } };
}
