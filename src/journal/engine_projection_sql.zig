//! Adapters for committed reads and writes over the pinned journal schema.
const std = @import("std");
const database = @import("../database.zig");
const upstream = @import("../journal_upstream_store.zig");
const projection = @import("engine_projection.zig");
const model = @import("model.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Error = model.JournalError;

/// The supplied engine writer is used only through its committed read methods.
/// Rewindable stores require the versioned generation migration.
pub const Reader = struct {
    engine: upstream.Store,
    generation_mode: enum { versioned, legacy_unrewindable } = .versioned,

    pub fn service(reader: *const Reader) projection.Source {
        return .{
            .context = reader,
            .generations = switch (reader.generation_mode) {
                .versioned => .{ .versioned = generation },
                .legacy_unrewindable => .unrewindable,
            },
            .entries = entries,
            .max_entry_bytes = reader.engine.max_entry_bytes,
        };
    }

    fn generation(context: ?*const anyopaque, io: Io, run: []const u8) Error!projection.Generation {
        const reader: *const Reader = @ptrCast(@alignCast(context orelse return error.ReadFailed));
        try io.checkCancel();
        const statement = switch (reader.engine.writer.client.dialect) {
            .sqlite => "SELECT generation, after_seq FROM flows_journal_generations WHERE run_id = ?1",
            .postgres => "SELECT generation, after_seq FROM flows_journal_generations WHERE run_id = $1",
        };
        var result: GenerationRow = .{};
        reader.engine.writer.query(statement, &.{.{ .text = run }}, .{ .context = &result, .row = GenerationRow.read }) catch |err| switch (err) {
            error.Canceled, error.OutOfMemory => |host| return host,
            error.InvalidStatement, error.Schema => return error.DecodeFailed,
            else => return error.ReadFailed,
        };
        return result.found orelse .{};
    }

    fn entries(
        context: ?*const anyopaque,
        allocator: Allocator,
        io: Io,
        request: model.EntriesOptions,
        detail: *model.ErrorDetail,
    ) Error!model.EntriesPage {
        const reader: *const Reader = @ptrCast(@alignCast(context orelse return error.ReadFailed));
        try io.checkCancel();
        return reader.engine.entries(allocator, request, detail);
    }
};

const GenerationRow = struct {
    found: ?projection.Generation = null,

    fn read(context: ?*anyopaque, fields: []const database.Field) database.DatabaseError!void {
        const row: *GenerationRow = @ptrCast(@alignCast(context orelse return error.InvalidStatement));
        if (fields.len != 2 or row.found != null or fields[0].value != .integer or fields[1].value != .integer)
            return error.InvalidStatement;
        const generation = fields[0].value.integer;
        if (generation <= 0 or generation > std.math.maxInt(u53)) return error.InvalidStatement;
        const result: projection.Generation = .{ .value = @intCast(generation), .after_seq = fields[1].value.integer };
        result.validate() catch return error.InvalidStatement;
        row.found = result;
    }
};

pub const Destination = struct {
    control: upstream.Store,
    services: upstream.AppendServices,

    pub fn service(destination: *const Destination) projection.Destination {
        return .{ .context = destination, .append = write };
    }

    fn write(
        context: ?*const anyopaque,
        allocator: Allocator,
        io: Io,
        input: model.Input,
    ) Error!model.DurableReceipt {
        const destination: *const Destination = @ptrCast(@alignCast(context orelse return error.SinkFailed));
        try io.checkCancel();
        return destination.control.append(allocator, input, .unfenced, destination.services);
    }
};
