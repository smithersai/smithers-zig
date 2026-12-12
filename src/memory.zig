//! Namespace identity and durable SQL memory notes.
const std = @import("std");
const db = @import("database.zig");
const crypto = @import("crypto.zig");
pub const namespace = @import("memory/namespace.zig");
pub const schema = @import("memory/schema.zig");
pub const migrations = @import("memory/migrations.zig");
pub const facts = @import("memory/facts.zig");
pub const fts = @import("memory/fts.zig");
pub const fts_search = @import("memory/fts_search.zig");
pub const threads = @import("memory/threads.zig");
pub const search = @import("memory/search.zig");
pub const recall = @import("memory/recall.zig");
pub const embedding = @import("memory/embedding.zig");
pub const vectors = @import("memory/vectors.zig");
pub const semantic = @import("memory/semantic.zig");
pub const semantic_projection = @import("memory/semantic_projection.zig");
pub const maintenance = @import("memory/maintenance.zig");
pub const snapshot = @import("memory/snapshot.zig");
pub const source = @import("memory/source.zig");
pub const source_memo = @import("memory/source_memo.zig");
pub const opening = @import("memory/opening.zig");
pub const with_memory = @import("memory/with_memory.zig");
pub const flows = @import("memory/flows.zig");
pub const trellis = @import("memory/trellis.zig");
pub const instrument = @import("memory/instrument.zig");
pub const notes = @import("memory/notes.zig");
const model = @import("memory/model.zig");

pub const Namespace = namespace.Namespace;
pub const NamespaceInput = namespace.Input;
pub const TagGroup = namespace.TagGroup;
pub const MemoryError = model.MemoryError;
pub const MemoryErrorCode = model.ErrorCode;
pub const Error = model.Error;
pub const Note = model.Note;
pub const NoteStatus = model.NoteStatus;
pub const StatusFilter = model.StatusFilter;
pub const PutNoteInput = model.PutNoteInput;
pub const GetNoteInput = model.GetNoteInput;
pub const SetNoteStatusInput = model.SetNoteStatusInput;
pub const SupersedeInput = model.SupersedeInput;
pub const ListNotesInput = model.ListNotesInput;
pub const OwnedNote = model.OwnedNote;
pub const OwnedNotes = model.OwnedNotes;
pub const Store = notes.Store;
pub const testing = @import("memory/conformance.zig");

/// Composition over a caller-owned SQL writer and authority.
pub const MemoryStore = struct {
    search_service: search.Store,
    threads: threads.Store,
    vectors_service: vectors.Store,

    pub const Services = struct {
        writer: *db.DurableWriter,
        clock: model.Clock,
        random: crypto.host.SecureRandom,
        authority: namespace.Authority,
        administration: ?model.Administration = null,
        observer: ?instrument.Observer = null,
    };

    /// Use an already migrated catalog.
    pub fn init(services: Services) MemoryStore {
        return .{
            .search_service = .{
                .observer = services.observer,
                .notes = .{ .writer = services.writer, .clock = services.clock, .authority = services.authority, .index = fts.noteIndex(), .observer = services.observer },
                .facts = .{ .writer = services.writer, .clock = services.clock, .authority = services.authority, .administration = services.administration, .observer = services.observer },
            },
            .threads = .{ .writer = services.writer, .clock = services.clock, .random = services.random, .authority = services.authority, .administration = services.administration, .observer = services.observer },
            .vectors_service = .{ .writer = services.writer, .authority = services.authority },
        };
    }

    pub fn open(allocator: std.mem.Allocator, services: Services) @import("migrations.zig").MigrationError!MemoryStore {
        var applied = try migrations.run(allocator, services.writer);
        defer applied.deinit();
        return init(services);
    }

    pub fn keyword(store: *const MemoryStore) recall.Keyword {
        return .{ .reader = store.search_service.service() };
    }

    pub fn enableFts(store: MemoryStore, kind: namespace.Kind) Error!void {
        return instrument.invoke(store.search_service.observer, store.search_service.facts.writer.io, .enableFts, .{}, enableFtsImpl, .{ store, kind });
    }

    fn enableFtsImpl(store: MemoryStore, kind: namespace.Kind) Error!void {
        const facts_service = store.search_service.facts;
        const writer = facts_service.writer;
        try fts.enable(writer, kind, try facts_service.clock.sample(writer.io));
    }

    pub fn fullText(store: *const MemoryStore) recall.FullText {
        return .{ .reader = .{ .context = store, .read = readFullText } };
    }

    pub fn searchFts(store: MemoryStore, allocator: std.mem.Allocator, input: fts_search.Input) Error!fts_search.Output {
        const service: fts_search.Store = .{ .search = store.search_service };
        return service.searchFts(allocator, input);
    }

    pub fn semanticRecall(store: *const MemoryStore, provider: embedding.Service, digest: crypto.Digest) semantic.Service {
        return .{
            .rows = store.search_service.service(),
            .vectors = store.vectors_service.service(),
            .embedding = provider,
            .clock = store.search_service.facts.clock,
            .digest = digest,
        };
    }

    pub fn withSemanticProjection(store: MemoryStore, projector: *semantic_projection.Projector) semantic_projection.Store {
        return .{ .base = store.search_service, .projector = projector };
    }

    pub fn maintenanceService(store: MemoryStore, digest: crypto.Digest) maintenance.Service {
        return .{ .facts = store.search_service.facts, .threads = store.threads, .digest = digest };
    }

    fn readFullText(context: ?*const anyopaque, allocator: std.mem.Allocator, io: std.Io, input: fts_search.Input) Error!fts_search.Output {
        try io.checkCancel();
        const store: *const MemoryStore = @ptrCast(@alignCast(context orelse return error.Store));
        return store.searchFts(allocator, input);
    }
};

test {
    _ = namespace;
    _ = notes;
    _ = schema;
    _ = recall;
    _ = fts_search;
    _ = embedding;
    _ = semantic_projection;
    _ = snapshot;
    _ = source;
    _ = source_memo;
    _ = opening;
    _ = with_memory;
    _ = flows;
    _ = trellis;
    _ = instrument;
    _ = maintenance;
    _ = @import("memory/vector_bytes.zig");
}
