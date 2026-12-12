//! Namespace identity and durable SQL memory notes.
pub const namespace = @import("memory/namespace.zig");
pub const schema = @import("memory/schema.zig");
pub const migrations = @import("memory/migrations.zig");
pub const facts = @import("memory/facts.zig");
pub const fts = @import("memory/fts.zig");
pub const threads = @import("memory/threads.zig");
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

test {
    _ = namespace;
    _ = notes;
    _ = schema;
}
