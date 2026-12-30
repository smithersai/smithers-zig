//! Native typed collections and in-process queries following Effect TanStack DB.
const store = @import("effect_tanstack_db/collection.zig");
const schema = @import("effect_tanstack_db/schema.zig");

pub const Collection = store.Collection;
pub const Codec = schema.Codec;
pub const JsonCodec = schema.JsonCodec;
pub const Key = schema.Key;
pub const Storage = store.Storage;
pub const StoredChange = store.StoredChange;
pub const Definition = store.Definition;
pub const Mutation = store.Mutation;
pub const Operation = store.Operation;
pub const View = store.View;
pub const Transaction = store.Transaction;
pub const Settlement = store.Settlement;
pub const SourceSettlement = store.SourceSettlement;
pub const TransactionFailed = store.TransactionFailed;
pub const MutationRefused = store.MutationRefused;
pub const LoadFailed = store.LoadFailed;
pub const Limits = store.Limits;
pub const sqlite = @import("effect_tanstack_db/sqlite.zig");
pub const sqlite_testing = @import("effect_tanstack_db/sqlite_conformance.zig");
pub const query = @import("effect_tanstack_db/query.zig");
const live = @import("effect_tanstack_db/live_query.zig");
const lookup = @import("effect_tanstack_db/lookup.zig");
pub const Lookup = lookup.Lookup;
pub const LeftLookup = lookup.LeftLookup;
pub const LiveQuery = live.LiveQuery;
pub const WindowLoader = live.Loader;
pub const WindowDemand = live.Demand;

test {
    _ = @import("effect_tanstack_db/conformance.zig");
    _ = @import("effect_tanstack_db/lookup_conformance.zig");
    _ = query;
    _ = @import("effect_tanstack_db/sqlite_wire.zig");
}
