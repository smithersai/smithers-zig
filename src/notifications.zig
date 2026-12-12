//! The journal-backed notification queue and its public service contract.
const model = @import("notifications/model.zig");
const wire = @import("notifications/wire.zig");
const store = @import("notifications/store.zig");

pub const NotificationQueue = model.NotificationQueue;
pub const Notification = model.Notification;
pub const NotificationError = model.NotificationError;
pub const NotificationErrorCode = model.NotificationErrorCode;
pub const Error = model.Error;
pub const errorCode = model.errorCode;
pub const Kind = model.Kind;
pub const Delivery = model.Delivery;
pub const Provenance = model.Provenance;
pub const Attribution = model.Attribution;
pub const AdmissionDecision = model.AdmissionDecision;
pub const AdmissionReceipt = model.AdmissionReceipt;
pub const DrainInput = model.DrainInput;
pub const DrainReceipt = model.DrainReceipt;
pub const PendingReceipt = model.PendingReceipt;
pub const Diagnostic = model.Diagnostic;
pub const default_capacity = model.default_capacity;
pub const inbox = @import("notifications/inbox.zig");
pub const fold_cache = @import("notifications/fold_cache.zig");
pub const alert_policy = @import("notifications/alert_policy.zig");
pub const alert_probe = @import("notifications/alert_probe.zig");
pub const alert_runtime = @import("notifications/alert_runtime.zig");
pub const alert_sink = @import("notifications/alert_sink.zig");
pub const channel_http = @import("notifications/channel_http.zig");
pub const channels = @import("notifications/channels.zig");
pub const alert_channels = @import("notifications/alert_channels.zig");
pub const alert_webhook = @import("notifications/alert_webhook.zig");
pub const SteerPayload = @import("notifications/steer_payload.zig").SteerPayload;
pub const Thinking = @import("notifications/steer_payload.zig").Thinking;

pub const DurableQueue = @import("notifications/durable.zig").DurableQueue;
pub const SqliteJournalStore = @import("notifications/sqlite.zig").SqliteJournalStore;
pub const PostgresJournalStore = @import("notifications/postgres.zig").PostgresJournalStore;
pub const Store = store.Store;
pub const Session = store.Session;

pub const admitted_event_type = wire.admitted_type;
pub const promoted_event_type = wire.promoted_type;

pub const testing = @import("notifications/sqlite_conformance.zig");
pub const postgres_testing = @import("notifications/postgres_conformance.zig");

test {
    _ = inbox;
    _ = fold_cache;
    _ = alert_policy;
    _ = alert_probe;
    _ = alert_runtime;
    _ = @import("notifications/channels_conformance.zig");
    _ = @import("notifications/conformance.zig");
}
