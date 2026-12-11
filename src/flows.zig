//! Native facade for the implemented @smthrs/flows namespaces.
pub const Artifacts = @import("artifacts.zig");
pub const Canonical = @import("canonical.zig");
pub const Capability = @import("capability.zig");
pub const Crypto = @import("crypto.zig");
pub const Database = @import("database.zig");
pub const DurableDeferred = @import("durable_deferred.zig");
pub const Engine = @import("engine.zig");
pub const EngineStore = @import("engine_store.zig");
pub const Flow = @import("flow.zig");
pub const FlowRuntime = @import("flow_runtime.zig");
pub const Jj = @import("jj.zig");
pub const Journal = @import("journal.zig");
pub const Kernel = @import("kernel.zig");
pub const Keys = @import("keys.zig");
pub const Observability = @import("observability.zig");
pub const Plan = @import("plan.zig");
pub const PlanStore = @import("plan_store.zig");
pub const RetryPolicy = @import("retry_policy.zig");
pub const RunStore = @import("run_store.zig");
pub const Runtime = @import("flows/runtime.zig");
pub const Sandbox = @import("sandbox.zig");
pub const StepCache = @import("step_cache.zig");
pub const StepIdentity = @import("step_identity.zig");
pub const Sync = @import("sync.zig");
pub const TimeTravel = @import("time_travel.zig");

pub const namespaces = [_][]const u8{
    "Artifacts",       "Canonical", "Capability",   "Crypto",   "Database",
    "DurableDeferred", "Engine",    "EngineStore",  "Flow",     "FlowRuntime",
    "Jj",              "Journal",   "Kernel",       "Keys",     "Observability",
    "Plan",            "PlanStore", "RetryPolicy",  "RunStore", "Runtime",
    "Sandbox",         "StepCache", "StepIdentity", "Sync",     "TimeTravel",
};

pub const testing = if (@import("builtin").is_test) @import("flows/conformance.zig") else void;

test {
    _ = testing;
}
