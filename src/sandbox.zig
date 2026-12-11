//! Provider-neutral admission and identity for Smithers workspace sandboxes.
const admission = @import("sandbox/admission.zig");

pub const NetworkPolicy = admission.NetworkPolicy;
pub const ResourceLimits = admission.ResourceLimits;
pub const ProviderCapabilities = admission.ProviderCapabilities;
pub const ProviderError = admission.ProviderError;
pub const ProviderErrorCode = admission.ProviderErrorCode;
pub const EnvironmentEntry = admission.EnvironmentEntry;
pub const AdmissionError = admission.AdmissionError;
pub const validateNetworkPolicy = admission.validateNetworkPolicy;
pub const validateResourceLimits = admission.validateResourceLimits;
pub const checkEnvironmentNames = admission.checkEnvironmentNames;

pub const identity = @import("sandbox/identity.zig");
pub const workspace = @import("sandbox/workspace.zig");
pub const rootedAt = workspace.rootedAt;

test {
    _ = @import("sandbox/conformance.zig");
}
