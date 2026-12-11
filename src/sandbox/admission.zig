//! Validate provider-neutral configuration before any workspace is acquired.
const std = @import("std");

pub const ProviderError = std.mem.Allocator.Error || std.Io.Cancelable || error{
    Aborted,
    Timeout,
    Unavailable,
    NotFound,
    SpawnError,
    Unknown,
};

pub const ProviderErrorCode = enum {
    aborted,
    timeout,
    unavailable,
    not_found,
    spawn_error,
    unknown,

    pub const tag = "@smthrs/sandbox/RemoteChildProcessSpawner/ProviderError";

    pub fn of(err: ProviderError) ?ProviderErrorCode {
        return switch (err) {
            error.Aborted => .aborted,
            error.Timeout => .timeout,
            error.Unavailable => .unavailable,
            error.NotFound => .not_found,
            error.SpawnError => .spawn_error,
            error.Unknown => .unknown,
            error.OutOfMemory, error.Canceled => null,
        };
    }
};

pub const AdmissionError = error{
    InvalidNetworkPolicy,
    UnsupportedNetworkPolicy,
    InvalidResourceLimits,
    UnsupportedResourceLimits,
    InvalidWorkspacePrefix,
    InvalidWorkspaceRoot,
    InvalidBaseRevision,
};

pub const NetworkPolicy = union(enum) {
    none,
    open,
    /// Entries are exact DNS names or wildcard subdomains. An empty list is an explicit deny policy.
    allow: []const []const u8,
};

pub const ResourceLimits = struct {
    cpus: ?f64 = null,
    memory_mib: ?f64 = null,
    /// Maximum lifetime measured from creation. Idle timeout is a separate provider feature.
    timeout_secs: ?f64 = null,
};

pub const ProviderCapabilities = struct {
    network_none: bool = false,
    network_allowlist: bool = false,
    cpus: enum { unsupported, whole, fractional } = .unsupported,
    memory: bool = false,
    lifetime: bool = false,

    /// Validate syntax before enforceability so bad values have a stable diagnostic.
    pub fn admit(driver: ProviderCapabilities, network: ?NetworkPolicy, limits: ResourceLimits) AdmissionError!void {
        if (network) |policy| try validateNetworkPolicy(policy);
        try validateResourceLimits(limits);
        if (network) |policy| switch (policy) {
            .open => {},
            .none => if (!driver.network_none) return error.UnsupportedNetworkPolicy,
            .allow => if (!driver.network_allowlist) return error.UnsupportedNetworkPolicy,
        };
        if (limits.cpus) |count| switch (driver.cpus) {
            .unsupported => return error.UnsupportedResourceLimits,
            .whole => if (@trunc(count) != count) return error.UnsupportedResourceLimits,
            .fractional => {},
        };
        if (limits.memory_mib != null and !driver.memory) return error.UnsupportedResourceLimits;
        if (limits.timeout_secs != null and !driver.lifetime) return error.UnsupportedResourceLimits;
    }
};

pub fn validateNetworkPolicy(policy: NetworkPolicy) AdmissionError!void {
    if (policy != .allow) return;
    for (policy.allow) |name| {
        if (name.len == 0 or name.len > 253) return error.InvalidNetworkPolicy;
        const host = if (std.mem.startsWith(u8, name, "*.")) name[2..] else name;
        var labels = std.mem.splitScalar(u8, host, '.');
        while (labels.next()) |label| {
            if (label.len == 0 or label.len > 63) return error.InvalidNetworkPolicy;
            if (!std.ascii.isAlphanumeric(label[0]) or !std.ascii.isAlphanumeric(label[label.len - 1])) return error.InvalidNetworkPolicy;
            for (label) |char| {
                if (char != '-' and !std.ascii.isAlphanumeric(char)) return error.InvalidNetworkPolicy;
            }
        }
    }
}

pub fn validateResourceLimits(limits: ResourceLimits) AdmissionError!void {
    try positive(limits.cpus, false);
    try positive(limits.memory_mib, true);
    try positive(limits.timeout_secs, true);
}

fn positive(value: ?f64, whole: bool) AdmissionError!void {
    const number = value orelse return;
    if (!std.math.isFinite(number) or number <= 0 or (whole and @trunc(number) != number)) return error.InvalidResourceLimits;
}

pub const EnvironmentEntry = struct { name: []const u8, value: ?[]const u8 };

pub fn checkEnvironmentNames(entries: []const EnvironmentEntry) ProviderError!void {
    for (entries) |entry| {
        if (entry.value == null) continue;
        const name = entry.name;
        if (name.len == 0 or !identifierStart(name[0])) return error.SpawnError;
        for (name[1..]) |char| if (!identifierStart(char) and !std.ascii.isDigit(char)) return error.SpawnError;
    }
}

fn identifierStart(char: u8) bool {
    return char == '_' or std.ascii.isAlphabetic(char);
}
