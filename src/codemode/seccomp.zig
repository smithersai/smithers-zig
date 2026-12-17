//! Linux guest syscall allowlist. Bubblewrap installs it immediately before exec.
const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;

const Instruction = extern struct { code: u16, yes: u8 = 0, no: u8 = 0, value: u32 };

const load = linux.BPF.LD | linux.BPF.W | linux.BPF.ABS;
const equal = linux.BPF.JMP | linux.BPF.JEQ | linux.BPF.K;
const ret = linux.BPF.RET | linux.BPF.K;
const deny: u32 = linux.SECCOMP.RET.ERRNO | @as(u32, @backingInt(linux.E.NOSYS));

const allowed = [_][]const u8{
    "arch_prctl",  "brk",             "clock_getres",    "clock_gettime", "clock_nanosleep", "close",  "dup",          "dup2",           "dup3",
    "execve",      "exit",            "exit_group",      "fcntl",         "fstat",           "futex",  "getpid",       "getrandom",      "gettid",
    "lseek",       "madvise",         "mmap",            "mprotect",      "mremap",          "munmap", "nanosleep",    "newfstatat",     "poll",
    "ppoll",       "prlimit64",       "read",            "readv",         "restart_syscall", "rseq",   "rt_sigaction", "rt_sigprocmask", "rt_sigreturn",
    "sched_yield", "set_robust_list", "set_tid_address", "sigaltstack",   "wait4",           "waitid", "write",        "writev",
};

const filter = makeFilter(&allowed);
const version_allowed = allowed ++ [_][]const u8{
    "access", "faccessat", "faccessat2", "getegid",    "geteuid", "getgid", "getuid",
    "getcwd", "openat",    "readlink",   "readlinkat", "statx",   "uname",
};
const version_filter = makeFilter(&version_allowed);

fn makeFilter(comptime syscalls: []const []const u8) [5 + 2 * syscalls.len]Instruction {
    @setEvalBranchQuota(10_000);
    var code: [5 + 2 * syscalls.len]Instruction = undefined;
    code[0] = .{ .code = load, .value = @offsetOf(linux.SECCOMP.data, "arch") };
    // Linux audit architecture combines ELF e_machine with the 64-bit and little-endian flags.
    const machine: std.elf.EM = switch (builtin.cpu.arch) {
        .x86_64 => .X86_64,
        .aarch64 => .AARCH64,
        else => .NONE,
    };
    code[1] = .{ .code = equal, .yes = 1, .value = 0xc0000000 | @as(u32, @backingInt(machine)) };
    code[2] = .{ .code = ret, .value = linux.SECCOMP.RET.KILL_PROCESS };
    code[3] = .{ .code = load, .value = @offsetOf(linux.SECCOMP.data, "nr") };
    inline for (syscalls, 0..) |syscall, i| {
        const number: u32 = if (@hasField(linux.SYS, syscall)) @backingInt(@field(linux.SYS, syscall)) else 0xffffffff;
        code[4 + 2 * i] = .{ .code = equal, .no = 1, .value = number };
        code[5 + 2 * i] = .{ .code = ret, .value = linux.SECCOMP.RET.ALLOW };
    }
    code[code.len - 1] = .{ .code = ret, .value = deny };
    return code;
}

pub fn bytes() []const u8 {
    if (builtin.os.tag != .linux) return &.{};
    return std.mem.sliceAsBytes(&filter);
}

/// Version probes can read their injected runtime files inside the mount
/// namespace. Process creation and sockets remain outside the allowlist.
pub fn versionBytes() []const u8 {
    if (builtin.os.tag != .linux) return &.{};
    return std.mem.sliceAsBytes(&version_filter);
}

test "native filter has an architecture gate and default denial" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    try std.testing.expectEqual(@as(usize, 8), @sizeOf(Instruction));
    try std.testing.expectEqual(@as(u32, linux.SECCOMP.RET.KILL_PROCESS), filter[2].value);
    try std.testing.expectEqual(@as(u16, ret), filter[filter.len - 1].code);
    try std.testing.expectEqual(deny, filter[filter.len - 1].value);
}
