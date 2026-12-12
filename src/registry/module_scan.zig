//! Native static module import inspection. All callbacks operate on source text.
const std = @import("std");
const closure = @import("module_closure.zig");
const lex = @import("module_scan_tokens.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Token = lex.Token;

pub const Error = lex.Error || error{ MissingStaticCompiler, InvalidStaticEvidence };

pub const Types = struct {
    context: ?*anyopaque,
    /// A trusted parser supplies UTF-16 offsets of confirmed TSImportType
    /// nodes. A source the parser cannot prove retains its runtime loads.
    erased_imports: *const fn (?*anyopaque, Allocator, Io, []const u8, []const u8) anyerror![]const u32,
};

pub const Mdx = struct {
    context: ?*anyopaque,
    compile: *const fn (?*anyopaque, Allocator, Io, []const u8, []const u8) anyerror![]const u8,
};

pub const Scanner = struct {
    types: ?Types = null,
    mdx: ?Mdx = null,
    max_tokens: usize = 262_144,
    max_input_bytes: usize = 16 * 1024 * 1024,

    pub fn analyzer(self: *Scanner) closure.Analyzer {
        return .{ .context = self, .inspect = inspect };
    }

    /// Allocations belong to the supplied scratch allocator for this inspection.
    pub fn scan(self: Scanner, allocator: Allocator, io: Io, file: []const u8, source: []const u8, compile: bool) anyerror!closure.Analysis {
        try io.checkCancel();
        if (source.len > self.max_input_bytes) return error.ScannerLimit;
        if (!std.unicode.utf8ValidateSlice(source)) return error.InvalidStaticSource;
        const compiled = if (compile) blk: {
            const mdx = self.mdx orelse return error.MissingStaticCompiler;
            break :blk try mdx.compile(mdx.context, allocator, io, file, source);
        } else null;
        const text = compiled orelse source;
        if (text.len > self.max_input_bytes) return error.ScannerLimit;
        if (compiled != null and !std.unicode.utf8ValidateSlice(text)) return error.InvalidStaticSource;
        const likely = try lex.tokenize(allocator, io, text, .likely, self.max_tokens);
        const alternate = try lex.tokenize(allocator, io, text, .alternate, self.max_tokens);
        var erased: std.AutoHashMapUnmanaged(u32, void) = .empty;
        defer erased.deinit(allocator);
        if (isTyped(file) and hasImportCall(likely.items)) {
            if (self.types) |parser| {
                const positions = parser.erased_imports(parser.context, allocator, io, file, text) catch |err| switch (err) {
                    error.Canceled, error.OutOfMemory => |cause| return cause,
                    else => &.{},
                };
                if (positions.len > likely.items.len) return error.InvalidStaticEvidence;
                for (positions) |position| {
                    const start = std.sort.binarySearch(Token, likely.items, position, byOffset) orelse return error.InvalidStaticEvidence;
                    if (!isImportCall(likely.items, start) or start + 2 >= likely.items.len or likely.items[start + 2].kind != .string)
                        return error.InvalidStaticEvidence;
                    const inserted = try erased.getOrPut(allocator, position);
                    if (inserted.found_existing) return error.InvalidStaticEvidence;
                }
            }
        }
        var primary = Pass{ .allocator = allocator, .io = io, .tokens = likely.items, .erased = erased, .unparsed = likely.unparsed };
        var other = Pass{ .allocator = allocator, .io = io, .tokens = alternate.items, .erased = erased, .unparsed = alternate.unparsed };
        try primary.scan();
        try other.scan();
        return .{
            .compiled = compiled,
            .sites = try unionSites(allocator, primary.sites, other.sites.items, self.max_tokens),
            .computed = @max(primary.computed, other.computed),
            .unparsed = primary.unparsed or other.unparsed or
                (jsxFile(file) and compiled == null and (jsxSyntax(likely.items) or jsxSyntax(alternate.items))),
        };
    }

    fn inspect(context: ?*anyopaque, allocator: Allocator, io: Io, file: []const u8, input: []const u8, compile: bool) anyerror!closure.Analysis {
        const self: *const Scanner = @ptrCast(@alignCast(context orelse return error.InvalidStaticEvidence));
        return self.scan(allocator, io, file, input, compile);
    }
};

const Load = @FieldType(closure.Site, "load");
const Pass = struct {
    allocator: Allocator,
    io: Io,
    tokens: []const Token,
    erased: std.AutoHashMapUnmanaged(u32, void),
    sites: std.ArrayList(closure.Site) = .empty,
    computed: usize = 0,
    unparsed: bool,

    fn scan(pass: *Pass) Error!void {
        for (pass.tokens, 0..) |token, index| {
            try pass.io.checkCancel();
            if (token.kind == .string) {
                if (index > 0 and is(pass.tokens[index - 1], "[") and is(pass.at(index + 1), "]")) {
                    if (try stringLiteral(pass.allocator, token)) |word| {
                        if (lex.any(word, &.{ "require", "createRequire" })) pass.computed += 1;
                    }
                }
                continue;
            }
            if (token.kind != .identifier) continue;
            if (is(token, "createRequire")) {
                pass.computed += 1;
                continue;
            }
            const next = pass.at(index + 1);
            if (is(token, "require") and !is(next, "(")) {
                pass.requireAlias(index, next);
                continue;
            }
            if ((is(token, "import") or is(token, "require")) and is(next, "(")) {
                try pass.call(token, index);
                continue;
            }
            if ((is(token, "import") or is(token, "from")) and next != null and next.?.kind == .string) {
                try pass.static(next.?);
            }
        }
    }

    fn at(pass: Pass, index: usize) ?Token {
        return if (index < pass.tokens.len) pass.tokens[index] else null;
    }

    fn requireAlias(pass: *Pass, index: usize, next: ?Token) void {
        const before = lex.previous(pass.tokens[0..index], 1);
        const prior = lex.previous(pass.tokens[0..index], 2);
        const resolve_only = is(next, ".") and is(pass.at(index + 2), "resolve");
        const object_key = is(next, ":") and (is(before, "{") or is(before, ","));
        const owner = if (is(prior, "?")) lex.previous(pass.tokens[0..index], 3) else prior;
        const ordinary_property = is(before, ".") and owner != null and !lex.any(owner.?.value, &.{
            "meta", "module", "globalThis", "global", "self", "window",
        });
        if (!resolve_only and !object_key and !ordinary_property) pass.computed += 1;
    }

    fn call(pass: *Pass, head: Token, index: usize) Error!void {
        const argument = pass.at(index + 2);
        const word = if (argument) |token| try stringLiteral(pass.allocator, token) else null;
        if (is(head, "import") and pass.erased.contains(head.start)) {
            if (word) |found| {
                try pass.record(found, .pin);
            } else pass.unparsed = true;
            return;
        }
        if (word == null or !is(pass.at(index + 3), ")")) {
            pass.computed += 1;
            return;
        }
        try pass.record(word.?, .runtime);
    }

    fn static(pass: *Pass, token: Token) Error!void {
        const word = (try stringLiteral(pass.allocator, token)) orelse {
            pass.unparsed = true;
            return;
        };
        try pass.record(word, .{ .static = .{ .start = token.start, .end = token.end } });
    }

    fn record(pass: *Pass, word: []const u8, load: Load) Error!void {
        if (lex.any(word, &.{ "module", "node:module" })) pass.computed += 1;
        try pass.sites.append(pass.allocator, .{ .literal = word, .load = load });
    }
};

fn is(token: ?Token, word: []const u8) bool {
    return if (token) |value| std.mem.eql(u8, value.value, word) else false;
}

fn isTyped(file: []const u8) bool {
    return lex.any(std.fs.path.extension(file), &.{ ".ts", ".tsx", ".cts", ".mts", ".vibe" });
}

fn jsxFile(file: []const u8) bool {
    return lex.any(std.fs.path.extension(file), &.{ ".tsx", ".jsx" });
}

// The lexer cannot establish which text is executable once markup changes
// the grammar. Preserve the evidence the two readings found, but do not
// publish a closure on the strength of those readings alone.
fn jsxSyntax(tokens: []const Token) bool {
    if (tokens.len < 2) return false;
    for (tokens[0 .. tokens.len - 1], tokens[1..]) |first, next| {
        if (!is(first, "<")) continue;
        if (is(next, ">") or is(next, "/") or (next.kind == .identifier and next.raw_start == first.raw_end))
            return true;
    }
    return false;
}

fn isImportCall(tokens: []const Token, index: usize) bool {
    return index + 1 < tokens.len and tokens[index].kind == .identifier and is(tokens[index], "import") and is(tokens[index + 1], "(");
}

fn hasImportCall(tokens: []const Token) bool {
    for (tokens, 0..) |_, index| if (isImportCall(tokens, index)) return true;
    return false;
}

fn byOffset(offset: u32, token: Token) std.math.Order {
    return std.math.order(offset, token.start);
}

fn unionSites(allocator: Allocator, initial: std.ArrayList(closure.Site), alternate: []const closure.Site, limit: usize) Error![]const closure.Site {
    var result = initial;
    var literals: std.StringHashMapUnmanaged(void) = .empty;
    defer literals.deinit(allocator);
    var runtime: std.StringHashMapUnmanaged(void) = .empty;
    defer runtime.deinit(allocator);
    for (initial.items) |site| {
        try literals.put(allocator, site.literal, {});
        if (site.load == .runtime) try runtime.put(allocator, site.literal, {});
    }
    for (alternate) |site| {
        const added = if (site.load == .runtime) blk: {
            const seen = try runtime.getOrPut(allocator, site.literal);
            try literals.put(allocator, site.literal, {});
            break :blk !seen.found_existing;
        } else !(try literals.getOrPut(allocator, site.literal)).found_existing;
        if (!added) continue;
        if (result.items.len >= limit) return error.ScannerLimit;
        try result.append(allocator, .{ .literal = site.literal, .load = if (site.load == .runtime) .runtime else .pin });
    }
    return result.items;
}

pub fn stringLiteral(a: Allocator, token: Token) lex.Error!?[]const u8 {
    if (token.kind != .string or token.value.len < 2) return null;
    const quote = token.value[0];
    if (quote != token.value[token.value.len - 1] or !lex.any(token.value[0..1], &.{ "'", "\"", "`" })) return null;
    if (quote == '`' and std.mem.indexOf(u8, token.value, "${") != null) return null;
    const input = token.value[1 .. token.value.len - 1];
    if (std.mem.indexOfScalar(u8, input, '\\') == null) return if (std.mem.indexOfScalar(u8, input, 0) == null) input else null;
    var result: std.ArrayList(u8) = .empty;
    defer result.deinit(a);
    var i: usize = 0;
    while (i < input.len) {
        if (input[i] != '\\') {
            try result.append(a, input[i]);
            i += 1;
            continue;
        }
        if (i + 1 == input.len) return null;
        const escaped = try lex.scalar(input, i + 1);
        const escaped_start = i;
        i = escaped.end;
        const value: u21 = switch (escaped.value) {
            '\r' => {
                if (i < input.len and input[i] == '\n') i += 1;
                continue;
            },
            '\n', 0x2028, 0x2029 => continue,
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            'b' => 0x08,
            'f' => 0x0c,
            'v' => 0x0b,
            '0' => return null,
            'x' => blk: {
                if (input.len - i < 2) break :blk 'x';
                const code = lex.hexScalar(input[i..][0..2]) orelse break :blk 'x';
                i += 2;
                break :blk code;
            },
            'u' => blk: {
                const code = lex.escape(input, escaped_start) orelse break :blk 'u';
                i = code.end;
                if (code.value >= 0xd800 and code.value <= 0xdbff) {
                    const low = lex.escape(input, i) orelse return null;
                    if (low.value < 0xdc00 or low.value > 0xdfff) return null;
                    i = low.end;
                    break :blk 0x10000 + (code.value - 0xd800) * 0x400 + (low.value - 0xdc00);
                }
                break :blk code.value;
            },
            else => escaped.value,
        };
        if (value == 0) return null;
        var bytes: [4]u8 = undefined;
        const count = std.unicode.utf8Encode(value, &bytes) catch return null;
        try result.appendSlice(a, bytes[0..count]);
    }
    const output = try result.toOwnedSlice(a);
    if (std.mem.indexOfScalar(u8, output, 0) != null) return null;
    return output;
}

test {
    _ = @import("module_scan_conformance.zig");
}
