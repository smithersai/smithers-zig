//! Resume material for a declared Zig callback, resolved through its AST.
const std = @import("std");

const Allocator = std.mem.Allocator;
const Ast = std.zig.Ast;
const Token = Ast.TokenIndex;
pub const Error = Allocator.Error || error{ InvalidSource, InvalidText };
pub const max_source_bytes = 128 * 1024;
pub const max_tokens = 4096;
const max_nesting = 64;
const version = "zig-source-shape/v1\x00";

const Binding = struct {
    declaration: Token,
    first_use: Token,
    before: Token,
    previous: ?usize = null,
};

/// Normalize parameters and local variable declarations in one Zig function.
/// External symbols, field names, literals, payloads and labels keep their
/// spelling. The caller owns the returned, length-framed token stream.
pub fn normalize(allocator: Allocator, source: []const u8) Error![]u8 {
    if (source.len == 0 or source.len > max_source_bytes) return error.InvalidSource;
    if (!std.unicode.utf8ValidateSlice(source)) return error.InvalidText;
    if (std.mem.indexOfScalar(u8, source, 0) != null) return error.InvalidSource;
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    const arena = scratch.allocator();
    const terminated = try arena.dupeSentinel(u8, source, 0);
    try validateTokens(terminated);
    var tree = try Ast.parse(arena, terminated, .{ .mode = .zig, .recover = false });
    defer tree.deinit(arena);
    if (tree.errors.len != 0) return error.InvalidSource;
    const roots = tree.rootDecls();
    if (roots.len != 1 or tree.nodeTag(roots[0]) != .fn_decl) return error.InvalidSource;
    const root = roots[0];

    var bindings: std.ArrayList(Binding) = .empty;
    var proto_buffer: [1]Ast.Node.Index = undefined;
    const proto = tree.fullFnProto(&proto_buffer, root) orelse return error.InvalidSource;
    const end = tree.lastToken(root);
    var parameters = proto.iterate(&tree);
    while (parameters.next()) |parameter| {
        const name = parameter.name_token orelse continue;
        if (std.mem.eql(u8, tree.tokenSlice(name), "_")) continue;
        const last = if (parameter.type_expr) |ty| tree.lastToken(ty) else parameter.anytype_ellipsis3 orelse return error.InvalidSource;
        try bindings.append(arena, .{ .declaration = name, .first_use = last + 1, .before = end });
    }

    const references = try arena.alloc(bool, tree.tokens.len);
    @memset(references, false);
    for (0..tree.nodes.len) |i| {
        const node: Ast.Node.Index = @fromBackingInt(@intCast(i));
        if (tree.nodeTag(node) == .identifier) references[tree.nodeMainToken(node)] = true;
        if (tree.nodeTag(node) == .fn_decl and node != root) return error.InvalidSource;
        var statements_buffer: [2]Ast.Node.Index = undefined;
        const statements = tree.blockStatements(&statements_buffer, node) orelse continue;
        const close = tree.lastToken(node);
        for (statements) |statement| {
            const declaration = tree.fullVarDecl(statement) orelse continue;
            const name = declaration.ast.mut_token + 1;
            if (tree.tokenTag(name) != .identifier or std.mem.eql(u8, tree.tokenSlice(name), "_")) continue;
            try bindings.append(arena, .{
                .declaration = name,
                .first_use = tree.lastToken(statement) + 1,
                .before = close,
            });
        }
    }
    std.mem.sortUnstable(Binding, bindings.items, {}, declarationBefore);

    const ordinals = try arena.alloc(?usize, tree.tokens.len);
    @memset(ordinals, null);
    var names: std.StringHashMapUnmanaged(usize) = .empty;
    for (bindings.items, 0..) |*binding, id| {
        const name = tree.tokenSlice(binding.declaration);
        const entry = try names.getOrPut(arena, name);
        binding.previous = if (entry.found_existing) entry.value_ptr.* else null;
        entry.value_ptr.* = id;
        ordinals[binding.declaration] = id;
    }

    var output: std.Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    output.writer.writeAll(version) catch return error.OutOfMemory;
    for (0..tree.tokens.len) |index| {
        const token: Token = @intCast(index);
        switch (tree.tokenTag(token)) {
            .eof, .doc_comment, .container_doc_comment => continue,
            else => {},
        }
        const text = tree.tokenSlice(token);
        const id = ordinals[token] orelse if (references[token]) resolve(bindings.items, names.get(text), token) else null;
        if (id) |ordinal| {
            output.writer.print("b{d};", .{ordinal}) catch return error.OutOfMemory;
        } else {
            // Framing distinguishes a multiline string split across two
            // literal tokens from one that contains the same bytes and spaces.
            output.writer.print("t{d}:", .{text.len}) catch return error.OutOfMemory;
            output.writer.writeAll(text) catch return error.OutOfMemory;
        }
    }
    return try output.toOwnedSlice();
}

fn declarationBefore(_: void, left: Binding, right: Binding) bool {
    return left.declaration < right.declaration;
}

fn resolve(bindings: []const Binding, first: ?usize, token: Token) ?usize {
    var next = first;
    while (next) |id| {
        const binding = bindings[id];
        if (binding.first_use <= token and token < binding.before) return id;
        next = binding.previous;
    }
    return null;
}

fn validateTokens(source: [:0]const u8) Error!void {
    var tokenizer: std.zig.Tokenizer = .init(source);
    var depth: usize = 0;
    for (0..max_tokens) |_| {
        const token = tokenizer.next();
        const text = source[token.loc.start..token.loc.end];
        switch (token.tag) {
            .eof => return,
            .invalid, .keyword_struct, .keyword_union, .keyword_enum, .keyword_opaque => return error.InvalidSource,
            .builtin => if (std.mem.eql(u8, text, "@src") or std.mem.eql(u8, text, "@typeName")) return error.InvalidSource,
            .identifier => if (std.mem.startsWith(u8, text, "@\"")) return error.InvalidSource,
            .l_paren, .l_bracket, .l_brace => {
                depth += 1;
                if (depth > max_nesting) return error.InvalidSource;
            },
            .r_paren, .r_bracket, .r_brace => depth -|= 1,
            else => {},
        }
    }
    return error.InvalidSource;
}

test "zig callback shape resolves block-scoped local references and preserves field names" {
    const allocator = std.testing.allocator;
    const source = "fn apply(left: u64, right: Row) u64 { const sum = left + right.count; { const step = sum + 1; return step; } }";
    const renamed = "fn apply(x: u64, y: Row) u64 { // an unrelated edit\n const total=x+y.count; {const next=total+1;return next;} }";
    const descriptor = try normalize(allocator, source);
    defer allocator.free(descriptor);
    const equivalent = try normalize(allocator, renamed);
    defer allocator.free(equivalent);
    try std.testing.expectEqualStrings(descriptor, equivalent);
    const variants = [_][]const u8{
        "fn apply(left: u64, right: Row) u64 { const sum = left + right.limit; { const step = sum + 1; return step; } }",
        "fn apply(left: u64, right: Row) u64 { const sum = left + right.count; { const step = sum + 2; return step; } }",
        "fn apply(left: u64, right: OtherRow) u64 { const sum = left + right.count; { const step = sum + 1; return step; } }",
        "fn apply(left: u64, right: Row) u64 { const sum = left + right.count; { const step = left + 1; return step; } }",
    };
    for (variants) |variant| {
        const different = try normalize(allocator, variant);
        defer allocator.free(different);
        try std.testing.expect(!std.mem.eql(u8, descriptor, different));
    }
}

test "zig callback shape frames multiline literal tokens and refuses ambiguous sources" {
    const allocator = std.testing.allocator;
    const multiline = "fn label() []const u8 { return\n" ++ "\\\\first\n" ++ "\\\\second\n; }";
    const single = "fn label() []const u8 { return\n" ++ "\\\\first \\\\second\n; }";
    const a = try normalize(allocator, multiline);
    defer allocator.free(a);
    const b = try normalize(allocator, single);
    defer allocator.free(b);
    try std.testing.expect(!std.mem.eql(u8, a, b));
    try std.testing.expectError(error.InvalidSource, normalize(allocator, "fn f() void {"));
    try std.testing.expectError(error.InvalidSource, normalize(allocator, "fn a() void {} fn b() void {}"));
    try std.testing.expectError(error.InvalidSource, normalize(allocator, "fn f() void { _ = @src(); }"));
    try std.testing.expectError(error.InvalidText, normalize(allocator, "\xff"));
}
