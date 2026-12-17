const deprecation = @import("deprecation");

export fn notice_pointer() [*]const u8 {
    return deprecation.notice.ptr;
}

export fn notice_length() usize {
    return deprecation.notice.len;
}
