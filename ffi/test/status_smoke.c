/* SPDX-License-Identifier: AGPL-3.0-or-later */
#include "working_status.h"

#include <stddef.h>
#include <string.h>

static int matches(char *actual, const char *expected) {
    if (actual == NULL) return 0;
    const int same = strcmp(actual, expected) == 0;
    smithers_free_string(actual);
    return same;
}

int main(void) {
    if (!matches(smithers_get_working_tree_status("/fixture"),
                 "{\"backend\":\"git\",\"branch\":\"kqvxxxxy\",\"head\":\"kqvxxxxy\","
                 "\"changes\":[{\"path\":\"notes.txt\",\"status\":\"added\",\"staged\":true,\"add\":1,\"del\":0}]}"))
        return 1;
    if (!matches(smithers_get_working_tree_status(NULL),
                 "{\"error\":\"store_path must not be null\",\"code\":\"invalid_argument\"}"))
        return 2;
    smithers_free_string(NULL);
    return 0;
}
