/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef SMITHERS_WORKING_STATUS_H
#define SMITHERS_WORKING_STATUS_H

#ifdef __cplusplus
extern "C" {
#endif

/* The path is a borrowed NUL-terminated UTF-8 C string. The returned JSON C
 * string is owned by the caller. NULL indicates an allocation failure.
 * Free every non-NULL result exactly once with smithers_free_string.
 */
char *smithers_get_working_tree_status(const char *store_path);
void smithers_free_string(char *result);

#ifdef __cplusplus
}
#endif
#endif
