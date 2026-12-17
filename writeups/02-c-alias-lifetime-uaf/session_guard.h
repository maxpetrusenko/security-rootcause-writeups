#ifndef SESSION_GUARD_H
#define SESSION_GUARD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SESSION_TABLE_CAP 32U
#define SESSION_ALIAS_CAP 64U
#define SESSION_ALIAS_KEY_MAX 32U

typedef enum {
    SESSION_OK = 0,
    SESSION_ERR_NULL = 1,
    SESSION_ERR_FULL = 2,
    SESSION_ERR_STALE = 3,
    SESSION_ERR_INVALID = 4,
    SESSION_ERR_NOT_FOUND = 5,
    SESSION_ERR_ALLOC = 6
} session_status_t;

typedef struct {
    uint32_t slot;
    uint32_t generation;
} session_handle_t;

typedef struct {
    uint64_t user_id;
    uint32_t privilege_flags;
    char *subject;
} session_slot_data_t;

typedef struct {
    bool active;
    bool retired;
    uint32_t generation;
    session_slot_data_t data;
} session_slot_t;

typedef struct {
    bool occupied;
    char key[SESSION_ALIAS_KEY_MAX];
    session_handle_t target;
} session_alias_entry_t;

typedef struct {
    session_slot_t slots[SESSION_TABLE_CAP];
    session_alias_entry_t aliases[SESSION_ALIAS_CAP];
    size_t active_count;
} session_table_t;

typedef struct {
    uint64_t user_id;
    uint32_t privilege_flags;
    const char *subject;
} session_view_t;

void session_table_init(session_table_t *table);
void session_table_destroy(session_table_t *table);

session_status_t session_create(
    session_table_t *table,
    uint64_t user_id,
    uint32_t privilege_flags,
    const char *subject,
    session_handle_t *out_handle
);

session_status_t session_bind_alias(
    session_table_t *table,
    session_handle_t handle,
    const char *alias_key
);

session_status_t session_resolve_handle(
    const session_table_t *table,
    session_handle_t handle,
    session_view_t *out_view
);

session_status_t session_resolve_alias(
    const session_table_t *table,
    const char *alias_key,
    session_handle_t *out_handle,
    session_view_t *out_view
);

session_status_t session_evict(
    session_table_t *table,
    session_handle_t handle
);

session_status_t session_evict_alias(
    session_table_t *table,
    const char *alias_key
);

#endif
