#include "session_guard.h"

#include <stdlib.h>
#include <string.h>

static bool is_valid_alias_key(const char *key) {
    size_t len = 0;
    if (key == NULL) {
        return false;
    }
    len = strlen(key);
    return len > 0U && len < SESSION_ALIAS_KEY_MAX;
}

static char *dup_subject(const char *subject) {
    size_t len = strlen(subject);
    char *copy = calloc(len + 1U, sizeof(char));
    if (copy == NULL) {
        return NULL;
    }
    memcpy(copy, subject, len);
    copy[len] = '\0';
    return copy;
}

static session_slot_t *lookup_live_slot(
    session_table_t *table,
    session_handle_t handle
) {
    session_slot_t *slot = NULL;
    if (table == NULL || handle.slot >= SESSION_TABLE_CAP || handle.generation == 0U) {
        return NULL;
    }
    slot = &table->slots[handle.slot];
    if (!slot->active || slot->retired || slot->generation != handle.generation) {
        return NULL;
    }
    return slot;
}

static const session_slot_t *lookup_live_slot_const(
    const session_table_t *table,
    session_handle_t handle
) {
    const session_slot_t *slot = NULL;
    if (table == NULL || handle.slot >= SESSION_TABLE_CAP || handle.generation == 0U) {
        return NULL;
    }
    slot = &table->slots[handle.slot];
    if (!slot->active || slot->retired || slot->generation != handle.generation) {
        return NULL;
    }
    return slot;
}

static void purge_aliases_for_slot(
    session_table_t *table,
    uint32_t slot_index,
    uint32_t generation
) {
    for (size_t i = 0; i < SESSION_ALIAS_CAP; i++) {
        session_alias_entry_t *entry = &table->aliases[i];
        if (entry->occupied &&
            entry->target.slot == slot_index &&
            entry->target.generation == generation) {
            memset(entry, 0, sizeof(*entry));
        }
    }
}

static void release_slot_data(session_slot_t *slot) {
    if (slot->data.subject != NULL) {
        size_t len = strlen(slot->data.subject);
        if (len > 0U) {
            memset(slot->data.subject, 0, len);
        }
        free(slot->data.subject);
        slot->data.subject = NULL;
    }
    slot->data.user_id = 0U;
    slot->data.privilege_flags = 0U;
}

void session_table_init(session_table_t *table) {
    if (table == NULL) {
        return;
    }
    memset(table, 0, sizeof(*table));
    for (size_t i = 0; i < SESSION_TABLE_CAP; i++) {
        table->slots[i].generation = 1U;
    }
}

void session_table_destroy(session_table_t *table) {
    if (table == NULL) {
        return;
    }
    for (size_t i = 0; i < SESSION_TABLE_CAP; i++) {
        if (table->slots[i].active) {
            release_slot_data(&table->slots[i]);
            table->slots[i].active = false;
        }
    }
    memset(table->aliases, 0, sizeof(table->aliases));
    table->active_count = 0U;
}

session_status_t session_create(
    session_table_t *table,
    uint64_t user_id,
    uint32_t privilege_flags,
    const char *subject,
    session_handle_t *out_handle
) {
    if (table == NULL || subject == NULL || out_handle == NULL) {
        return SESSION_ERR_NULL;
    }
    if (subject[0] == '\0') {
        return SESSION_ERR_INVALID;
    }

    for (uint32_t i = 0; i < SESSION_TABLE_CAP; i++) {
        session_slot_t *slot = &table->slots[i];
        if (!slot->active && !slot->retired) {
            char *subject_copy = dup_subject(subject);
            if (subject_copy == NULL) {
                return SESSION_ERR_ALLOC;
            }
            if (slot->generation == 0U) {
                slot->generation = 1U;
            }
            slot->active = true;
            slot->data.user_id = user_id;
            slot->data.privilege_flags = privilege_flags;
            slot->data.subject = subject_copy;
            table->active_count++;

            out_handle->slot = i;
            out_handle->generation = slot->generation;
            return SESSION_OK;
        }
    }

    return SESSION_ERR_FULL;
}

session_status_t session_bind_alias(
    session_table_t *table,
    session_handle_t handle,
    const char *alias_key
) {
    size_t free_idx = SESSION_ALIAS_CAP;

    if (table == NULL || alias_key == NULL) {
        return SESSION_ERR_NULL;
    }
    if (!is_valid_alias_key(alias_key)) {
        return SESSION_ERR_INVALID;
    }
    if (lookup_live_slot(table, handle) == NULL) {
        return SESSION_ERR_STALE;
    }

    for (size_t i = 0; i < SESSION_ALIAS_CAP; i++) {
        session_alias_entry_t *entry = &table->aliases[i];
        if (entry->occupied) {
            if (strcmp(entry->key, alias_key) == 0) {
                entry->target = handle;
                return SESSION_OK;
            }
        } else if (free_idx == SESSION_ALIAS_CAP) {
            free_idx = i;
        }
    }

    if (free_idx == SESSION_ALIAS_CAP) {
        return SESSION_ERR_FULL;
    }

    table->aliases[free_idx].occupied = true;
    memcpy(table->aliases[free_idx].key, alias_key, strlen(alias_key) + 1U);
    table->aliases[free_idx].target = handle;
    return SESSION_OK;
}

session_status_t session_resolve_handle(
    const session_table_t *table,
    session_handle_t handle,
    session_view_t *out_view
) {
    const session_slot_t *slot = NULL;
    if (table == NULL || out_view == NULL) {
        return SESSION_ERR_NULL;
    }
    slot = lookup_live_slot_const(table, handle);
    if (slot == NULL) {
        return SESSION_ERR_STALE;
    }
    out_view->user_id = slot->data.user_id;
    out_view->privilege_flags = slot->data.privilege_flags;
    out_view->subject = slot->data.subject;
    return SESSION_OK;
}

session_status_t session_resolve_alias(
    const session_table_t *table,
    const char *alias_key,
    session_handle_t *out_handle,
    session_view_t *out_view
) {
    if (table == NULL || alias_key == NULL || out_handle == NULL || out_view == NULL) {
        return SESSION_ERR_NULL;
    }
    if (!is_valid_alias_key(alias_key)) {
        return SESSION_ERR_INVALID;
    }

    for (size_t i = 0; i < SESSION_ALIAS_CAP; i++) {
        const session_alias_entry_t *entry = &table->aliases[i];
        if (entry->occupied && strcmp(entry->key, alias_key) == 0) {
            session_status_t st = session_resolve_handle(table, entry->target, out_view);
            if (st != SESSION_OK) {
                return SESSION_ERR_STALE;
            }
            *out_handle = entry->target;
            return SESSION_OK;
        }
    }

    return SESSION_ERR_NOT_FOUND;
}

session_status_t session_evict(
    session_table_t *table,
    session_handle_t handle
) {
    session_slot_t *slot = NULL;
    uint32_t old_generation = 0U;

    if (table == NULL) {
        return SESSION_ERR_NULL;
    }
    slot = lookup_live_slot(table, handle);
    if (slot == NULL) {
        return SESSION_ERR_STALE;
    }

    old_generation = slot->generation;
    purge_aliases_for_slot(table, handle.slot, old_generation);
    release_slot_data(slot);
    slot->active = false;
    table->active_count--;

    /* Advance generation; retire slot permanently if counter saturates to block ABA. */
    if (slot->generation == UINT32_MAX) {
        slot->retired = true;
    } else {
        slot->generation++;
    }

    return SESSION_OK;
}

session_status_t session_evict_alias(
    session_table_t *table,
    const char *alias_key
) {
    if (table == NULL || alias_key == NULL) {
        return SESSION_ERR_NULL;
    }
    if (!is_valid_alias_key(alias_key)) {
        return SESSION_ERR_INVALID;
    }

    for (size_t i = 0; i < SESSION_ALIAS_CAP; i++) {
        const session_alias_entry_t *entry = &table->aliases[i];
        if (entry->occupied && strcmp(entry->key, alias_key) == 0) {
            return session_evict(table, entry->target);
        }
    }

    return SESSION_ERR_NOT_FOUND;
}
