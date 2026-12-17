#include "session_guard.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static int tests_run = 0;
static int tests_passed = 0;

#define RUN_TEST(fn)                                                           \
    do {                                                                       \
        tests_run++;                                                           \
        fn();                                                                  \
        tests_passed++;                                                        \
        printf("ok - %s\n", #fn);                                              \
    } while (0)

static void test_create_bind_multiple_aliases_and_resolve(void) {
    session_table_t table;
    session_handle_t primary = {0};
    session_handle_t resolved_h = {0};
    session_view_t view = {0};

    session_table_init(&table);

    assert(session_create(&table, 1001U, 0x01U, "alice", &primary) == SESSION_OK);
    assert(session_bind_alias(&table, primary, "conn:101") == SESSION_OK);
    assert(session_bind_alias(&table, primary, "timer:101") == SESSION_OK);

    assert(session_resolve_handle(&table, primary, &view) == SESSION_OK);
    assert(view.user_id == 1001U);
    assert(strcmp(view.subject, "alice") == 0);

    assert(session_resolve_alias(&table, "timer:101", &resolved_h, &view) == SESSION_OK);
    assert(resolved_h.slot == primary.slot);
    assert(resolved_h.generation == primary.generation);
    assert(view.user_id == 1001U);

    session_table_destroy(&table);
}

static void test_evict_invalidates_primary_and_all_aliases(void) {
    session_table_t table;
    session_handle_t primary = {0};
    session_handle_t cached_alias_handle = {0};
    session_view_t view = {0};

    session_table_init(&table);
    assert(session_create(&table, 42U, 0x03U, "bob", &primary) == SESSION_OK);
    assert(session_bind_alias(&table, primary, "ws:42") == SESSION_OK);
    assert(session_bind_alias(&table, primary, "cache:42") == SESSION_OK);

    /* Simulate a second subsystem caching the alias handle separately. */
    assert(session_resolve_alias(&table, "cache:42", &cached_alias_handle, &view) == SESSION_OK);

    assert(session_evict(&table, primary) == SESSION_OK);
    assert(table.active_count == 0U);

    /* Primary, alias map lookup, and cached alias handle all fail safely. */
    assert(session_resolve_handle(&table, primary, &view) == SESSION_ERR_STALE);
    assert(session_resolve_handle(&table, cached_alias_handle, &view) == SESSION_ERR_STALE);
    assert(session_resolve_alias(&table, "ws:42", &cached_alias_handle, &view) == SESSION_ERR_NOT_FOUND);
    assert(session_resolve_alias(&table, "cache:42", &cached_alias_handle, &view) == SESSION_ERR_NOT_FOUND);

    session_table_destroy(&table);
}

static void test_double_evict_does_not_double_free(void) {
    session_table_t table;
    session_handle_t primary = {0};
    session_handle_t alias_copy = {0};
    session_view_t view = {0};

    session_table_init(&table);
    assert(session_create(&table, 77U, 0x02U, "carol", &primary) == SESSION_OK);
    assert(session_bind_alias(&table, primary, "worker:77") == SESSION_OK);
    assert(session_resolve_alias(&table, "worker:77", &alias_copy, &view) == SESSION_OK);

    assert(session_evict_alias(&table, "worker:77") == SESSION_OK);
    assert(session_evict(&table, primary) == SESSION_ERR_STALE);
    assert(session_evict(&table, alias_copy) == SESSION_ERR_STALE);
    assert(session_evict_alias(&table, "worker:77") == SESSION_ERR_NOT_FOUND);

    session_table_destroy(&table);
}

static void test_aba_reallocation_blocks_stale_handle_confusion(void) {
    session_table_t table;
    session_handle_t first = {0};
    session_handle_t second = {0};
    session_view_t view = {0};

    session_table_init(&table);
    assert(session_create(&table, 111U, 0x01U, "tenant-a", &first) == SESSION_OK);
    assert(session_evict(&table, first) == SESSION_OK);

    /* Reallocation reuses slot 0 with a strictly higher generation tag. */
    assert(session_create(&table, 222U, 0xFFU, "tenant-b", &second) == SESSION_OK);
    assert(second.slot == first.slot);
    assert(second.generation > first.generation);

    assert(session_resolve_handle(&table, first, &view) == SESSION_ERR_STALE);
    assert(session_evict(&table, first) == SESSION_ERR_STALE);
    assert(session_bind_alias(&table, first, "hijack") == SESSION_ERR_STALE);

    assert(session_resolve_handle(&table, second, &view) == SESSION_OK);
    assert(view.user_id == 222U);
    assert(strcmp(view.subject, "tenant-b") == 0);

    session_table_destroy(&table);
}

static void test_generation_saturation_retires_slot_instead_of_wrapping(void) {
    session_table_t table;
    session_handle_t h1 = {0};
    session_handle_t h2 = {0};

    session_table_init(&table);
    table.slots[0].generation = UINT32_MAX;

    assert(session_create(&table, 500U, 0x01U, "sat", &h1) == SESSION_OK);
    assert(h1.slot == 0U);
    assert(h1.generation == UINT32_MAX);
    assert(session_evict(&table, h1) == SESSION_OK);
    assert(table.slots[0].retired == true);

    /* Next create skips retired slot 0 rather than wrapping generation to 0 or 1. */
    assert(session_create(&table, 501U, 0x01U, "next", &h2) == SESSION_OK);
    assert(h2.slot == 1U);

    session_table_destroy(&table);
}

static void test_capacity_bounds_and_invalid_inputs(void) {
    session_table_t table;
    session_handle_t h = {0};
    session_view_t view = {0};

    session_table_init(&table);
    for (uint32_t i = 0; i < SESSION_TABLE_CAP; i++) {
        assert(session_create(&table, (uint64_t)(i + 1U), 0x01U, "user", &h) == SESSION_OK);
    }
    assert(table.active_count == SESSION_TABLE_CAP);
    assert(session_create(&table, 999U, 0x01U, "overflow", &h) == SESSION_ERR_FULL);

    assert(session_resolve_handle(&table, (session_handle_t){SESSION_TABLE_CAP, 1U}, &view) == SESSION_ERR_STALE);
    assert(session_resolve_handle(&table, (session_handle_t){0U, 0U}, &view) == SESSION_ERR_STALE);
    assert(session_create(&table, 1U, 0U, "", &h) == SESSION_ERR_INVALID);
    assert(session_bind_alias(&table, h, "") == SESSION_ERR_INVALID);
    assert(session_create(NULL, 1U, 0U, "x", &h) == SESSION_ERR_NULL);

    session_table_destroy(&table);
}

int main(void) {
    RUN_TEST(test_create_bind_multiple_aliases_and_resolve);
    RUN_TEST(test_evict_invalidates_primary_and_all_aliases);
    RUN_TEST(test_double_evict_does_not_double_free);
    RUN_TEST(test_aba_reallocation_blocks_stale_handle_confusion);
    RUN_TEST(test_generation_saturation_retires_slot_instead_of_wrapping);
    RUN_TEST(test_capacity_bounds_and_invalid_inputs);

    printf("PASS: %d/%d C session alias guard tests passed\n", tests_passed, tests_run);
    return 0;
}
