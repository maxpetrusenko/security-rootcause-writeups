#include "tlv_guard.h"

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

static void test_checked_add_boundaries(void) {
    size_t out = 0;
    assert(tlv_checked_add(10U, 20U, &out) == true);
    assert(out == 30U);
    assert(tlv_checked_add(SIZE_MAX, 0U, &out) == true);
    assert(out == SIZE_MAX);
    assert(tlv_checked_add(SIZE_MAX, 1U, &out) == false);
    assert(tlv_checked_add(SIZE_MAX - 7U, 8U, &out) == false);
    assert(tlv_checked_add(1U, 1U, NULL) == false);
}

static void test_checked_mul_boundaries(void) {
    size_t out = 0;
    assert(tlv_checked_mul(0U, SIZE_MAX, &out) == true);
    assert(out == 0U);
    assert(tlv_checked_mul(SIZE_MAX, 0U, &out) == true);
    assert(out == 0U);
    assert(tlv_checked_mul(64U, 1024U, &out) == true);
    assert(out == 65536U);
    assert(tlv_checked_mul((SIZE_MAX / 16U) + 1U, 16U, &out) == false);
    assert(tlv_checked_mul(2U, 4U, NULL) == false);
}

static void test_frame_alloc_rejects_wrap_even_with_high_limit(void) {
    size_t out = 0;
    /* Without checked arithmetic, 16 + (SIZE_MAX - 3) + 1 wraps past 0. */
    tlv_status_t st = tlv_compute_frame_alloc(
        16U,
        SIZE_MAX - 3U,
        1U,
        SIZE_MAX,
        &out
    );
    assert(st == TLV_ERR_OVERFLOW);
}

static void test_frame_alloc_rejects_payload_over_bound(void) {
    size_t out = 0;
    tlv_status_t st = tlv_compute_frame_alloc(
        TLV_HEADER_SIZE,
        TLV_MAX_PAYLOAD + 1U,
        1U,
        TLV_MAX_PAYLOAD,
        &out
    );
    assert(st == TLV_ERR_BOUNDS);
}

static void test_frame_alloc_rejects_zero_total(void) {
    size_t out = 0;
    tlv_status_t st = tlv_compute_frame_alloc(0U, 0U, 0U, TLV_MAX_PAYLOAD, &out);
    assert(st == TLV_ERR_BOUNDS);
}

static void test_batch_alloc_rejects_mul_and_header_wrap(void) {
    size_t out = 0;
    tlv_status_t st_mul = tlv_compute_batch_alloc(
        8U,
        (SIZE_MAX / 32U) + 1U,
        32U,
        SIZE_MAX,
        &out
    );
    assert(st_mul == TLV_ERR_OVERFLOW);

    tlv_status_t st_hdr = tlv_compute_batch_alloc(
        64U,
        SIZE_MAX / 8U,
        8U,
        SIZE_MAX,
        &out
    );
    assert(st_hdr == TLV_ERR_OVERFLOW);

    tlv_status_t st_zero_elem = tlv_compute_batch_alloc(8U, 4U, 0U, 4096U, &out);
    assert(st_zero_elem == TLV_ERR_BOUNDS);
}

static void test_decode_rejects_truncated_wire_and_short_header(void) {
    uint8_t wire[12] = {0};
    tlv_decoded_frame_t frame;

    assert(tlv_decode_checked_frame(wire, 4U, 0U, 1U, &frame) == TLV_ERR_TRUNCATED);
    assert(tlv_decode_checked_frame(wire, sizeof(wire), 5U, 1U, &frame) == TLV_ERR_TRUNCATED);
    assert(tlv_decode_checked_frame(wire, sizeof(wire), SIZE_MAX - 1U, 1U, &frame) == TLV_ERR_TRUNCATED);
}

static void test_decode_valid_frame_and_empty_payload(void) {
    uint8_t wire[13] = {
        0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05,
        'h', 'e', 'l', 'l', 'o'
    };
    tlv_decoded_frame_t frame;

    assert(tlv_decode_checked_frame(wire, sizeof(wire), 5U, 7U, &frame) == TLV_OK);
    assert(frame.type_id == 7U);
    assert(frame.payload_len == 5U);
    assert(frame.payload != NULL);
    assert(memcmp(frame.payload, "hello", 5U) == 0);
    assert(frame.payload[5] == 0U);
    tlv_free_frame(&frame);
    assert(frame.payload == NULL);

    /* Zero-length payload allocates 1 NUL byte and frees cleanly. */
    assert(tlv_decode_checked_frame(wire, TLV_HEADER_SIZE, 0U, 9U, &frame) == TLV_OK);
    assert(frame.payload_len == 0U);
    assert(frame.payload != NULL);
    assert(frame.payload[0] == 0U);
    tlv_free_frame(&frame);
}

static void test_null_guards(void) {
    uint8_t wire[8] = {0};
    tlv_decoded_frame_t frame;
    assert(tlv_compute_frame_alloc(8U, 4U, 1U, 100U, NULL) == TLV_ERR_NULL);
    assert(tlv_compute_batch_alloc(8U, 4U, 4U, 100U, NULL) == TLV_ERR_NULL);
    assert(tlv_decode_checked_frame(NULL, 8U, 0U, 1U, &frame) == TLV_ERR_NULL);
    assert(tlv_decode_checked_frame(wire, 8U, 0U, 1U, NULL) == TLV_ERR_NULL);
    tlv_free_frame(NULL);
}

int main(void) {
    RUN_TEST(test_checked_add_boundaries);
    RUN_TEST(test_checked_mul_boundaries);
    RUN_TEST(test_frame_alloc_rejects_wrap_even_with_high_limit);
    RUN_TEST(test_frame_alloc_rejects_payload_over_bound);
    RUN_TEST(test_frame_alloc_rejects_zero_total);
    RUN_TEST(test_batch_alloc_rejects_mul_and_header_wrap);
    RUN_TEST(test_decode_rejects_truncated_wire_and_short_header);
    RUN_TEST(test_decode_valid_frame_and_empty_payload);
    RUN_TEST(test_null_guards);

    printf("PASS: %d/%d C TLV guard tests passed\n", tests_passed, tests_run);
    return 0;
}
