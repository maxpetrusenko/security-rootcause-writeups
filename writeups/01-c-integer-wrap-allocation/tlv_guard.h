#ifndef TLV_GUARD_H
#define TLV_GUARD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define TLV_HEADER_SIZE ((size_t)8U)
#define TLV_MAX_PAYLOAD ((size_t)65536U)

typedef enum {
    TLV_OK = 0,
    TLV_ERR_NULL = 1,
    TLV_ERR_OVERFLOW = 2,
    TLV_ERR_BOUNDS = 3,
    TLV_ERR_TRUNCATED = 4,
    TLV_ERR_ALLOC = 5
} tlv_status_t;

typedef struct {
    uint16_t type_id;
    size_t payload_len;
    uint8_t *payload;
} tlv_decoded_frame_t;

bool tlv_checked_add(size_t a, size_t b, size_t *out);
bool tlv_checked_mul(size_t a, size_t b, size_t *out);

tlv_status_t tlv_compute_frame_alloc(
    size_t header_len,
    size_t payload_len,
    size_t trailer_len,
    size_t max_payload,
    size_t *out_total
);

tlv_status_t tlv_compute_batch_alloc(
    size_t header_len,
    size_t elem_count,
    size_t elem_size,
    size_t max_total,
    size_t *out_total
);

tlv_status_t tlv_decode_checked_frame(
    const uint8_t *wire,
    size_t wire_len,
    size_t declared_payload_len,
    uint16_t type_id,
    tlv_decoded_frame_t *out_frame
);

void tlv_free_frame(tlv_decoded_frame_t *frame);

#endif
