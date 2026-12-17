#include "tlv_guard.h"

#include <stdlib.h>
#include <string.h>

bool tlv_checked_add(size_t a, size_t b, size_t *out) {
    if (out == NULL) {
        return false;
    }
    if (a > SIZE_MAX - b) {
        return false;
    }
    *out = a + b;
    return true;
}

bool tlv_checked_mul(size_t a, size_t b, size_t *out) {
    if (out == NULL) {
        return false;
    }
    if (a == 0 || b == 0) {
        *out = 0;
        return true;
    }
    if (a > SIZE_MAX / b) {
        return false;
    }
    *out = a * b;
    return true;
}

tlv_status_t tlv_compute_frame_alloc(
    size_t header_len,
    size_t payload_len,
    size_t trailer_len,
    size_t max_payload,
    size_t *out_total
) {
    size_t subtotal = 0;
    size_t total = 0;

    if (out_total == NULL) {
        return TLV_ERR_NULL;
    }
    if (payload_len > max_payload) {
        return TLV_ERR_BOUNDS;
    }
    if (!tlv_checked_add(header_len, payload_len, &subtotal)) {
        return TLV_ERR_OVERFLOW;
    }
    if (!tlv_checked_add(subtotal, trailer_len, &total)) {
        return TLV_ERR_OVERFLOW;
    }
    if (total == 0) {
        return TLV_ERR_BOUNDS;
    }

    *out_total = total;
    return TLV_OK;
}

tlv_status_t tlv_compute_batch_alloc(
    size_t header_len,
    size_t elem_count,
    size_t elem_size,
    size_t max_total,
    size_t *out_total
) {
    size_t array_bytes = 0;
    size_t total = 0;

    if (out_total == NULL) {
        return TLV_ERR_NULL;
    }
    if (elem_size == 0) {
        return TLV_ERR_BOUNDS;
    }
    if (!tlv_checked_mul(elem_count, elem_size, &array_bytes)) {
        return TLV_ERR_OVERFLOW;
    }
    if (!tlv_checked_add(header_len, array_bytes, &total)) {
        return TLV_ERR_OVERFLOW;
    }
    if (total == 0 || total > max_total) {
        return TLV_ERR_BOUNDS;
    }

    *out_total = total;
    return TLV_OK;
}

tlv_status_t tlv_decode_checked_frame(
    const uint8_t *wire,
    size_t wire_len,
    size_t declared_payload_len,
    uint16_t type_id,
    tlv_decoded_frame_t *out_frame
) {
    size_t alloc_size = 0;
    tlv_status_t status = TLV_OK;
    uint8_t *buf = NULL;

    if (wire == NULL || out_frame == NULL) {
        return TLV_ERR_NULL;
    }
    out_frame->type_id = 0;
    out_frame->payload_len = 0;
    out_frame->payload = NULL;

    /* Check wire framing with subtraction so header + payload cannot overflow. */
    if (wire_len < TLV_HEADER_SIZE) {
        return TLV_ERR_TRUNCATED;
    }
    if (declared_payload_len > wire_len - TLV_HEADER_SIZE) {
        return TLV_ERR_TRUNCATED;
    }

    /* Reserve payload + 1 NUL byte via checked addition inside size_t. */
    status = tlv_compute_frame_alloc(
        0U,
        declared_payload_len,
        1U,
        TLV_MAX_PAYLOAD,
        &alloc_size
    );
    if (status != TLV_OK) {
        return status;
    }

    buf = calloc(1U, alloc_size);
    if (buf == NULL) {
        return TLV_ERR_ALLOC;
    }
    if (declared_payload_len > 0U) {
        memcpy(buf, wire + TLV_HEADER_SIZE, declared_payload_len);
    }
    buf[declared_payload_len] = 0U;

    out_frame->type_id = type_id;
    out_frame->payload_len = declared_payload_len;
    out_frame->payload = buf;
    return TLV_OK;
}

void tlv_free_frame(tlv_decoded_frame_t *frame) {
    if (frame == NULL) {
        return;
    }
    free(frame->payload);
    frame->payload = NULL;
    frame->payload_len = 0;
    frame->type_id = 0;
}
