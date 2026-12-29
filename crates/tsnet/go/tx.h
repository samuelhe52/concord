#ifndef CONCORD_TSNET_TX_H
#define CONCORD_TSNET_TX_H

#include "cts.h"

/* Optional cts_start_tx_v1 lends one producer the slots and the wake fd until cts_stop.
   Each batch can fill wireguard-go's batchingSlabSize before GSO expansion. */
typedef struct {
    uint32_t count;
    uint32_t lengths[CTS_BATCH];
    uint16_t gso[CTS_BATCH];
    uint8_t data[2 * UINT16_MAX];
} cts_tx_batch;

typedef struct {
    uint32_t head;
    uint32_t go_parked; /* 0 active, 1 pipe, 2 cts_wake_tx_v1 */
    uint32_t closed;
    uint32_t pad[13];
    uint32_t tail;
    uint32_t rust_parked;
    int32_t wake;
    cts_tx_batch slots[CTS_RX_SLOTS];
} cts_tx_ring;

_Static_assert(offsetof(cts_tx_ring, tail) == 64, "TX tail offset");
_Static_assert(offsetof(cts_tx_ring, slots) == 76, "TX slots offset");
_Static_assert(offsetof(cts_tx_batch, data) == 4 + 6 * CTS_BATCH, "TX data offset");

#endif
