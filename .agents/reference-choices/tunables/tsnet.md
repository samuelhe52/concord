## Tunables

| Item | Value | Basis | Citation or derivation |
|---|---|---|---|
| `tsnet::BATCH` | 128 | B | wireguard-go IdealBatchSize = 128 (`sagernet/wireguard-go 20261126003404` `conn/conn.go:20`), the packets handled per read and write, which the library's TUN reports as its BatchSize (`crates/tsnet/go/tun.go:739`, `CTS_BATCH`); same value. |
| `tsnet::rx_ring::RX_PACKETS` | `RX_SLOTS * BATCH` | C | Total inbound packet capacity (1024 packets, `crates/tsnet/go/cts.h:25`): analogous to `sagernet/wireguard-go 20261126003404` `DefaultQueueInboundSize = 1024` (`device/queueconstants_default.go:15`, `device/queueconstants_android.go:15`, `device/queueconstants_windows.go:11`) and matching Concord's reverse queues (`txRingSlots * tunBatch = 1024`, `crates/proxy/src/stack/egress.rs::OUTBOUND_QUEUE = 1024`); whereas upstream's `inboundQueue` (`device/channels.go:44-47,82-86`) buffers 1024 `*QueueInboundElementsContainer` batch containers, Concord uses a 1024-packet budget to cap C data slabs at 1.5 MiB while retaining 1024 packets for both 1-packet (Android) and 128-packet (Linux) Go writes. |
| `tsnet::rx_ring::RX_SLOTS` | 8 | C | `1024 / 128 = 8` lazy 128-packet chunks (`crates/tsnet/go/cts.h:24`), derived from the 1024-packet `RX_PACKETS` budget above divided by `CTS_BATCH = 128` (and symmetric with `txRingSlots = 8` at `crates/tsnet/go/tun.go:26`). |
| `tsnet::rx_ring::RX_STRIDE` | 1536 | C | Fixed per-slot byte stride (`crates/tsnet/go/cts.h:26`, `crates/tsnet/src/rx_ring.rs::RxRing`) covering a standard 1500 B Ethernet IP MTU (RFC 894, above `crates/proxy/src/stack/egress.rs::TAILSCALE_MTU = 1280` B) rounded up to the next 64-byte multiple (`24 × 64 = 1536` B; `cts_malloc` provides standard C allocator alignment rather than guaranteed 64-byte base alignment, so `1536` is a fixed stride with 36 B headroom above 1500 B); packets exceeding 1536 B take a per-packet C fallback copy without dropping. |
| `tsnet::tx_ring::SLAB_BYTES` | 131070 B | B | One pre-segmentation batch matches `batchingSlabSize` in the pinned sagernet/wireguard-go (20261126003404), `device/packetbuf.go:27`. Larger offers span slots. The shared queue uses the same eight slots and 128 descriptors per batch as the existing outbound queue. |

### Go TUN wakeups

The shared reader in `crates/tsnet/go/tx_shared.go` uses a 10 ms interval (basis C).
Go 1.27.3 caps the runtime monitor's backoff at 10 ms in `src/runtime/proc.go:6554`.
A foreign thread entering Go can interrupt that sleep. Use the pipe until packets arrive with no gap
as long as one full sleep, for at least that long. Under sustained traffic the reader can trade the pipe
round trip for a direct wake. A wait already armed keeps its wake mechanism until a packet
arrives. This permits one direct call after a burst ends and avoids scheduling a timer on the hot path
or waking the idle reader just to change modes. The next wait after the gap uses the pipe. A single pending wake
fits in the channel because there is only one parked reader and it consumes its wake before parking again.
