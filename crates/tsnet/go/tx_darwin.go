//go:build ios || ctstest

package main

/*
#include "tx.h"
*/
import "C"

import (
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/sagernet/wireguard-go/tun"
)

//export cts_start_tx_v1
func cts_start_tx_v1(config *C.char, length C.size_t, cb *C.cts_callbacks, why *C.char, whyLen *C.size_t, size C.size_t, out **C.cts_tx_ring) C.int64_t {
	if size != C.sizeof_cts_tx_ring || out == nil {
		return refuse("incompatible TX ring", why, whyLen)
	}
	return startWithTun(config, length, cb, why, whyLen, func(n *node) error {
		tx, err := newSharedTun(n.tun)
		if err != nil {
			return err
		}
		n.server.Tun = tx
		n.freeShared = tx.free
		*out = tx.queue
		return nil
	})
}

type sharedTun struct {
	*packetTun
	reader, writer *os.File
	closeOnce      sync.Once
	readMu         sync.Mutex
	queue          *C.cts_tx_ring
	next           int
}

func newSharedTun(t *packetTun) (*sharedTun, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	q := (*C.cts_tx_ring)(C.cts_calloc(1, C.sizeof_cts_tx_ring))
	if q == nil {
		r.Close()
		w.Close()
		return nil, errors.New("allocating TX ring failed")
	}
	q.wake = C.int32_t(w.Fd())
	return &sharedTun{packetTun: t, reader: r, writer: w, queue: q}, nil
}

func txAtomic(v *C.uint32_t) *atomic.Uint32 {
	return (*atomic.Uint32)(unsafe.Pointer(v))
}

func (t *sharedTun) awaitBatch(head uint32) error {
	q := t.queue
	tail, parked := txAtomic(&q.tail), txAtomic(&q.go_parked)
	// A delayed producer can claim the next Read's token after its own batch drained.
	for head == tail.Load() {
		parked.Store(1)
		// If the writer consumed the token, drain its byte even when we see the batch now.
		if head != tail.Load() && parked.Swap(0) == 1 {
			break
		}
		var b [1]byte
		if _, err := t.reader.Read(b[:]); err != nil {
			return err
		}
		if t.isClosed() {
			return os.ErrClosed
		}
	}
	return nil
}

func (t *sharedTun) Read(slab []byte, packets []tun.ReadPacket) (int, error) {
	t.readMu.Lock()
	defer t.readMu.Unlock()
	for !t.isClosed() {
		q := t.queue
		head := txAtomic(&q.head).Load()
		if err := t.awaitBatch(head); err != nil {
			return 0, err
		}
		if t.isClosed() {
			break
		}
		slot := &q.slots[head%txRingSlots]
		count := int(slot.count)
		if t.next == 0 {
			data := unsafe.Slice((*byte)(unsafe.Pointer(&slot.data[0])), len(slot.data))
			for i := range count {
				size := int(slot.lengths[i])
				t.views[i], data = data[:size:size], data[size:]
				t.gsoSizes[i] = uint16(slot.gso[i])
			}
		}
		taken, out := t.fillBatch(t.views[t.next:count], t.gsoSizes[t.next:count], slab, packets)
		if taken == 0 {
			return 0, tun.ErrTooManySegments
		}
		t.next += taken
		if t.next == count {
			clear(t.views[:count])
			t.next = 0
			txAtomic(&q.head).Store(head + 1)
			if p := txAtomic(&q.rust_parked); p.Load() != 0 && p.Swap(0) != 0 {
				t.writable()
			}
		}
		if out != 0 {
			return out, nil
		}
	}
	return 0, os.ErrClosed
}

func (t *sharedTun) Close() error {
	t.closeOnce.Do(func() {
		txAtomic(&t.queue.closed).Store(1)
		t.packetTun.Close()
		// The Rust writer may still hold the fd until cts_stop.
		t.writer.Write([]byte{1})
	})
	return nil
}

func (t *sharedTun) free() {
	t.Close()
	t.readMu.Lock()
	defer t.readMu.Unlock()
	t.reader.Close()
	t.writer.Close()
	C.free(unsafe.Pointer(t.queue))
	t.queue = nil
}
