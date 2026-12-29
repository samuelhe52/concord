//go:build ctstest

package main

import (
	"bytes"
	"errors"
	"os"
	"testing"
	"testing/synctest"
	"time"
	"unsafe"

	"github.com/sagernet/wireguard-go/tun"
)

func TestSharedTunDrainsBeforeWakingWriterAndIgnoresALateWake(t *testing.T) {
	wakes := 0
	pt := newTun(func() { wakes++ })
	defer pt.free()
	tx, err := newSharedTun(pt)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.free()
	q := tx.queue
	slot := &q.slots[0]
	frame := buildTCPv4(7, 0x18, bytes.Repeat([]byte{7}, 2400))
	data := unsafe.Slice((*byte)(unsafe.Pointer(&slot.data[0])), len(slot.data))
	copy(data, frame)
	copy(data[len(frame):], []byte("end"))
	slot.lengths[0], slot.lengths[1], slot.gso[0], slot.count = 2440, 3, 1200, 2
	txAtomic(&q.rust_parked).Store(1)
	txAtomic(&q.tail).Store(1)
	slab, entries := make([]byte, 4096), make([]tun.ReadPacket, 2)
	if n, err := tx.Read(slab, entries); err != nil || n != 2 || entries[1].Size != 1240 || wakes != 0 {
		t.Fatalf("GSO read: %d entries (%v), %d wakes, %v", n, entries, wakes, err)
	}
	n, err := tx.Read(slab, entries)
	p := entries[0]
	if n != 1 || err != nil || string(slab[p.Offset:p.Offset+p.Size]) != "end" || wakes != 1 {
		t.Fatalf("suffix: %d entries, %d wakes, %v", n, wakes, err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := tx.Read(slab, entries)
		done <- err
	}()
	waitPark := func() {
		t.Helper()
		until := time.After(time.Second)
		for txAtomic(&q.go_parked).Load() == 0 {
			select {
			case err := <-done:
				t.Fatalf("Read returned before the next publication or close: %v", err)
			case <-until:
				t.Fatal("Read never parked")
			case <-time.After(time.Millisecond):
			}
		}
	}
	waitPark()
	// The first publisher was delayed between advancing tail and checking go_parked.
	switch txAtomic(&q.go_parked).Swap(0) {
	case 1:
		if _, err := tx.writer.Write([]byte{1}); err != nil {
			t.Fatal(err)
		}
	case 2:
		tx.wake()
	default:
		t.Fatal("reader left its wait early")
	}
	waitPark()
	tx.Close()
	select {
	case err := <-done:
		if !errors.Is(err, os.ErrClosed) {
			t.Fatalf("Read on close: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close left a parked Read")
	}
}

func TestSharedTunCloseWakesDirectReaderBeforeLateNotification(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pt := newTun(func() {})
		defer pt.free()
		tx, err := newSharedTun(pt)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.free()
		tx.last = time.Now()
		tx.since = tx.last.Add(-time.Second)
		done := make(chan error, 1)
		go func() {
			_, err := tx.Read(make([]byte, 4096), make([]tun.ReadPacket, 1))
			done <- err
		}()
		synctest.Wait()
		tx.Close()
		if err := <-done; !errors.Is(err, os.ErrClosed) {
			t.Fatalf("Read on close: %v", err)
		}
		tx.wake()
	})
}
