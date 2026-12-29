use std::cell::{RefCell, UnsafeCell};
use std::ffi::c_char;
use std::io;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU32, Ordering::SeqCst};

use super::{BATCH, Callbacks, RX_SLOTS};

pub(super) type StartTxFn = unsafe extern "C" fn(
    *const c_char,
    usize,
    *const Callbacks,
    *mut c_char,
    *mut usize,
    usize,
    *mut *mut RawTxRing,
) -> i64;

const SLAB_BYTES: usize = 131_070;

#[repr(C)]
struct Batch {
    count: u32,
    lengths: [u32; BATCH],
    gso: [u16; BATCH],
    data: [u8; SLAB_BYTES],
}

#[repr(C)]
pub(super) struct RawTxRing {
    head: AtomicU32,
    go_parked: AtomicU32,
    closed: AtomicU32,
    _pad: [u32; 13],
    tail: AtomicU32,
    rust_parked: AtomicU32,
    wake: libc::c_int,
    slots: [UnsafeCell<Batch>; RX_SLOTS],
}

const _: () = {
    assert!(std::mem::offset_of!(RawTxRing, tail) == 64);
    assert!(std::mem::offset_of!(RawTxRing, slots) == 76);
    assert!(std::mem::offset_of!(Batch, data) == 4 + 6 * BATCH);
};

pub(super) type WakeFn = unsafe extern "C" fn(i64);

pub(super) struct TxRing {
    raw: RefCell<NonNull<RawTxRing>>,
    handle: i64,
    wake: WakeFn,
}

impl TxRing {
    pub(super) unsafe fn from_raw(ptr: *mut RawTxRing, handle: i64, wake: WakeFn) -> Option<Self> {
        NonNull::new(ptr).map(|p| Self {
            raw: RefCell::new(p),
            handle,
            wake,
        })
    }

    pub(super) fn send<'p>(&self, packets: impl IntoIterator<Item = (&'p [u8], u16)>) -> usize {
        let ptr = self.raw.borrow_mut();
        // SAFETY: cts_stop frees the queue only in Node::drop. The borrow excludes
        // even a reentrant iterator. Go mutates only atomics and published slots.
        let q = unsafe { ptr.as_ref() };
        let mut input = packets.into_iter().take(BATCH).peekable();
        let mut sent = 0;
        while input.peek().is_some() && q.closed.load(SeqCst) == 0 {
            let tail = q.tail.load(SeqCst);
            if !q.has_space(tail) {
                break;
            }
            // SAFETY: only this producer writes the unpublished slot until tail advances;
            // the consumer releases it by advancing head after its last read.
            let slot = unsafe { &mut *q.slots[tail as usize % RX_SLOTS].get() };
            sent += slot.fill(&mut input);
            if slot.count != 0 {
                q.tail.store(tail.wrapping_add(1), SeqCst);
                if q.go_parked.load(SeqCst) != 0 {
                    match q.go_parked.swap(0, SeqCst) {
                        1 => q.notify(),
                        // SAFETY: this node owns the handle until cts_stop.
                        2 => unsafe { (self.wake)(self.handle) },
                        _ => {}
                    }
                }
            }
        }
        sent
    }
}

impl Batch {
    fn fill<'p>(
        &mut self,
        input: &mut std::iter::Peekable<impl Iterator<Item = (&'p [u8], u16)>>,
    ) -> usize {
        let mut used = 0;
        let mut count = 0;
        while let Some(&(packet, gso)) = input.peek() {
            let Some(dest) = self.data[used..].get_mut(..packet.len()) else {
                if count == 0 {
                    tracing::error!(
                        "[Tailscale] packet of {} bytes exceeds the TX slab",
                        packet.len()
                    );
                    self.count = 0;
                    input.next();
                    return 1;
                }
                break;
            };
            dest.copy_from_slice(packet);
            self.lengths[count] = packet.len() as u32;
            self.gso[count] = gso;
            used += packet.len();
            count += 1;
            input.next();
        }
        self.count = count as u32;
        count
    }
}

impl RawTxRing {
    fn has_space(&self, tail: u32) -> bool {
        let full = || tail.wrapping_sub(self.head.load(SeqCst)) == RX_SLOTS as u32;
        if !full() {
            return true;
        }
        self.rust_parked.store(1, SeqCst);
        if full() {
            return false;
        }
        self.rust_parked.store(0, SeqCst);
        true
    }

    fn notify(&self) {
        loop {
            // SAFETY: Go keeps both pipe ends open through cts_stop. A parked Read
            // drains exactly one byte for its token before publishing another.
            if unsafe { libc::write(self.wake, b"x".as_ptr().cast(), 1) } == 1 {
                return;
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                tracing::error!("[Tailscale] failed to wake the TX reader: {err}");
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::os::fd::AsRawFd;

    use super::*;

    unsafe extern "C" fn wake(_: i64) {}

    #[test]
    fn a_full_ring_preserves_the_unsent_suffix_across_wrap_and_wakes_one_reader() {
        let (mut reader, writer) = std::io::pipe().unwrap();
        // SAFETY: all-zero integers, atomics and byte arrays are valid.
        let mut q = unsafe { Box::<RawTxRing>::new_zeroed().assume_init() };
        q.wake = writer.as_raw_fd();
        let start = u32::MAX;
        q.head.store(start, SeqCst);
        q.tail.store(start, SeqCst);
        q.go_parked.store(1, SeqCst);
        // SAFETY: q and both pipe ends outlive the sole producer.
        let tx = unsafe { TxRing::from_raw(&raw mut *q, 1, wake) }.unwrap();
        let frames = (0..(2 * RX_SLOTS + 1))
            .map(|i| vec![i as u8; 61_440])
            .collect::<Vec<_>>();
        let packets = || frames.iter().map(|frame| (frame.as_slice(), 1200));
        let accepted = tx.send(packets());
        assert_eq!(accepted, 2 * RX_SLOTS);
        assert_eq!(tx.send(packets().skip(accepted)), 0);
        assert_ne!(q.rust_parked.load(SeqCst), 0);
        let slot = || {
            // SAFETY: the producer published this slot and has returned.
            unsafe { &*q.slots[start as usize % RX_SLOTS].get() }
        };
        assert_eq!(slot().count, 2);
        assert_eq!(slot().gso[1], 1200);
        assert_eq!(&slot().data[61_440..122_880], &frames[1]);
        q.head.store(start.wrapping_add(1), SeqCst);
        q.rust_parked.store(0, SeqCst);
        assert_eq!(tx.send(packets().skip(accepted)), 1);
        assert_eq!(&slot().data[..61_440], &frames[accepted]);
        drop(writer);
        let mut wakes = Vec::new();
        reader.read_to_end(&mut wakes).unwrap();
        assert_eq!(wakes.len(), 1);
    }
}
