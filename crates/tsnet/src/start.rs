use super::*;

impl Node {
    /// Starts bringing a node up from `config` (JSON with `go/main.go`'s `nodeConfig` fields) and
    /// returns at once; progress arrives as events.
    pub fn start(
        lib: &'static Library,
        config: &str,
        host: Arc<dyn Host>,
    ) -> Result<Node, StartError> {
        let shared = Box::into_raw(Box::new(Shared {
            host,
            ready: lib.conn_ready,
        }));
        let callbacks = Box::into_raw(Box::new(Callbacks {
            user: shared.cast(),
            readable: on_readable,
            writable: on_writable,
            prepare_socket: on_prepare_socket,
            event: on_event,
            dns_answer: on_dns_answer,
            lookup: on_lookup,
            verbose: on_verbose,
            conn_open: on_conn_open,
            conn_status: on_conn_status,
            conn_read: on_conn_read,
            conn_write: on_conn_write,
            conn_close: on_conn_close,
            control_reply: on_control_reply,
        }));
        let mut why = [0u8; 512];
        let mut why_len = why.len();
        #[cfg(target_vendor = "apple")]
        let mut tx = std::ptr::null_mut();
        // SAFETY: `config` is valid for the call and copied by Go, as is `why`, which Go writes
        // at most `why_len` bytes into; `callbacks` and the `Shared` it points to live until
        // Drop, after cts_stop guarantees no callback runs.
        let handle = unsafe {
            let src = config.as_ptr().cast();
            let dst = why.as_mut_ptr().cast();
            match lib.start {
                Start::Direct(start) => start(src, config.len(), callbacks, dst, &raw mut why_len),
                #[cfg(target_vendor = "apple")]
                Start::Shared(start, _) => start(
                    src,
                    config.len(),
                    callbacks,
                    dst,
                    &raw mut why_len,
                    std::mem::size_of::<tx_ring::RawTxRing>(),
                    &raw mut tx,
                ),
            }
        };
        if handle <= 0 {
            // SAFETY: Go did not keep the pointers when it refused the node.
            unsafe {
                drop(Box::from_raw(callbacks));
                drop(Box::from_raw(shared));
            }
            let why = why.get(..why_len).unwrap_or_default();
            return Err(StartError(String::from_utf8_lossy(why).into_owned()));
        }
        // SAFETY: `handle` belongs to this live node; Go increments the ring's refcount once and
        // refuses any second acquisition. If Go provides no ring, return a ringless `Node` so the
        // caller tears it down through `Node::drop` (`close_all` before `cts_stop`) off-lock
        // rather than calling `cts_stop` synchronously inside `start`.
        let rx_ring =
            std::ptr::NonNull::new(unsafe { (lib.rx_ring_acquire)(handle) }).map(|raw_ring| {
                // SAFETY: `raw_ring` is non-null with its own refcount and matching `'static`
                // library functions.
                unsafe { RxRing::from_raw(raw_ring, handle, lib.rx_ring_release, lib.rx_space) }
            });
        Ok(Node {
            lib,
            handle,
            rx_ring,
            #[cfg(target_vendor = "apple")]
            tx_ring: match lib.start {
                // SAFETY: cts_start_tx_v1 lends the node the only producer until cts_stop.
                Start::Shared(_, wake) => unsafe { tx_ring::TxRing::from_raw(tx, handle, wake) },
                Start::Direct(_) => None,
            },
            callbacks,
            shared,
        })
    }
}
