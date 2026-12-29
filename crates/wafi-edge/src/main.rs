//! WaFi Edge: the gateway core as a reverse proxy and WAF (sites, TLS with
//! automatic certificates, edge protection, XDP), with authentication and
//! proxy-wasm plugins; no LLM API.

// musl's allocator is slow under concurrency; static builds use mimalloc.
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

// And musl's memcpy, memmove, memset, memcmp and bcmp are slow on the
// small sizes the gateway copies and compares: static builds use wafi-mem's
// (docs/performance-tuning.md §28). Naming the crate links it; it defines
// the symbols only for musl targets.
use wafi_mem as _;

unsafe extern "C" {
    /// mimalloc's `mi_collect`, in the library the `mimalloc` crate builds
    /// and links (its Rust binding needs a feature that adds a dependency).
    fn mi_collect(force: bool);
}

/// Hand mimalloc's freed memory back to the system, abandoned thread heaps
/// included (wafi_core::ext::release_memory).
fn release_memory() {
    // SAFETY: mi_collect takes no pointer and only frees memory that no
    // allocation uses; it may be called from any thread at any time.
    unsafe { mi_collect(true) }
}

fn main() -> anyhow::Result<()> {
    wafi_core::ext::set_memory_release(release_memory);
    wafi_core::cli::main(wafi_core::ext::Product {
        name: "wafi-edge",
        about: "WaFi Edge: reverse proxy and WAF",
        modules: vec![&wafi_auth::MODULE, &wafi_wasm::MODULE],
        default_kind: wafi_core::config::SiteKind::PROXY,
        implicit_site: false,
    })
}
