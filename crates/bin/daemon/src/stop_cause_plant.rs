//! Test-only planting of a daemon stop, so a crash suite can show the cause a
//! stopped daemon leaves. Compiled only with `crash-qualification-test-support`;
//! a shipped build has the empty function below.

/// Environment selector: `panic` panics on a thread and exits; `segv` raises
/// SIGSEGV; `overflow` overflows the stack.
pub const PLANT_ENV: &str = "RYEOS_STOP_CAUSE_TEST_PLANT";

#[cfg(not(all(unix, feature = "crash-qualification-test-support")))]
pub fn plant_if_selected() {}

#[cfg(all(unix, feature = "crash-qualification-test-support"))]
pub fn plant_if_selected() {
    let Some(kind) = std::env::var_os(PLANT_ENV) else {
        return;
    };
    match kind.to_str() {
        Some("panic") => {
            let _ = std::thread::Builder::new()
                .name("planted-stop".to_owned())
                .spawn(|| panic!("planted daemon panic"))
                .map(|handle| handle.join());
            // The daemon stops without a handled exit, as it would after the
            // panic took it down.
            std::process::exit(101);
        }
        Some("segv") => {
            // SAFETY: raising a signal the recorder was installed for.
            unsafe { libc::raise(libc::SIGSEGV) };
        }
        Some("overflow") => {
            #[allow(unconditional_recursion)]
            fn recurse(depth: u64) -> u64 {
                let pad = [depth as u8; 4096];
                std::hint::black_box(&pad);
                recurse(depth + 1) + u64::from(pad[0])
            }
            std::hint::black_box(recurse(0));
        }
        _ => {}
    }
}
