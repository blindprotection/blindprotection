//! Record delle voci (design fase 1, §1.4): nessun panic e, se validi, riscrittura identica.
#![no_main]

use bp_core::fuzzing;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Some(out) = fuzzing::records(data) {
        assert_eq!(&out[..], data);
    }
});
