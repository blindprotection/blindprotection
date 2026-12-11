//! Contenuto decifrato del file `vault`: nessun panic e, se valido, riserializzazione identica.
#![no_main]

use bp_core::fuzzing;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Some(out) = fuzzing::payload(data) {
        assert_eq!(&out[..], data);
    }
});
