//! Intestazione del file `vault`: nessun panic e, se valida, riserializzazione identica.
#![no_main]

use bp_core::fuzzing;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Some(out) = fuzzing::header(data) {
        assert_eq!(out.len(), fuzzing::HEADER_LEN);
        assert_eq!(&out[..], &data[..fuzzing::HEADER_LEN]);
    }
});
