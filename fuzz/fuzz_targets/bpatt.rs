//! File `.bpatt`: intestazione (primi 76 byte) e testo in chiaro decifrato (il resto).
//! Nessun panic e, se validi, riserializzazione identica.
#![no_main]

use bp_core::fuzzing;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Some(out) = fuzzing::bpatt_header(data) {
        assert_eq!(&out[..], &data[..fuzzing::BPATT_HEADER_LEN]);
    }
    if let Some(body) = data.get(fuzzing::BPATT_HEADER_LEN..) {
        if let Some(out) = fuzzing::bpatt_body(body) {
            assert_eq!(&out[..], body);
        }
    }
});
