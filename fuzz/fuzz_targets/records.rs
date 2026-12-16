//! Record delle voci (design fase 1, §1.4 e §1.6). Nessun panic; se la struttura è valida:
//! riscrittura identica, anche dopo una modifica senza campi di ogni voce, e voci da
//! verificare esattamente quelle che `add` non accetterebbe così come sono.
#![no_main]

use bp_core::fuzzing;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Some(check) = fuzzing::records(data) {
        assert_eq!(&check.rewritten[..], data);
        assert_eq!(&check.rewritten_after_updates[..], data);
        assert_eq!(check.failed_updates, 0);
        assert_eq!(check.review_mismatches, 0);
    }
});
