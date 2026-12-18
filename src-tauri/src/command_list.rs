// Elenco dei comandi che l'interfaccia può chiamare (design fase 1, §2.3).
//
// Lo legge anche `build.rs` con `include!`, per dichiarare un permesso per comando: questo
// file contiene solo l'elenco. Un test confronta l'elenco con i comandi registrati in
// `lib.rs` e con i permessi della finestra in `capabilities/default.json`.

/// I comandi, nell'ordine del design. Ognuno ha il permesso `allow-<nome con i trattini>`.
pub const COMMANDS: &[&str] = &[
    "app_status",
    "vault_choose_location",
    "vault_create",
    "vault_open_other",
    "vault_unlock",
    "vault_accept_older",
    "vault_lock",
    "vault_save_copy",
    "entry_list",
    "entry_get",
    "entry_add",
    "entry_update",
    "entry_delete",
    "field_reveal",
    "field_copy",
    "activity",
];
