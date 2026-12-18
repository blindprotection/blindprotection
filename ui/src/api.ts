// Comandi ed eventi del guscio (design fase 1, §2.3 e §2.4). È l'unico modulo che chiama
// `invoke`: i tipi qui sotto rispecchiano quelli che il guscio serializza (src-tauri/src/dto.rs).

import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";

export type AppState = "none" | "locked" | "unlocked";

export interface AppStatus {
  state: AppState;
  /** Il nome della cassaforte nota, mai il percorso. */
  vaultName: string | null;
}

export interface SaveReport {
  /** Salvato e confermato su disco. */
  confirmed: boolean;
  /** Anche la configurazione dell'app è stata scritta. */
  configSaved: boolean;
}

/** Una riga dell'elenco: solo campi di classe elenco (§1.3). */
export interface EntryRow {
  id: string;
  kind: number;
  title: string | null;
  subtitle: string | null;
  /** Secondi Unix. */
  modified: number;
  needsReview: boolean;
}

export type FieldClass = "list" | "detail" | "secret";

export interface DetailField {
  key: number;
  class: FieldClass;
  filled: boolean;
  /** Solo per le classi elenco e dettaglio: per i segreti è sempre `null`. */
  value: string | null;
}

/** Un campo non accettato, o da verificare: chiave e problema, mai il valore. */
export interface FieldIssue {
  key: number;
  problem: string;
}

export interface EntryDetail {
  id: string;
  kind: number;
  created: number;
  modified: number;
  fields: DetailField[];
  problems: FieldIssue[];
  attachments: number;
}

export type Warning =
  | { kind: "olderVersion"; fileGeneration: number; rememberedGeneration: number }
  | { kind: "entriesToReview"; count: number }
  | { kind: "missingAttachments"; count: number }
  | { kind: "saveNotConfirmed" }
  | { kind: "saveFailed"; code: string }
  | { kind: "configNotSaved" }
  | { kind: "permissionsNotApplied" };

export interface UnlockResult {
  vaultName: string;
  entries: EntryRow[];
  warnings: Warning[];
}

export interface CreateResult {
  vaultName: string;
  save: SaveReport;
  /** Solo `permissionsNotApplied`, se il disco non ha applicato i permessi privati. */
  warnings: Warning[];
}

/** Esito di "Salva una copia" (design della beta, §4.4): il nome, mai il percorso. */
export interface CopyResult {
  /** Il nome della copia, senza `.bpvault`. */
  copyName: string;
  /** La cartella che contiene la copia ha confermato la scrittura. */
  confirmed: boolean;
  /** Falso su un disco senza permessi Unix, per esempio una chiavetta exFAT o FAT32. */
  permissionsApplied: boolean;
  /** Il salvataggio delle modifiche in sospeso fatto prima della copia, se c'erano. */
  save: SaveReport | null;
}

export interface ChosenVault {
  vaultName: string;
  configSaved: boolean;
}

export interface EntryResult {
  entry: EntryRow;
  save: SaveReport;
}

export type LockReason = "manual" | "inactivity" | "wake" | "windowClosed" | "error";

export type LockSave =
  | { result: "clean" }
  | { result: "saved"; confirmed: boolean }
  | { result: "failed"; code: string };

/** Payload dell'evento `vault-locked`. */
export interface VaultLocked {
  reason: LockReason;
  save: LockSave;
}

/** Errore di un comando: solo codici, mai valori (§2.7). */
export interface CommandError {
  code: string;
  fields?: FieldIssue[];
  /** La modifica è nella cassaforte aperta ma non è stata salvata su disco. */
  unsaved?: boolean;
}

/** Un campo in ingresso: un valore vuoto vale "campo non compilato". */
export interface FieldInput {
  key: number;
  value: string;
}

/** L'errore di un comando come lo manda il guscio; ogni altro errore è interno. */
export function commandError(err: unknown): CommandError {
  if (typeof err === "object" && err !== null && "code" in err && typeof err.code === "string") {
    return err as CommandError;
  }
  return { code: "Internal" };
}

// La password principale e i campi segreti si passano direttamente a queste funzioni,
// letti dal campo al momento dell'invio (§5.1).
export const api = {
  appStatus: () => invoke<AppStatus>("app_status"),
  chooseLocation: () => invoke<string | null>("vault_choose_location"),
  create: (password: string, confirmation: string) =>
    invoke<CreateResult>("vault_create", { password, confirmation }),
  openOther: () => invoke<ChosenVault | null>("vault_open_other"),
  unlock: (password: string) => invoke<UnlockResult>("vault_unlock", { password }),
  acceptOlder: () => invoke<boolean>("vault_accept_older"),
  lock: () => invoke<void>("vault_lock"),
  /** `null` se nella finestra di sistema si annulla. */
  saveCopy: (suggestedName: string) =>
    invoke<CopyResult | null>("vault_save_copy", { suggestedName }),
  entryList: () => invoke<EntryRow[]>("entry_list"),
  entryGet: (id: string) => invoke<EntryDetail>("entry_get", { id }),
  entryAdd: (kind: number, fields: FieldInput[]) =>
    invoke<EntryResult>("entry_add", { kind, fields }),
  entryUpdate: (id: string, fields: FieldInput[], clear: number[]) =>
    invoke<EntryResult>("entry_update", { id, fields, clear }),
  entryDelete: (id: string) => invoke<SaveReport>("entry_delete", { id }),
  fieldReveal: (id: string, key: number) => invoke<string | null>("field_reveal", { id, key }),
  fieldCopy: (id: string, key: number) => invoke<void>("field_copy", { id, key }),
  activity: () => invoke<void>("activity"),
};

export function onVaultLocked(handler: (event: VaultLocked) => void): Promise<UnlistenFn> {
  return listen<VaultLocked>("vault-locked", (event) => handler(event.payload));
}

export function onSaveWarning(handler: () => void): Promise<UnlistenFn> {
  return listen("save-warning", () => handler());
}
