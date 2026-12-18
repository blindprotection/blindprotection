// Messaggi in italiano per i codici che arrivano dal guscio (design fase 1, §2.7). Dal guscio
// arrivano solo codici, mai valori, password o percorsi: qui non c'è nulla da nascondere.

import type { LockReason, LockSave } from "./api";
import type { FieldDef } from "./voci";

const INTERNAL =
  "Si è verificato un errore interno. Riprova; se succede di nuovo, blocca e riapri la cassaforte.";

const ERRORS: Record<string, string> = {
  WrongPasswordOrTampered: "Password sbagliata, oppure il file è stato modificato.",
  AlreadyOpen: "La cassaforte è già aperta in un'altra finestra o app.",
  NotAVault: "Questa cartella non è una cassaforte.",
  UnsupportedVersion: "Questa cassaforte è stata creata da una versione più recente dell'app.",
  UnsupportedSlot:
    "Questa cassaforte si apre in un modo che questa versione dell'app non conosce.",
  InvalidHeader: "Il file della cassaforte è danneggiato oppure non è una cassaforte.",
  Corrupted: "Il contenuto della cassaforte è danneggiato.",
  WeakParams: "La protezione di questa cassaforte è troppo debole: per sicurezza non la apro.",
  ModifiedOnDisk:
    "Un altro programma ha cambiato la cassaforte. Per non sovrascrivere le sue modifiche non salvo più: chiudi la cassaforte e riaprila.",
  ReopenRequired: "La cassaforte va riaperta: scrivi di nuovo la password.",
  Io: "Non riesco a leggere o a scrivere la cassaforte. Controlla che il disco sia collegato e che ci sia spazio.",
  OutOfMemory: "Non c'è abbastanza memoria per aprire la cassaforte.",
  TooLarge: "La cassaforte ha raggiunto la dimensione massima: la modifica non entra.",
  Rng: "Il sistema non ha fornito numeri casuali sicuri. Riprova.",
  AlreadyExists:
    "In quella cartella c'è già una cassaforte con questo nome: scegli un altro nome o un'altra cartella.",
  NoLocation: "Scegli prima dove salvare la cassaforte.",
  InvalidLocation: "Lì non posso creare la cassaforte: scegli un altro posto.",
  NoVault: "Non c'è una cassaforte da aprire: scegline una con «Apri un'altra cassaforte».",
  AlreadyUnlocked: "La cassaforte è già aperta.",
  PasswordMismatch: "Le due password non coincidono: scrivile di nuovo.",
  PasswordTooShort: "La password è troppo corta: servono almeno 12 caratteri.",
  PasswordTooLong: "La password è troppo lunga: al massimo 1.000 caratteri.",
  PasswordCommon:
    "Questa password è tra le più usate al mondo: scegline un'altra, per esempio una frase di quattro o cinque parole.",
  PasswordRejected: "La password non rispetta le regole: scegline un'altra.",
  Locked: "La cassaforte è bloccata.",
  NotFound: "Questa voce non esiste più.",
  TooManyEntries: "La cassaforte ha già il numero massimo di voci (10.000).",
  EmptyField: "Il campo è vuoto: non c'è niente da copiare.",
  ClipboardUnavailable: "Gli appunti non sono disponibili su questo sistema.",
  ClipboardFailed: "Non sono riuscito a copiare negli appunti.",
  AttachmentNotFound: "Un allegato di questa voce non esiste più.",
  AttachmentMissing: "Un allegato di questa voce manca dalla cartella della cassaforte.",
  AttachmentCorrupted: "Un allegato di questa voce è danneggiato.",
  Invalid: "Alcuni campi non vanno bene: correggili e riprova.",
  UnsavedChanges: "Ci sono modifiche non ancora salvate: la copia non è stata fatta. Riprova.",
  CopyInsideVault: "La copia non può stare dentro la cassaforte: scegli un'altra cartella.",
};

export function errorMessage(code: string): string {
  return ERRORS[code] ?? INTERNAL;
}

/** Il problema di un campo, sotto il campo (§6.4) o nel dettaglio di una voce da
 *  verificare (§6.3). */
export function problemMessage(problem: string, field?: FieldDef): string {
  switch (problem) {
    case "Required":
      return field?.input === "choice"
        ? "Campo obbligatorio: scegli un valore."
        : "Campo obbligatorio: scrivi almeno un carattere che non sia uno spazio.";
    case "TooLong":
      return field?.maxChars !== undefined
        ? `Il testo è troppo lungo: al massimo ${field.maxChars.toLocaleString("it-IT")} caratteri.`
        : "Il testo è troppo lungo.";
    case "InvalidCharacter":
      return field?.input === "multiline"
        ? "Contiene un carattere non ammesso, per esempio una tabulazione."
        : "Contiene un carattere non ammesso, per esempio una tabulazione o un a capo.";
    case "InvalidDate":
      return "La data non è valida.";
    case "InvalidIban":
      return "L'IBAN non è valido: controlla le due lettere del paese e le cifre.";
    case "InvalidBic":
      return "Il BIC/SWIFT deve avere 8 o 11 lettere e cifre.";
    case "InvalidChoice":
      return "Valore non previsto: scegline uno dall'elenco.";
    case "NotNormalized":
      return "Il testo è scritto in una forma che questa versione salva in modo diverso: riscrivilo.";
    case "NotAllowed":
      return "Questo campo non è previsto per questo tipo di voce.";
    case "Repeated":
      return "Questo campo è ripetuto.";
    default:
      return "Il valore non è valido.";
  }
}

export function lockReasonText(reason: LockReason): string {
  switch (reason) {
    case "manual":
      return "Cassaforte bloccata.";
    case "inactivity":
      return "Bloccata per inattività.";
    case "wake":
      return "Bloccata al risveglio del computer.";
    case "windowClosed":
      return "Bloccata alla chiusura della finestra.";
    case "error":
      return "Bloccata per sicurezza, dopo un errore interno.";
  }
}

/** L'esito del salvataggio fatto al blocco (§3.3), se c'era qualcosa da salvare. */
export function lockSaveText(save: LockSave): string | null {
  switch (save.result) {
    case "clean":
      return null;
    case "saved":
      return save.confirmed
        ? "Prima di bloccare ho salvato le ultime modifiche."
        : "Prima di bloccare ho salvato le ultime modifiche, ma il sistema non ha confermato la scrittura su disco.";
    case "failed":
      return `Prima di bloccare non sono riuscito a salvare le ultime modifiche, che sono andate perse. ${errorMessage(save.code)}`;
  }
}

// --- Copia di sicurezza (design della beta, §4.2) ---

/** Gli errori della copia: il nome che esiste già non è quello di una cassaforte. */
export function copyErrorMessage(code: string): string {
  if (code === "AlreadyExists") return "Esiste già qualcosa con questo nome: scegli un altro nome.";
  return errorMessage(code);
}

export const COPY_SAVING = "Sto salvando la copia…";

export function copySavedText(name: string): string {
  return `Copia salvata: «${name}». Si apre con la password attuale. Tienila su un disco esterno o su una chiavetta: una copia su questo Mac non lo protegge se si rompe.`;
}

export const COPY_NOT_CONFIRMED =
  "La copia è scritta, ma il disco non ha confermato la scrittura. Prima di staccarlo, espellilo dal Finder.";

/** Su exFAT e FAT32, per la copia o per la cassaforte appena creata (§4.9). */
export function permissionsText(what: "copia" | "cassaforte"): string {
  return `Su questo disco i permessi dei file non si applicano: chi usa questo Mac con un altro account può vedere e cancellare i file della ${what}, che restano cifrati.`;
}

export const CONFIG_NOT_SAVED =
  "Non sono riuscito a scrivere la configurazione dell'app: la cassaforte funziona, ma la prossima volta potrei non ricordarla.";

/** Sulla schermata di sblocco, se al blocco il modulo di modifica aveva modifiche. */
export const EDIT_LOST = "La modifica in corso non è stata salvata.";

export const UNSAVED_CHANGE =
  "La modifica è nella cassaforte aperta ma non è salvata su disco: riprovo al prossimo salvataggio e quando la blocchi.";
