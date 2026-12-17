// Tipi di voce e campi (design fase 1, §1.2 e §1.6). I codici sono quelli del formato dei
// record; le etichette in italiano stanno solo qui. I controlli sui valori li fa bp-core:
// l'interfaccia mostra soltanto l'errore che riceve.

import type { EntryRow, FieldClass } from "./api";

export type InputKind =
  | "text"
  | "multiline"
  | "date"
  | "choice"
  | "password"
  | "iban"
  | "email"
  | "tel";

export interface Choice {
  value: string;
  label: string;
}

export interface FieldDef {
  key: number;
  label: string;
  /** Con l'articolo, per i nomi accessibili dei pulsanti: "Mostra la password". */
  named: string;
  class: FieldClass;
  required: boolean;
  input: InputKind;
  /** Limite in caratteri: serve solo al messaggio d'errore. */
  maxChars?: number;
  choices?: readonly Choice[];
  hint?: string;
}

export type KindIcon = "chiave" | "documento" | "polizza" | "conto" | "contatto";

export interface KindDef {
  code: number;
  name: string;
  /** Nei filtri dell'elenco. */
  plural: string;
  description: string;
  icon: KindIcon;
  /** Nell'ordine del modulo: il titolo per primo, le note per ultime. */
  fields: readonly FieldDef[];
}

export const KEY_TITLE = 1;

const title = (label = "Titolo", hint?: string): FieldDef => ({
  key: KEY_TITLE,
  label,
  named: label === "Nome" ? "il nome" : "il titolo",
  class: "list",
  required: true,
  input: "text",
  maxChars: 200,
  hint,
});

const notes: FieldDef = {
  key: 2,
  label: "Note",
  named: "le note",
  class: "secret",
  required: false,
  input: "multiline",
  maxChars: 10_000,
};

export const DOCUMENT_TYPES: readonly Choice[] = [
  { value: "carta_identita", label: "Carta d'identità" },
  { value: "passaporto", label: "Passaporto" },
  { value: "patente", label: "Patente" },
  { value: "tessera_sanitaria", label: "Tessera sanitaria" },
  { value: "codice_fiscale", label: "Codice fiscale" },
  { value: "permesso_soggiorno", label: "Permesso di soggiorno" },
  { value: "altro", label: "Altro" },
];

export const POLICY_TYPES: readonly Choice[] = [
  { value: "auto", label: "Auto" },
  { value: "casa", label: "Casa" },
  { value: "vita", label: "Vita" },
  { value: "salute", label: "Salute" },
  { value: "viaggio", label: "Viaggio" },
  { value: "altro", label: "Altro" },
];

export const KINDS: readonly KindDef[] = [
  {
    code: 1,
    name: "Password",
    plural: "Password",
    description: "Accesso a un sito o a un servizio",
    icon: "chiave",
    fields: [
      title("Titolo", "Per esempio il nome del sito o del servizio."),
      {
        key: 10,
        label: "Nome utente o email",
        named: "il nome utente",
        class: "list",
        required: false,
        input: "email",
        maxChars: 500,
      },
      {
        key: 11,
        label: "Sito o servizio",
        named: "il sito",
        class: "detail",
        required: false,
        input: "text",
        maxChars: 500,
      },
      {
        key: 12,
        label: "Password",
        named: "la password",
        class: "secret",
        required: true,
        input: "password",
        maxChars: 1000,
      },
      notes,
    ],
  },
  {
    code: 2,
    name: "Documento",
    plural: "Documenti",
    description: "Identità e documenti di famiglia",
    icon: "documento",
    fields: [
      title("Titolo", "Per esempio: carta d'identità di Anna."),
      {
        key: 20,
        label: "Tipo di documento",
        named: "il tipo di documento",
        class: "list",
        required: true,
        input: "choice",
        choices: DOCUMENT_TYPES,
      },
      {
        key: 21,
        label: "Intestatario",
        named: "l'intestatario",
        class: "detail",
        required: false,
        input: "text",
        maxChars: 200,
      },
      {
        key: 22,
        label: "Numero",
        named: "il numero del documento",
        class: "secret",
        required: false,
        input: "text",
        maxChars: 100,
      },
      {
        key: 23,
        label: "Rilasciato da",
        named: "l'ente che l'ha rilasciato",
        class: "detail",
        required: false,
        input: "text",
        maxChars: 200,
      },
      {
        key: 24,
        label: "Data di rilascio",
        named: "la data di rilascio",
        class: "detail",
        required: false,
        input: "date",
      },
      {
        key: 25,
        label: "Scadenza",
        named: "la scadenza",
        class: "detail",
        required: false,
        input: "date",
      },
      notes,
    ],
  },
  {
    code: 3,
    name: "Polizza",
    plural: "Polizze",
    description: "Assicurazioni: auto, casa, vita, salute, viaggio",
    icon: "polizza",
    fields: [
      title("Titolo", "Per esempio: assicurazione dell'auto."),
      {
        key: 30,
        label: "Compagnia",
        named: "la compagnia",
        class: "list",
        required: false,
        input: "text",
        maxChars: 200,
      },
      {
        key: 31,
        label: "Tipo di polizza",
        named: "il tipo di polizza",
        class: "detail",
        required: false,
        input: "choice",
        choices: POLICY_TYPES,
      },
      {
        key: 32,
        label: "Numero di polizza",
        named: "il numero di polizza",
        class: "secret",
        required: false,
        input: "text",
        maxChars: 100,
      },
      {
        key: 33,
        label: "Contraente o assicurato",
        named: "il contraente",
        class: "detail",
        required: false,
        input: "text",
        maxChars: 200,
      },
      {
        key: 34,
        label: "Scadenza o rinnovo",
        named: "la scadenza",
        class: "detail",
        required: false,
        input: "date",
      },
      {
        key: 35,
        label: "Numero per i sinistri",
        named: "il numero per i sinistri",
        class: "detail",
        required: false,
        input: "tel",
        maxChars: 50,
      },
      notes,
    ],
  },
  {
    code: 4,
    name: "Conto bancario",
    plural: "Conti",
    description: "IBAN e dati del conto",
    icon: "conto",
    fields: [
      title("Titolo", "Per esempio: conto corrente di casa."),
      {
        key: 40,
        label: "Banca",
        named: "la banca",
        class: "list",
        required: false,
        input: "text",
        maxChars: 200,
      },
      {
        key: 41,
        label: "Intestatario",
        named: "l'intestatario",
        class: "detail",
        required: false,
        input: "text",
        maxChars: 200,
      },
      {
        key: 42,
        label: "IBAN",
        named: "l'IBAN",
        class: "secret",
        required: true,
        input: "iban",
        hint: "Gli spazi non contano: si tolgono al salvataggio.",
      },
      {
        key: 43,
        label: "BIC/SWIFT",
        named: "il BIC",
        class: "detail",
        required: false,
        input: "text",
        hint: "8 o 11 lettere e cifre.",
      },
      notes,
    ],
  },
  {
    code: 5,
    name: "Contatto di emergenza",
    plural: "Contatti",
    description: "Chi chiamare in caso di bisogno",
    icon: "contatto",
    fields: [
      title("Nome", "Il nome della persona."),
      {
        key: 50,
        label: "Relazione",
        named: "la relazione",
        class: "list",
        required: false,
        input: "text",
        maxChars: 100,
        hint: "Per esempio: sorella, medico di famiglia.",
      },
      {
        key: 51,
        label: "Telefono",
        named: "il telefono",
        class: "detail",
        required: false,
        input: "tel",
        maxChars: 50,
      },
      {
        key: 52,
        label: "Email",
        named: "l'email",
        class: "detail",
        required: false,
        input: "email",
        maxChars: 200,
      },
      {
        key: 53,
        label: "Indirizzo",
        named: "l'indirizzo",
        class: "detail",
        required: false,
        input: "text",
        maxChars: 500,
      },
      notes,
    ],
  },
];

export function kindOf(code: number): KindDef | undefined {
  return KINDS.find((k) => k.code === code);
}

export function fieldOf(kind: KindDef, key: number): FieldDef | undefined {
  return kind.fields.find((f) => f.key === key);
}

const ISO_DATE = /^(\d{4})-(\d{2})-(\d{2})$/;

/** Un valore di classe elenco o dettaglio come si mostra: etichetta delle scelte, date in
 *  forma italiana. Un valore sconosciuto si mostra così com'è, sempre come testo. */
export function displayValue(field: FieldDef | undefined, value: string): string {
  if (field?.choices) {
    return field.choices.find((c) => c.value === value)?.label ?? value;
  }
  if (field?.input === "date") {
    const m = ISO_DATE.exec(value);
    if (m) return `${m[3]}/${m[2]}/${m[1]}`;
  }
  return value;
}

/** Il titolo di una voce; manca solo in una voce da verificare. */
export function titleText(title: string | null): string {
  return title ?? "(senza titolo)";
}

/** Il sottotitolo di una riga, con l'etichetta al posto del codice delle scelte. */
export function subtitleText(row: EntryRow): string | null {
  if (row.subtitle === null) return null;
  const kind = kindOf(row.kind);
  const field = kind?.fields.find((f) => f.class === "list" && f.key !== KEY_TITLE);
  return displayValue(field, row.subtitle);
}

/** Una data in secondi Unix, per esteso: "17 dicembre 2026". */
export function longDate(seconds: number): string {
  return new Date(seconds * 1000).toLocaleDateString("it-IT", {
    day: "numeric",
    month: "long",
    year: "numeric",
  });
}
