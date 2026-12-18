// Il campo per la password principale e per ogni campo segreto (design fase 1, §5.1 e §5.4).
//
// Le regole stanno qui:
// - il campo non è controllato: niente `value` né `onChange` di React, quindi il valore non
//   entra mai nello stato. Chi usa il campo lo legge dal ref al momento dell'invio, lo passa
//   direttamente al comando e lo svuota in un `finally`, anche se il comando fallisce;
// - niente completamento automatico, correzione, maiuscole automatiche né controllo
//   ortografico, perché le tastiere non imparino i segreti e il webview non offra di salvarli;
// - nessun controllo dal vivo: le regole le controlla il Rust all'invio.

import type { FormEvent, ReactNode } from "react";
import { Icona } from "./Icone";

export type SecretKind = "password" | "text" | "multiline" | "iban";

export type SecretElement = HTMLInputElement | HTMLTextAreaElement;

interface Props {
  id: string;
  label: string;
  kind: SecretKind;
  inputRef: (element: SecretElement | null) => void;
  required?: boolean;
  hint?: string;
  error?: string;
  /** Altri elementi che descrivono il campo, per esempio un errore comune a due campi. */
  describedBy?: string;
  /** L'errore si annuncia da solo: per i moduli con un solo errore possibile, senza riepilogo. */
  announceError?: boolean;
  /** Il problema di un campo in una voce da verificare. */
  problem?: string;
  disabled?: boolean;
  /** Dopo il campo, per esempio la casella "Svuota". */
  after?: ReactNode;
}

export function CampoSegreto({
  id,
  label,
  kind,
  inputRef,
  required,
  hint,
  error,
  describedBy,
  announceError,
  problem,
  disabled,
  after,
}: Props) {
  const hintId = hint ? `${id}-aiuto` : undefined;
  const problemId = problem ? `${id}-problema` : undefined;
  const errorId = error ? `${id}-errore` : undefined;
  const described =
    [hintId, problemId, errorId, describedBy].filter(Boolean).join(" ") || undefined;
  const common = {
    id,
    disabled,
    autoComplete: "off",
    autoCorrect: "off",
    autoCapitalize: "off",
    spellCheck: false,
    "aria-required": required || undefined,
    "aria-invalid": error ? true : undefined,
    "aria-describedby": described,
  } as const;

  return (
    <div className="campo">
      <label htmlFor={id}>
        {label}
        {required && <span className="obbligatorio"> (obbligatorio)</span>}
      </label>
      {hint && (
        <p id={hintId} className="aiuto">
          {hint}
        </p>
      )}
      {kind === "multiline" ? (
        <textarea ref={inputRef} rows={4} {...common} />
      ) : (
        <input
          ref={inputRef}
          type={kind === "password" ? "password" : "text"}
          onInput={kind === "iban" ? groupIban : undefined}
          {...common}
        />
      )}
      {problem && (
        <p id={problemId} className="problema">
          <Icona name="avviso" /> {problem}
        </p>
      )}
      {error && (
        <p id={errorId} className="errore-campo" role={announceError ? "alert" : undefined}>
          {error}
        </p>
      )}
      {after}
    </div>
  );
}

/** L'IBAN a gruppi di quattro mentre si scrive (§6.4). Lavora solo sul campo, senza stato di
 *  React; gli spazi li toglie il Rust al salvataggio. */
function groupIban(event: FormEvent<HTMLInputElement>) {
  const input = event.currentTarget;
  const caret = input.selectionStart ?? input.value.length;
  const beforeCaret = input.value.slice(0, caret).replace(/\s/g, "").length;
  const grouped = input.value.replace(/\s/g, "").replace(/(.{4})(?=.)/g, "$1 ");
  if (grouped === input.value) return;
  input.value = grouped;
  // Il cursore resta dopo lo stesso numero di caratteri, spazi esclusi.
  let position = 0;
  for (let seen = 0; position < grouped.length && seen < beforeCaret; position++) {
    if (grouped[position] !== " ") seen++;
  }
  input.setSelectionRange(position, position);
}
