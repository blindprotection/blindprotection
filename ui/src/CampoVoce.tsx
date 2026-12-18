// Un campo di una voce nel modulo (§6.4, e "Modifica" nel design della beta, §2.3) o nella
// correzione di una voce da verificare (§6.3).
// I campi segreti passano per `CampoSegreto`; gli altri sono campi normali, non controllati
// anche loro, così il modulo si legge in un solo modo al momento dell'invio.

import type { ReactNode } from "react";
import { CampoSegreto, type SecretKind } from "./CampoSegreto";
import { Icona } from "./Icone";
import type { FieldDef } from "./voci";

export type FieldElement = HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement;

interface Props {
  field: FieldDef;
  idPrefix: string;
  inputRef: (element: FieldElement | null) => void;
  error?: string;
  /** Il valore attuale, solo per i campi che non sono segreti. */
  defaultValue?: string;
  /** Un aiuto in più, dopo quello del campo. */
  extraHint?: string;
  /** Il problema del campo in una voce da verificare. */
  problem?: string;
  /** Solo per i campi segreti: il campo spento dalla casella "Svuota". */
  disabled?: boolean;
  /** Dopo il campo, per esempio la casella "Svuota". */
  after?: ReactNode;
}

export function CampoVoce({
  field,
  idPrefix,
  inputRef,
  error,
  defaultValue,
  extraHint,
  problem,
  disabled,
  after,
}: Props) {
  const id = `${idPrefix}-${field.key}`;
  const hint = [field.hint, extraHint].filter(Boolean).join(" ") || undefined;

  if (field.class === "secret") {
    return (
      <CampoSegreto
        id={id}
        label={field.label}
        kind={secretKind(field)}
        inputRef={inputRef}
        required={field.required}
        hint={hint}
        error={error}
        problem={problem}
        disabled={disabled}
        after={after}
      />
    );
  }

  const hintId = hint ? `${id}-aiuto` : undefined;
  const problemId = problem ? `${id}-problema` : undefined;
  const errorId = error ? `${id}-errore` : undefined;
  const common = {
    id,
    "aria-required": field.required || undefined,
    "aria-invalid": error ? true : undefined,
    "aria-describedby": [hintId, problemId, errorId].filter(Boolean).join(" ") || undefined,
  } as const;

  let control;
  if (field.input === "choice") {
    const choices = field.choices ?? [];
    const unknown = defaultValue && !choices.some((c) => c.value === defaultValue);
    control = (
      <select ref={inputRef} defaultValue={defaultValue ?? ""} {...common}>
        <option value="">{field.required ? "Scegli…" : "Nessuno"}</option>
        {choices.map((c) => (
          <option key={c.value} value={c.value}>
            {c.label}
          </option>
        ))}
        {unknown && <option value={defaultValue}>{defaultValue}</option>}
      </select>
    );
  } else {
    const plain = field.input === "email" || field.input === "tel";
    control = (
      <input
        ref={inputRef}
        type={field.input === "date" ? "date" : "text"}
        inputMode={field.input === "email" ? "email" : field.input === "tel" ? "tel" : undefined}
        defaultValue={defaultValue}
        autoComplete="off"
        autoCapitalize={plain ? "off" : undefined}
        spellCheck={plain ? false : undefined}
        {...common}
      />
    );
  }

  return (
    <div className="campo">
      <label htmlFor={id}>
        {field.label}
        {field.required && <span className="obbligatorio"> (obbligatorio)</span>}
      </label>
      {hint && (
        <p id={hintId} className="aiuto">
          {hint}
        </p>
      )}
      {control}
      {problem && (
        <p id={problemId} className="problema">
          <Icona name="avviso" /> {problem}
        </p>
      )}
      {error && (
        <p id={errorId} className="errore-campo">
          {error}
        </p>
      )}
      {after}
    </div>
  );
}

function secretKind(field: FieldDef): SecretKind {
  switch (field.input) {
    case "password":
      return "password";
    case "multiline":
      return "multiline";
    case "iban":
      return "iban";
    default:
      return "text";
  }
}
