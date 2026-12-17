// Un campo segreto nel dettaglio di una voce, con "Mostra" e "Copia" (design fase 1, §5.3 e
// §5.4).
//
// Le regole stanno qui:
// - il valore arriva solo con "Mostra", un campo alla volta, e si scrive direttamente nel DOM
//   con `textContent`: mai nello stato di React, mai come HTML;
// - si cancella dopo 20 secondi, con "Nascondi", quando si chiude la voce e al blocco, perché
//   in tutti questi casi il componente si smonta;
// - "Copia" non porta il valore nell'interfaccia: lo copia il Rust.

import { useEffect, useRef, useState } from "react";
import { api } from "./api";
import type { FieldDef } from "./voci";

export const REVEAL_SECONDS = 20;

interface Props {
  entryId: string;
  field: FieldDef;
  onCopied: (field: FieldDef) => void;
  onError: (err: unknown) => void;
}

export function ValoreSegreto({ entryId, field, onCopied, onError }: Props) {
  const valueRef = useRef<HTMLSpanElement>(null);
  const timerRef = useRef<number | undefined>(undefined);
  const [shown, setShown] = useState(false);
  const [busy, setBusy] = useState(false);

  function hide() {
    window.clearTimeout(timerRef.current);
    if (valueRef.current) valueRef.current.textContent = "";
    setShown(false);
  }

  useEffect(
    () => () => {
      window.clearTimeout(timerRef.current);
      if (valueRef.current) valueRef.current.textContent = "";
    },
    [],
  );

  async function reveal() {
    if (busy) return;
    setBusy(true);
    try {
      const value = await api.fieldReveal(entryId, field.key);
      if (!valueRef.current) return;
      valueRef.current.textContent = value ?? "";
      setShown(true);
      window.clearTimeout(timerRef.current);
      timerRef.current = window.setTimeout(hide, REVEAL_SECONDS * 1000);
    } catch (err) {
      onError(err);
    } finally {
      setBusy(false);
    }
  }

  async function copy() {
    try {
      await api.fieldCopy(entryId, field.key);
      onCopied(field);
    } catch (err) {
      onError(err);
    }
  }

  return (
    <div className="segreto">
      <span
        ref={valueRef}
        className={field.input === "multiline" ? "valore valore-righe" : "valore"}
        hidden={!shown}
      />
      {!shown && (
        <span className="mascherato">
          <span aria-hidden="true">••••••••</span>
          <span className="sr-only">nascosto</span>
        </span>
      )}
      <span className="segreto-azioni">
        <button
          type="button"
          className="piccolo"
          onClick={shown ? hide : reveal}
          aria-label={`${shown ? "Nascondi" : "Mostra"} ${field.named}`}
        >
          {shown ? "Nascondi" : "Mostra"}
        </button>
        <button
          type="button"
          className="piccolo"
          onClick={copy}
          aria-label={`Copia ${field.named}`}
        >
          Copia
        </button>
      </span>
      {shown && (
        <span className="aiuto">Si nasconde da solo dopo {REVEAL_SECONDS} secondi.</span>
      )}
    </div>
  );
}
