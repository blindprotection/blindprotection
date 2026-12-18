// "Aggiungi voce" (design fase 1, §6.4): prima il tipo, poi il modulo, che è lo stesso di
// "Modifica" (design della beta, §2.3). I controlli li fa bp-core: gli errori arrivano con la
// chiave del campo e compaiono sotto il campo giusto.

import { useEffect, useRef, useState } from "react";
import { api, type EntryResult } from "./api";
import { Icona } from "./Icone";
import { ModuloVoce } from "./ModuloVoce";
import { KINDS, type KindDef } from "./voci";

interface Props {
  onCancel: () => void;
  onAdded: (result: EntryResult) => void;
  onFailed: (err: unknown) => void;
}

export function AggiungiVoce({ onCancel, onAdded, onFailed }: Props) {
  const headingRef = useRef<HTMLHeadingElement>(null);
  const [kind, setKind] = useState<KindDef | null>(null);

  useEffect(() => {
    if (!kind) headingRef.current?.focus();
  }, [kind]);

  if (!kind) {
    return (
      <section className="aggiungi" aria-labelledby="titolo-aggiungi">
        <h2 id="titolo-aggiungi" ref={headingRef} tabIndex={-1}>
          Che cosa vuoi aggiungere?
        </h2>
        <ul className="scelta-tipo">
          {KINDS.map((k) => (
            <li key={k.code}>
              <button type="button" className="tipo-grande" onClick={() => setKind(k)}>
                <Icona name={k.icon} />
                <span className="tipo-nome">{k.name}</span>
                <span className="tipo-descrizione">{k.description}</span>
              </button>
            </li>
          ))}
        </ul>
        <div className="azioni">
          <button type="button" onClick={onCancel}>
            Annulla
          </button>
        </div>
      </section>
    );
  }

  return (
    <section className="aggiungi">
      <ModuloVoce
        key={kind.code}
        kind={kind}
        idPrefix="nuova"
        headingId="titolo-aggiungi"
        heading={
          <>
            <Icona name={kind.icon} /> Nuova voce: {kind.name}
          </>
        }
        // I valori vanno direttamente dai campi al comando (§5.1).
        onSave={async ({ fields }) => onAdded(await api.entryAdd(kind.code, fields))}
        onCancel={onCancel}
        onFailed={onFailed}
        extraActions={
          <button type="button" onClick={() => setKind(null)}>
            Cambia tipo
          </button>
        }
      />
    </section>
  );
}
