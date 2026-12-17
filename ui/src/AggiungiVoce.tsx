// "Aggiungi voce" (design fase 1, §6.4): prima il tipo, poi il modulo. I controlli li fa
// bp-core: gli errori arrivano con la chiave del campo e compaiono sotto il campo giusto.

import { useEffect, useRef, useState, type FormEvent } from "react";
import { api, commandError, type EntryResult } from "./api";
import { CampoVoce, type FieldElement } from "./CampoVoce";
import { Icona } from "./Icone";
import { problemMessage } from "./messaggi";
import { KINDS, fieldOf, type KindDef } from "./voci";

interface Props {
  onCancel: () => void;
  onAdded: (result: EntryResult) => void;
  onFailed: (err: unknown) => void;
}

export function AggiungiVoce({ onCancel, onAdded, onFailed }: Props) {
  const headingRef = useRef<HTMLHeadingElement>(null);
  const fieldsRef = useRef(new Map<number, FieldElement>());
  const [kind, setKind] = useState<KindDef | null>(null);
  const [errors, setErrors] = useState<Record<number, string>>({});
  const [summary, setSummary] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    headingRef.current?.focus();
  }, [kind]);

  // Il fuoco va sul primo campo con un errore, dopo che l'errore è comparso (§6.5).
  useEffect(() => {
    const first = kind?.fields.find((f) => errors[f.key] !== undefined);
    if (first) fieldsRef.current.get(first.key)?.focus();
  }, [errors, kind]);

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!kind || busy) return;
    setBusy(true);
    setErrors({});
    setSummary(null);
    try {
      // I valori si leggono dai campi solo adesso e vanno direttamente al comando (§5.1).
      onAdded(
        await api.entryAdd(
          kind.code,
          kind.fields.flatMap((f) => {
            const el = fieldsRef.current.get(f.key);
            return el && el.value !== "" ? [{ key: f.key, value: el.value }] : [];
          }),
        ),
      );
    } catch (err) {
      const e = commandError(err);
      if (e.code === "Invalid" && e.fields && e.fields.length > 0) {
        const next: Record<number, string> = {};
        for (const issue of e.fields) {
          next[issue.key] = problemMessage(issue.problem, fieldOf(kind, issue.key));
        }
        const count = e.fields.length;
        setSummary(
          count === 1
            ? "Un campo non va bene: lo trovi segnalato sotto il campo."
            : `${count} campi non vanno bene: li trovi segnalati sotto ciascun campo.`,
        );
        setErrors(next);
      } else {
        onFailed(err);
      }
    } finally {
      // I campi segreti si svuotano anche con un errore: l'utente li riscrive.
      for (const f of kind.fields) {
        const el = fieldsRef.current.get(f.key);
        if (f.class === "secret" && el) el.value = "";
      }
      setBusy(false);
    }
  }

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
    <section className="aggiungi" aria-labelledby="titolo-aggiungi">
      <form noValidate onSubmit={submit} aria-busy={busy}>
        <h2 id="titolo-aggiungi" ref={headingRef} tabIndex={-1}>
          <Icona name={kind.icon} /> Nuova voce: {kind.name}
        </h2>
        {summary && (
          <p className="riquadro errore" role="alert">
            {summary}
          </p>
        )}
        {kind.fields.map((field) => (
          <CampoVoce
            key={field.key}
            field={field}
            idPrefix="nuova"
            inputRef={(el) => {
              if (el) fieldsRef.current.set(field.key, el);
              else fieldsRef.current.delete(field.key);
            }}
            error={errors[field.key]}
          />
        ))}
        <div className="azioni">
          <button type="submit" className="primario" aria-disabled={busy || undefined}>
            Salva
          </button>
          <button
            type="button"
            onClick={() => {
              setErrors({});
              setSummary(null);
              setKind(null);
            }}
          >
            Cambia tipo
          </button>
          <button type="button" onClick={onCancel}>
            Annulla
          </button>
        </div>
        <p className="stato" role="status">
          {busy ? "Sto salvando…" : ""}
        </p>
      </form>
    </section>
  );
}
