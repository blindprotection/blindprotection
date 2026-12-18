// Il modulo di una voce, comune ad "Aggiungi voce" e a "Modifica" (design della beta, §2.3).
//
// I campi non sono controllati, come in tutta l'interfaccia (design fase 1, §5.1): i valori
// si leggono dai campi solo al salvataggio e vanno direttamente al comando. Per capire se ci
// sono modifiche, i campi di elenco e di dettaglio si confrontano con il valore che il campo
// mostrava all'apertura; dei campi segreti si guarda solo se sono vuoti (§2.5).

import {
  useEffect,
  useRef,
  useState,
  type FormEvent,
  type KeyboardEvent,
  type MutableRefObject,
  type ReactNode,
} from "react";
import { commandError, type EntryDetail, type FieldInput } from "./api";
import { CampoVoce, type FieldElement } from "./CampoVoce";
import { problemMessage } from "./messaggi";
import { fieldOf, type FieldDef, type KindDef } from "./voci";

/** Il modulo di modifica visto da fuori: il blocco e il cambio di voce lo interrogano. */
export interface EditGuard {
  /** Ci sono modifiche non salvate. */
  dirty: () => boolean;
  /** Mostra la conferma; `proceed` parte solo con "Annulla le modifiche". */
  confirm: (proceed: () => void) => void;
}

/** I campi da mandare al comando e quelli da svuotare. */
export interface Changes {
  fields: FieldInput[];
  clear: number[];
}

interface Props {
  kind: KindDef;
  idPrefix: string;
  /** Il contenuto del titolo del modulo, che riceve il fuoco all'apertura. */
  heading: ReactNode;
  headingId: string;
  /** La voce da modificare; senza, il modulo aggiunge una voce nuova. */
  current?: EntryDetail;
  /** Pulsanti in più tra "Salva" e "Annulla", per esempio "Cambia tipo". */
  extraActions?: ReactNode;
  /** Salva le modifiche; un errore `Invalid` lo mostra il modulo, gli altri `onFailed`. */
  onSave: (changes: Changes) => Promise<void>;
  /** Solo nella modifica: non c'era niente da salvare. */
  onNothingToSave?: () => void;
  onCancel: () => void;
  onFailed: (err: unknown) => void;
  /** Solo nella modifica: dove il modulo si fa trovare dal blocco e dal cambio di voce. */
  guard?: MutableRefObject<EditGuard | null>;
}

export function ModuloVoce({
  kind,
  idPrefix,
  heading,
  headingId,
  current,
  extraActions,
  onSave,
  onNothingToSave,
  onCancel,
  onFailed,
  guard,
}: Props) {
  const formRef = useRef<HTMLFormElement>(null);
  const headingRef = useRef<HTMLHeadingElement>(null);
  const keepEditingRef = useRef<HTMLButtonElement>(null);
  const fieldsRef = useRef(new Map<number, FieldElement>());
  // Il valore mostrato all'apertura dai campi di elenco e di dettaglio; mai i segreti.
  const initialRef = useRef(new Map<number, string>());
  const clearedRef = useRef(new Set<number>());
  const proceedRef = useRef<(() => void) | null>(null);
  const returnFocusRef = useRef<HTMLElement | null>(null);
  const [cleared, setCleared] = useState<ReadonlySet<number>>(new Set());
  const [errors, setErrors] = useState<Record<number, string>>({});
  const [summary, setSummary] = useState<string | null>(null);
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);

  const editing = current !== undefined;
  const filled = (key: number) => current?.fields.find((f) => f.key === key)?.filled ?? false;
  const problem = (key: number) => current?.problems.find((p) => p.key === key)?.problem;

  useEffect(() => {
    for (const field of kind.fields) {
      const el = fieldsRef.current.get(field.key);
      if (field.class !== "secret" && el) initialRef.current.set(field.key, el.value);
    }
    headingRef.current?.focus();
  }, [kind]);

  // Il fuoco va sul primo campo con un errore, dopo che l'errore è comparso (§6.5).
  useEffect(() => {
    const first = kind.fields.find((f) => errors[f.key] !== undefined);
    if (first) fieldsRef.current.get(first.key)?.focus();
  }, [errors, kind]);

  useEffect(() => {
    if (confirming) keepEditingRef.current?.focus();
  }, [confirming]);

  /** Che cosa è cambiato rispetto all'apertura del modulo (§2.4). */
  function changes(): Changes {
    const result: Changes = { fields: [], clear: [] };
    for (const field of kind.fields) {
      const el = fieldsRef.current.get(field.key);
      const value = el?.value ?? "";
      if (field.class === "secret") {
        if (clearedRef.current.has(field.key)) result.clear.push(field.key);
        else if (value !== "") result.fields.push({ key: field.key, value });
      } else if (value !== (initialRef.current.get(field.key) ?? "")) {
        if (value === "") result.clear.push(field.key);
        else result.fields.push({ key: field.key, value });
      }
    }
    return result;
  }

  function dirty(): boolean {
    const c = changes();
    return c.fields.length > 0 || c.clear.length > 0;
  }

  function askToDiscard(proceed: () => void) {
    proceedRef.current = proceed;
    const active = document.activeElement;
    returnFocusRef.current =
      active instanceof HTMLElement && formRef.current?.contains(active) ? active : null;
    setConfirming(true);
  }

  // Il blocco e il cambio di voce trovano il modulo qui finché è aperto.
  const latest = useRef({ dirty, askToDiscard });
  useEffect(() => {
    latest.current = { dirty, askToDiscard };
  });
  useEffect(() => {
    if (!guard) return;
    const own: EditGuard = {
      dirty: () => latest.current.dirty(),
      confirm: (proceed) => latest.current.askToDiscard(proceed),
    };
    guard.current = own;
    return () => {
      if (guard.current === own) guard.current = null;
    };
  }, [guard]);

  function cancel() {
    if (editing && dirty()) askToDiscard(onCancel);
    else onCancel();
  }

  function keepEditing() {
    proceedRef.current = null;
    setConfirming(false);
    const target = returnFocusRef.current;
    // Il modulo torna dopo il render, con i pulsanti al posto della conferma.
    window.setTimeout(() => {
      if (target?.isConnected && !(target as HTMLInputElement).disabled) target.focus();
      else headingRef.current?.focus();
    }, 0);
  }

  function discard() {
    const proceed = proceedRef.current;
    proceedRef.current = null;
    setConfirming(false);
    proceed?.();
  }

  function toggleClear(field: FieldDef, on: boolean) {
    const next = new Set(clearedRef.current);
    if (on) {
      next.add(field.key);
      // Il valore scritto nel campo non serve più: non resta nella pagina.
      const el = fieldsRef.current.get(field.key);
      if (el) el.value = "";
    } else {
      next.delete(field.key);
    }
    clearedRef.current = next;
    setCleared(next);
  }

  // Esc solo nella modifica: in "Aggiungi voce" si esce con "Annulla".
  function onKeyDown(event: KeyboardEvent) {
    if (!editing || event.key !== "Escape" || event.defaultPrevented) return;
    event.preventDefault();
    if (confirming) keepEditing();
    else cancel();
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (busy) return;
    const c = changes();
    if (editing && c.fields.length === 0 && c.clear.length === 0) {
      onNothingToSave?.();
      return;
    }
    setBusy(true);
    setErrors({});
    setSummary(null);
    try {
      await onSave(c);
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
      // I campi segreti si svuotano anche con un errore: l'utente li riscrive. Le caselle
      // "Svuota" restano come sono.
      for (const field of kind.fields) {
        const el = fieldsRef.current.get(field.key);
        if (field.class === "secret" && el) el.value = "";
      }
      setBusy(false);
    }
  }

  return (
    <form
      ref={formRef}
      noValidate
      onSubmit={submit}
      onKeyDown={onKeyDown}
      aria-busy={busy}
      aria-labelledby={headingId}
    >
      <h2 id={headingId} ref={headingRef} tabIndex={-1}>
        {heading}
      </h2>
      {summary && (
        <p className="riquadro errore" role="alert">
          {summary}
        </p>
      )}
      {kind.fields.map((field) => {
        const secret = field.class === "secret";
        const isFilled = filled(field.key);
        const code = problem(field.key);
        const clearId = `${idPrefix}-${field.key}-svuota`;
        return (
          <CampoVoce
            key={field.key}
            field={field}
            idPrefix={idPrefix}
            inputRef={(el) => {
              if (el) fieldsRef.current.set(field.key, el);
              else fieldsRef.current.delete(field.key);
            }}
            defaultValue={
              editing && !secret
                ? (current?.fields.find((f) => f.key === field.key)?.value ?? undefined)
                : undefined
            }
            extraHint={
              editing && secret
                ? isFilled
                  ? "Compilato: lascia vuoto per non cambiarlo."
                  : "Non compilato."
                : undefined
            }
            problem={code ? problemMessage(code, field) : undefined}
            error={errors[field.key]}
            disabled={cleared.has(field.key)}
            after={
              editing && secret && isFilled && !field.required ? (
                <div className="spunta">
                  <input
                    id={clearId}
                    type="checkbox"
                    checked={cleared.has(field.key)}
                    onChange={(e) => toggleClear(field, e.currentTarget.checked)}
                  />
                  <label htmlFor={clearId}>Svuota «{field.label}»</label>
                </div>
              ) : undefined
            }
          />
        );
      })}
      {confirming ? (
        <div className="riquadro avviso conferma" role="group" aria-labelledby={`${idPrefix}-conferma`}>
          <p id={`${idPrefix}-conferma`}>Annullare le modifiche? Quello che hai scritto si perde.</p>
          <div className="azioni">
            <button type="button" onClick={discard}>
              Annulla le modifiche
            </button>
            <button ref={keepEditingRef} type="button" className="primario" onClick={keepEditing}>
              Continua a modificare
            </button>
          </div>
        </div>
      ) : (
        <div className="azioni">
          <button type="submit" className="primario" aria-disabled={busy || undefined}>
            Salva
          </button>
          {extraActions}
          <button type="button" onClick={cancel}>
            Annulla
          </button>
        </div>
      )}
      <p className="stato" role="status">
        {busy ? "Sto salvando…" : ""}
      </p>
    </form>
  );
}
