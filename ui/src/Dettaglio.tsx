// Il dettaglio di una voce (design fase 1, §6.3): i campi di classe dettaglio, i segreti
// nascosti con "Mostra" e "Copia", "Elimina" con conferma. Per una voce da verificare, sotto
// ogni campo segnalato c'è il problema e si corregge un campo alla volta. "Modifica" apre il
// modulo della voce al posto del dettaglio (design della beta, §2).

import {
  useEffect,
  useRef,
  useState,
  type FormEvent,
  type KeyboardEvent,
  type MutableRefObject,
} from "react";
import {
  api,
  commandError,
  type EntryDetail,
  type EntryResult,
  type SaveReport,
} from "./api";
import { CampoVoce, type FieldElement } from "./CampoVoce";
import { Icona } from "./Icone";
import { problemMessage } from "./messaggi";
import { ModuloVoce, type Changes, type EditGuard } from "./ModuloVoce";
import { ValoreSegreto } from "./ValoreSegreto";
import {
  KEY_TITLE,
  displayValue,
  kindOf,
  longDate,
  titleText,
  type FieldDef,
} from "./voci";

interface Props {
  id: string;
  /** Dove il modulo di modifica si fa trovare dal blocco e dal cambio di voce. */
  guard: MutableRefObject<EditGuard | null>;
  onClose: () => void;
  onDeleted: (report: SaveReport) => void;
  onUpdated: (result: EntryResult) => void;
  onCopied: (field: FieldDef) => void;
  onError: (err: unknown) => void;
}

export function Dettaglio({ id, guard, onClose, onDeleted, onUpdated, onCopied, onError }: Props) {
  const headingRef = useRef<HTMLHeadingElement>(null);
  const editRef = useRef<HTMLButtonElement>(null);
  const deleteRef = useRef<HTMLButtonElement>(null);
  const cancelRef = useRef<HTMLButtonElement>(null);
  const [detail, setDetail] = useState<EntryDetail | null>(null);
  const [confirming, setConfirming] = useState(false);
  const [editing, setEditing] = useState<number | null>(null);
  const [modifying, setModifying] = useState(false);
  const [message, setMessage] = useState("");
  const [focusAfter, setFocusAfter] = useState<"heading" | "edit" | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let active = true;
    api
      .entryGet(id)
      .then((d) => {
        if (active) setDetail(d);
      })
      .catch((err) => {
        if (active) onError(err);
      });
    return () => {
      active = false;
    };
    // onError cambia a ogni render del genitore: la voce si carica solo quando cambia l'id.
  }, [id]);

  const loaded = detail !== null;
  useEffect(() => {
    if (loaded) headingRef.current?.focus();
  }, [loaded]);

  useEffect(() => {
    if (confirming) cancelRef.current?.focus();
  }, [confirming]);

  // Chiuso il modulo, il fuoco va al titolo dopo un salvataggio, a "Modifica" con "Annulla".
  useEffect(() => {
    if (modifying || focusAfter === null) return;
    (focusAfter === "edit" ? editRef : headingRef).current?.focus();
    setFocusAfter(null);
  }, [modifying, focusAfter]);

  if (!detail) {
    return (
      <section className="dettaglio" aria-busy="true">
        <p className="stato">Apro la voce…</p>
      </section>
    );
  }

  const kind = kindOf(detail.kind);
  const value = (key: number) => detail.fields.find((f) => f.key === key);
  const problem = (key: number) => detail.problems.find((p) => p.key === key)?.problem;
  const title = titleText(value(KEY_TITLE)?.value ?? null);
  const fields = (kind?.fields ?? []).filter(
    (f) => f.key !== KEY_TITLE && (value(f.key)?.filled || problem(f.key)),
  );
  const titleField = kind?.fields.find((f) => f.key === KEY_TITLE);

  function onKeyDown(event: KeyboardEvent) {
    if (event.key === "Escape" && !event.defaultPrevented) {
      event.preventDefault();
      onClose();
    }
  }

  function cancelDelete() {
    setConfirming(false);
    // Il pulsante "Elimina" torna dopo il render.
    window.setTimeout(() => deleteRef.current?.focus(), 0);
  }

  async function remove() {
    if (busy) return;
    setBusy(true);
    try {
      onDeleted(await api.entryDelete(id));
    } catch (err) {
      setConfirming(false);
      onError(err);
    } finally {
      setBusy(false);
    }
  }

  async function corrected(result: EntryResult) {
    setEditing(null);
    onUpdated(result);
    try {
      setDetail(await api.entryGet(id));
      headingRef.current?.focus();
    } catch (err) {
      onError(err);
    }
  }

  function startModify() {
    setEditing(null);
    setConfirming(false);
    setMessage("");
    setModifying(true);
  }

  /** Chiude il modulo; dopo un salvataggio la voce si ricarica. */
  async function endModify(focus: "heading" | "edit", text: string, reload: boolean) {
    if (reload) {
      try {
        setDetail(await api.entryGet(id));
      } catch (err) {
        onError(err);
      }
    }
    setModifying(false);
    setMessage(text);
    setFocusAfter(focus);
  }

  async function saveModify({ fields, clear }: Changes) {
    let result: EntryResult;
    try {
      result = await api.entryUpdate(id, fields, clear);
    } catch (err) {
      // Con una modifica rimasta da salvare la voce è già cambiata nella cassaforte aperta:
      // il modulo si chiude e il dettaglio mostra i valori nuovi. L'errore lo mostra la
      // cassaforte, come per gli altri comandi.
      if (commandError(err).unsaved) void endModify("heading", "", true);
      throw err;
    }
    onUpdated(result);
    await endModify("heading", "Modifiche salvate.", true);
  }

  /** Il problema di un campo segnalato e la sua correzione. Per il titolo, che non ha
   *  un'etichetta sua nel dettaglio, il messaggio dice di quale campo si tratta. */
  function renderProblem(field: FieldDef, named = false) {
    const code = problem(field.key);
    if (!code) return null;
    return (
      <>
        <p className="problema">
          <Icona name="avviso" />{" "}
          {named ? `${field.label}: ${lowerFirst(problemMessage(code, field))}` : problemMessage(code, field)}
        </p>
        {editing === field.key ? (
          <Correzione
            entryId={id}
            field={field}
            current={value(field.key)?.value ?? undefined}
            onDone={corrected}
            onCancel={() => setEditing(null)}
            onError={onError}
          />
        ) : (
          <button
            type="button"
            className="piccolo"
            onClick={() => setEditing(field.key)}
            aria-label={`Correggi ${field.named}`}
          >
            Correggi
          </button>
        )}
      </>
    );
  }

  // Lo stesso elemento nelle due viste, grazie alla chiave: così i lettori di schermo
  // annunciano il messaggio che compare quando il modulo si chiude.
  const status = (
    <p key="stato" className="stato" role="status">
      {message}
    </p>
  );

  if (modifying && kind) {
    return (
      <section className="dettaglio" aria-labelledby="titolo-modifica">
        <p className="sopratitolo">
          <Icona name={kind.icon} /> {kind.name}
        </p>
        <ModuloVoce
          kind={kind}
          idPrefix="modifica"
          headingId="titolo-modifica"
          heading={value(KEY_TITLE)?.value ? `Modifica: «${title}»` : "Modifica: voce senza titolo"}
          current={detail}
          guard={guard}
          onSave={saveModify}
          onNothingToSave={() => void endModify("heading", "Nessuna modifica da salvare.", false)}
          onCancel={() => void endModify("edit", "", false)}
          onFailed={onError}
        />
        {status}
      </section>
    );
  }

  return (
    <section className="dettaglio" aria-labelledby="titolo-voce" onKeyDown={onKeyDown}>
      <div className="dettaglio-testa">
        <p className="sopratitolo">
          {kind && <Icona name={kind.icon} />} {kind?.name ?? "Voce"}
        </p>
        <div className="dettaglio-azioni">
          {kind && (
            <button
              ref={editRef}
              type="button"
              className="piccolo"
              onClick={startModify}
              aria-label="Modifica la voce"
            >
              Modifica
            </button>
          )}
          <button type="button" className="piccolo" onClick={onClose} aria-label="Chiudi la voce">
            Chiudi
          </button>
        </div>
      </div>
      <h2 id="titolo-voce" ref={headingRef} tabIndex={-1}>
        {title}
      </h2>

      {detail.problems.length > 0 && (
        <p className="riquadro avviso">
          <Icona name="avviso" /> Questa voce ha valori da verificare: il problema è scritto sotto
          ogni campo segnalato.
        </p>
      )}
      {titleField && renderProblem(titleField, true)}

      {fields.length === 0 ? (
        <p className="aiuto">Nessun altro campo compilato.</p>
      ) : (
        <dl className="campi">
          {fields.map((field) => {
            const current = value(field.key);
            return (
              <div key={field.key} className="voce-campo">
                <dt>{field.label}</dt>
                <dd>
                  {field.class === "secret" ? (
                    current?.filled ? (
                      <ValoreSegreto
                        entryId={id}
                        field={field}
                        onCopied={onCopied}
                        onError={onError}
                      />
                    ) : (
                      <span className="aiuto">non compilato</span>
                    )
                  ) : (
                    <span className="valore">{displayValue(field, current?.value ?? "")}</span>
                  )}
                  {renderProblem(field)}
                </dd>
              </div>
            );
          })}
        </dl>
      )}

      {detail.attachments > 0 && (
        <p className="aiuto">
          {detail.attachments === 1
            ? "Questa voce ha un allegato: si potrà vedere in una prossima versione dell'app."
            : `Questa voce ha ${detail.attachments} allegati: si potranno vedere in una prossima versione dell'app.`}
        </p>
      )}
      <p className="aiuto">
        Creata il {longDate(detail.created)}. Modificata il {longDate(detail.modified)}.
      </p>

      {confirming ? (
        <div
          className="riquadro errore conferma"
          role="group"
          aria-labelledby="conferma-elimina"
          onKeyDown={(e) => {
            if (e.key === "Escape") {
              e.preventDefault();
              cancelDelete();
            }
          }}
        >
          <p id="conferma-elimina">
            Eliminare «{title}»? Non si può annullare.
          </p>
          <div className="azioni">
            <button type="button" className="pericolo" onClick={remove} aria-disabled={busy || undefined}>
              Elimina definitivamente
            </button>
            <button ref={cancelRef} type="button" onClick={cancelDelete}>
              Annulla
            </button>
          </div>
        </div>
      ) : (
        <div className="azioni">
          <button
            ref={deleteRef}
            type="button"
            className="pericolo-leggero"
            onClick={() => setConfirming(true)}
          >
            Elimina
          </button>
        </div>
      )}
      {status}
    </section>
  );
}

const lowerFirst = (text: string) => text.charAt(0).toLocaleLowerCase("it") + text.slice(1);

interface CorrezioneProps {
  entryId: string;
  field: FieldDef;
  current?: string;
  onDone: (result: EntryResult) => void;
  onCancel: () => void;
  onError: (err: unknown) => void;
}

/** Corregge un campo segnalato di una voce da verificare (§1.6, §6.3). */
function Correzione({ entryId, field, current, onDone, onCancel, onError }: CorrezioneProps) {
  const inputRef = useRef<FieldElement | null>(null);
  const [error, setError] = useState<string | undefined>(undefined);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    inputRef.current?.focus();
  }, []);

  async function save(event: FormEvent) {
    event.preventDefault();
    const input = inputRef.current;
    if (!input || busy) return;
    setBusy(true);
    setError(undefined);
    try {
      // Un valore vuoto toglie il campo; per i segreti va indicato anche tra quelli da svuotare.
      const clear = input.value === "" ? [field.key] : [];
      onDone(await api.entryUpdate(entryId, [{ key: field.key, value: input.value }], clear));
    } catch (err) {
      const e = commandError(err);
      const issue = e.fields?.find((f) => f.key === field.key);
      if (e.code === "Invalid" && issue) {
        setError(problemMessage(issue.problem, field));
        input.focus();
      } else {
        onError(err);
      }
    } finally {
      if (field.class === "secret") input.value = "";
      setBusy(false);
    }
  }

  const hints = [
    field.class === "secret" ? "Il valore attuale non si vede qui: per vederlo usa Mostra." : "",
    field.required ? "" : "Lascia vuoto per togliere il campo.",
  ];

  return (
    <form
      noValidate
      className="correzione"
      onSubmit={save}
      aria-busy={busy}
      onKeyDown={(e) => {
        if (e.key === "Escape") {
          e.preventDefault();
          onCancel();
        }
      }}
    >
      <CampoVoce
        field={field}
        idPrefix="correggi"
        inputRef={(el) => {
          inputRef.current = el;
        }}
        defaultValue={field.class === "secret" ? undefined : current}
        error={error}
        extraHint={hints.filter(Boolean).join(" ") || undefined}
      />
      {error && (
        <p className="sr-only" role="alert">
          {error}
        </p>
      )}
      <div className="azioni">
        <button type="submit" className="primario" aria-disabled={busy || undefined}>
          Salva la correzione
        </button>
        <button type="button" onClick={onCancel}>
          Annulla
        </button>
      </div>
    </form>
  );
}
