// La cassaforte aperta: barra in alto, avvisi, elenco con il dettaglio accanto, "Aggiungi voce"
// (design fase 1, §6.3 e §6.4) e "Salva una copia" (design della beta, §4.2). Al blocco questo componente si smonta, e con lui spariscono
// righe, dettaglio, valori mostrati e moduli (§3.3, punto 5).

import { useCallback, useEffect, useRef, useState, type MutableRefObject } from "react";
import {
  api,
  commandError,
  type CopyResult,
  type EntryResult,
  type EntryRow,
  type SaveReport,
  type Warning,
} from "./api";
import { AggiungiVoce } from "./AggiungiVoce";
import { Dettaglio } from "./Dettaglio";
import { Elenco } from "./Elenco";
import { Icona } from "./Icone";
import {
  CONFIG_NOT_SAVED,
  COPY_NOT_CONFIRMED,
  COPY_SAVING,
  UNSAVED_CHANGE,
  copyErrorMessage,
  copySavedText,
  errorMessage,
  permissionsText,
} from "./messaggi";
import type { EditGuard } from "./ModuloVoce";
import type { FieldDef } from "./voci";

/** Dopo quanto il guscio svuota gli appunti (§4). */
const CLEAR_SECONDS = 30;
// Il guscio controlla la scadenza ogni secondo: il messaggio non promette che sia già fatto.
const ENDED = "Tempo scaduto: il valore copiato viene tolto dagli appunti.";

interface Props {
  vaultName: string;
  initialEntries: EntryRow[];
  initialWarnings: Warning[];
  saveWarning: boolean;
  onSaveReport: (report: SaveReport) => void;
  /** La cassaforte è già bloccata nel guscio: si torna allo sblocco. */
  onLocked: (notice?: string) => void;
  /** "Blocca" o Cmd/Ctrl+L. */
  onLock: () => void;
  /** Il modulo di modifica aperto, se c'è: lo interrogano il blocco e il cambio di voce. */
  editGuard: MutableRefObject<EditGuard | null>;
}

interface Banner {
  text: string;
  /** Con `ModifiedOnDisk` l'unica via è chiudere e riaprire (§2.7). */
  closeVault?: boolean;
}

interface Copy {
  label: string;
  until: number;
}

type Backup = { kind: "saving" } | { kind: "done"; result: CopyResult };

/** La data di oggi come AAAA-MM-GG, dall'orologio del computer: il Rust non sa il fuso orario
 *  senza una dipendenza nuova (design della beta, §4.2). */
function today(): string {
  const d = new Date();
  const two = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())}`;
}

export function Cassaforte({
  vaultName,
  initialEntries,
  initialWarnings,
  saveWarning,
  onSaveReport,
  onLocked,
  onLock,
  editGuard,
}: Props) {
  const headingRef = useRef<HTMLHeadingElement>(null);
  const [entries, setEntries] = useState(initialEntries);
  const [warnings, setWarnings] = useState(initialWarnings);
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState(0);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [adding, setAdding] = useState(false);
  const [banner, setBanner] = useState<Banner | null>(null);
  const [copy, setCopy] = useState<Copy | null>(null);
  const [returnFocus, setReturnFocus] = useState<string | null>(null);
  const [backup, setBackup] = useState<Backup | null>(null);
  // Cambia quando una modifica in corso si annulla: il dettaglio torna alla vista normale.
  const [detailVersion, setDetailVersion] = useState(0);
  const copyButtonRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    headingRef.current?.focus();
  }, []);

  // Chiusa una voce, il fuoco torna alla sua riga; chiuso il modulo, all'intestazione.
  useEffect(() => {
    if (returnFocus === null) return;
    const row = document.querySelector<HTMLButtonElement>(`.riga[data-id="${returnFocus}"]`);
    (row ?? headingRef.current)?.focus();
    setReturnFocus(null);
  }, [returnFocus]);

  const showError = useCallback(
    (err: unknown) => {
      const e = commandError(err);
      if (e.code === "Locked") {
        onLocked();
        return;
      }
      if (e.code === "ReopenRequired") {
        void api
          .lock()
          .catch(() => undefined)
          .finally(() => onLocked(errorMessage("ReopenRequired")));
        return;
      }
      if (e.code === "NotFound") {
        setSelectedId(null);
      }
      setBanner({
        text: e.unsaved ? `${errorMessage(e.code)} ${UNSAVED_CHANGE}` : errorMessage(e.code),
        closeVault: e.code === "ModifiedOnDisk",
      });
      if (e.unsaved || e.code === "NotFound") {
        api.entryList().then(setEntries, () => undefined);
      }
    },
    [onLocked],
  );

  function saved(report: SaveReport) {
    onSaveReport(report);
    if (!report.configSaved) addWarning({ kind: "configNotSaved" });
  }

  function addWarning(warning: Warning) {
    setWarnings((list) => (list.some((w) => w.kind === warning.kind) ? list : [...list, warning]));
  }

  function dismiss(kind: Warning["kind"]) {
    setWarnings((list) => list.filter((w) => w.kind !== kind));
  }

  async function refresh() {
    try {
      setEntries(await api.entryList());
    } catch (err) {
      showError(err);
    }
  }

  /** Con modifiche in corso, prima la conferma del modulo (design della beta, §2.5). */
  function guarded(action: () => void) {
    const guard = editGuard.current;
    if (guard?.dirty()) guard.confirm(action);
    else action();
  }

  function startAdd() {
    guarded(() => {
      setBanner(null);
      setSelectedId(null);
      setAdding(true);
    });
  }

  function select(id: string) {
    if (id === selectedId) return;
    guarded(() => {
      setBanner(null);
      setSelectedId(id);
    });
  }

  /** "Salva una copia": con una modifica in corso, prima la conferma (§2.5), che la annulla. */
  function startCopy() {
    if (backup?.kind === "saving") return;
    const guard = editGuard.current;
    if (guard?.dirty()) {
      guard.confirm(() => {
        setDetailVersion((v) => v + 1);
        copyButtonRef.current?.focus();
        void saveCopy();
      });
    } else {
      void saveCopy();
    }
  }

  async function saveCopy() {
    setBanner(null);
    setBackup({ kind: "saving" });
    try {
      const result = await api.saveCopy(`${vaultName} ${today()}`);
      if (result === null) {
        setBackup(null);
        return;
      }
      if (result.save) saved(result.save);
      setBackup({ kind: "done", result });
    } catch (err) {
      setBackup(null);
      const e = commandError(err);
      if (e.code === "AlreadyExists" || e.code === "CopyInsideVault") {
        setBanner({ text: copyErrorMessage(e.code) });
      } else {
        showError(err);
      }
    } finally {
      // Dopo la finestra di sistema il fuoco torna al pulsante.
      copyButtonRef.current?.focus();
    }
  }

  async function added(result: EntryResult) {
    setAdding(false);
    setBanner(null);
    saved(result.save);
    await refresh();
    setSelectedId(result.entry.id);
  }

  function addFailed(err: unknown) {
    // Con una modifica rimasta da salvare la voce è già nella cassaforte: il modulo si chiude,
    // così non la si aggiunge due volte.
    if (commandError(err).unsaved) setAdding(false);
    showError(err);
  }

  async function deleted(report: SaveReport) {
    setSelectedId(null);
    setBanner(null);
    saved(report);
    await refresh();
    headingRef.current?.focus();
  }

  async function updated(result: EntryResult) {
    saved(result.save);
    await refresh();
  }

  function closeDetail() {
    const id = selectedId;
    setSelectedId(null);
    setReturnFocus(id);
  }

  async function acceptOlder() {
    try {
      const configSaved = await api.acceptOlder();
      dismiss("olderVersion");
      if (!configSaved) addWarning({ kind: "configNotSaved" });
    } catch (err) {
      showError(err);
    }
  }

  const copied = useCallback((field: FieldDef) => {
    setCopy({ label: field.label, until: Date.now() + CLEAR_SECONDS * 1000 });
  }, []);
  const copyEnded = useCallback(() => setCopy(null), []);

  const toReview = entries.filter((e) => e.needsReview).length;
  const older = warnings.find((w) => w.kind === "olderVersion");
  const missing = warnings.find((w) => w.kind === "missingAttachments");
  const saveFailed = warnings.find((w) => w.kind === "saveFailed");

  return (
    <div className="cassaforte">
      <header className="barra">
        <h1 ref={headingRef} tabIndex={-1}>
          {vaultName}
        </h1>
        <div className="barra-azioni">
          <button type="button" className="primario" onClick={startAdd}>
            <Icona name="piu" /> Aggiungi
          </button>
          <button
            type="button"
            ref={copyButtonRef}
            onClick={startCopy}
            aria-disabled={backup?.kind === "saving" || undefined}
          >
            <Icona name="copia" /> Salva una copia
          </button>
          <button type="button" onClick={onLock} aria-keyshortcuts="Meta+L Control+L">
            <Icona name="lucchetto" /> Blocca
          </button>
        </div>
      </header>

      <div className="avvisi">
        <div role="status">
          {backup?.kind === "saving" && <p className="riquadro info">{COPY_SAVING}</p>}
          {backup?.kind === "done" && (
            <div
              className={
                backup.result.confirmed && backup.result.permissionsApplied
                  ? "riquadro info"
                  : "riquadro avviso"
              }
            >
              <p>{copySavedText(backup.result.copyName)}</p>
              {!backup.result.confirmed && (
                <p>
                  <Icona name="avviso" /> {COPY_NOT_CONFIRMED}
                </p>
              )}
              {!backup.result.permissionsApplied && (
                <p>
                  <Icona name="avviso" /> {permissionsText("copia")}
                </p>
              )}
              <button type="button" className="piccolo" onClick={() => setBackup(null)}>
                Ho capito
              </button>
            </div>
          )}
        </div>
        {banner && (
          <div className="riquadro errore" role="alert">
            <p>{banner.text}</p>
            <div className="azioni">
              {banner.closeVault ? (
                <button type="button" onClick={onLock}>
                  Chiudi la cassaforte
                </button>
              ) : (
                <button type="button" className="piccolo" onClick={() => setBanner(null)}>
                  Ho capito
                </button>
              )}
            </div>
          </div>
        )}
        {saveWarning && (
          <p className="riquadro avviso" role="status">
            <Icona name="avviso" /> L'ultimo salvataggio non è stato confermato su disco: se il
            computer si spegnesse adesso, le ultime modifiche potrebbero mancare. L'avviso resta
            finché un salvataggio non viene confermato.
          </p>
        )}
        {older && (
          <div className="riquadro avviso" role="alert">
            <p>
              <Icona name="avviso" /> Questa cassaforte è più vecchia dell'ultima versione aperta
              su questo dispositivo. Se non hai rimesso tu una copia, qualcuno potrebbe averla
              sostituita.
            </p>
            <div className="azioni">
              <button type="button" onClick={acceptOlder}>
                Ho rimesso io una copia
              </button>
              <button type="button" onClick={onLock}>
                Chiudi la cassaforte
              </button>
            </div>
          </div>
        )}
        {toReview > 0 && (
          <p className="riquadro avviso">
            <Icona name="avviso" /> Alcune voci hanno valori che questa versione non accetta più
            così come sono: aprile per correggerli. Voci da verificare: {toReview}.
          </p>
        )}
        {saveFailed?.kind === "saveFailed" && (
          <div className="riquadro errore">
            <p>
              Il salvataggio fatto all'apertura non è riuscito: {errorMessage(saveFailed.code)} La
              modifica resta da salvare.
            </p>
            <button type="button" className="piccolo" onClick={() => dismiss("saveFailed")}>
              Ho capito
            </button>
          </div>
        )}
        {missing?.kind === "missingAttachments" && (
          <div className="riquadro info">
            <p>
              {missing.count === 1
                ? "Una voce citava un allegato che non esiste più: il riferimento è stato tolto."
                : `Alcune voci citavano allegati che non esistono più: ${missing.count} riferimenti sono stati tolti.`}
            </p>
            <button
              type="button"
              className="piccolo"
              onClick={() => dismiss("missingAttachments")}
            >
              Ho capito
            </button>
          </div>
        )}
        {warnings.some((w) => w.kind === "permissionsNotApplied") && (
          <div className="riquadro avviso">
            <p>
              <Icona name="avviso" /> {permissionsText("cassaforte")}
            </p>
            <button
              type="button"
              className="piccolo"
              onClick={() => dismiss("permissionsNotApplied")}
            >
              Ho capito
            </button>
          </div>
        )}
        {warnings.some((w) => w.kind === "configNotSaved") && (
          <div className="riquadro avviso">
            <p>{CONFIG_NOT_SAVED}</p>
            <button type="button" className="piccolo" onClick={() => dismiss("configNotSaved")}>
              Ho capito
            </button>
          </div>
        )}
      </div>

      {adding ? (
        <AggiungiVoce
          onCancel={() => {
            setAdding(false);
            setReturnFocus("");
          }}
          onAdded={added}
          onFailed={addFailed}
        />
      ) : (
        <div className={selectedId ? "layout con-dettaglio" : "layout"}>
          <Elenco
            entries={entries}
            query={query}
            onQuery={setQuery}
            filter={filter}
            onFilter={setFilter}
            selectedId={selectedId}
            onSelect={select}
            onAdd={startAdd}
          />
          {selectedId ? (
            <Dettaglio
              key={`${selectedId}:${detailVersion}`}
              id={selectedId}
              guard={editGuard}
              onClose={closeDetail}
              onDeleted={deleted}
              onUpdated={updated}
              onCopied={copied}
              onError={showError}
            />
          ) : (
            entries.length > 0 && (
              <p className="dettaglio dettaglio-vuoto">Scegli una voce per vederne il dettaglio.</p>
            )
          )}
        </div>
      )}

      <CopiaInCorso copy={copy} onEnd={copyEnded} />
    </div>
  );
}

/** "Copiato, si cancella tra 30 secondi", con il conto alla rovescia (§4). Il guscio svuota
 *  gli appunti da solo: questo è solo l'avviso. */
function CopiaInCorso({ copy, onEnd }: { copy: Copy | null; onEnd: () => void }) {
  const [now, setNow] = useState(() => Date.now());
  const [ended, setEnded] = useState(false);

  useEffect(() => {
    if (!copy) return;
    setEnded(false);
    setNow(Date.now());
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [copy]);

  const left = copy ? Math.max(0, Math.ceil((copy.until - now) / 1000)) : 0;

  useEffect(() => {
    if (!copy || left > 0) return;
    setEnded(true);
    const timer = window.setTimeout(() => {
      setEnded(false);
      onEnd();
    }, 5000);
    return () => window.clearTimeout(timer);
  }, [copy, left, onEnd]);

  // Per i lettori di schermo l'annuncio cambia solo all'inizio, a 10 secondi e alla fine,
  // non a ogni secondo.
  let announcement = "";
  if (copy && !ended) {
    announcement =
      left > 10
        ? `${copy.label} copiato: si cancella dagli appunti tra ${CLEAR_SECONDS} secondi.`
        : "Gli appunti si cancellano tra 10 secondi.";
  } else if (copy && ended) {
    announcement = ENDED;
  }

  return (
    <>
      <div className="sr-only" aria-live="polite">
        {announcement}
      </div>
      {copy && (
        <div className="copia" aria-hidden="true">
          {ended ? ENDED : `${copy.label} copiato: si cancella dagli appunti tra ${left} s.`}
        </div>
      )}
    </>
  );
}
