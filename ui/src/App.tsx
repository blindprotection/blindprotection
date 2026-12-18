// Le quattro schermate e il passaggio tra l'una e l'altra (design fase 1, §6):
//
//   avvio ─► nessuna cassaforte nota ─► Crea cassaforte ─► Elenco
//        └─► cassaforte nota ─────────► Sblocca ─────────► Elenco ─► blocco ─► Sblocca
//
// Quando bloccare lo decide solo il Rust (§3.2): l'interfaccia segnala l'attività dell'utente
// e reagisce all'evento `vault-locked`.

import { useCallback, useEffect, useRef, useState } from "react";
import type { UnlistenFn } from "@tauri-apps/api/event";
import {
  api,
  commandError,
  onSaveWarning,
  onVaultLocked,
  type EntryRow,
  type SaveReport,
  type UnlockResult,
  type VaultLocked,
  type Warning,
} from "./api";
import { Cassaforte } from "./Cassaforte";
import { CreaCassaforte } from "./CreaCassaforte";
import { Informazioni } from "./Informazioni";
import { CONFIG_NOT_SAVED, EDIT_LOST, lockReasonText } from "./messaggi";
import type { EditGuard } from "./ModuloVoce";
import { Sblocca } from "./Sblocca";

/** `activity` al massimo una volta ogni 15 secondi (§2.3). */
const ACTIVITY_INTERVAL_MS = 15_000;

type Screen =
  | { name: "loading" }
  | { name: "unreachable" }
  | { name: "create" }
  | {
      name: "unlock";
      vaultName: string;
      lockInfo: VaultLocked | null;
      notice: string | null;
      /** Al blocco il modulo di modifica aveva modifiche: sono andate perse (beta, §2.5). */
      editLost: boolean;
    }
  | {
      name: "vault";
      vaultName: string;
      entries: EntryRow[];
      warnings: Warning[];
      /** Cambia a ogni apertura, così la cassaforte riparte da zero. */
      session: number;
    };

let sessions = 0;

export default function App() {
  const [screen, setScreen] = useState<Screen>({ name: "loading" });
  const [saveWarning, setSaveWarning] = useState(false);
  const [announcement, setAnnouncement] = useState("");
  const editGuard = useRef<EditGuard | null>(null);
  // Il blocco a mano arriva due volte, dal comando e dall'evento, in un ordine qualsiasi:
  // l'annuncio tiene il motivo e la modifica persa, anche quando il modulo non c'è più.
  const lockReasonRef = useRef("");
  const editLostRef = useRef(false);

  const toUnlock = useCallback((info: VaultLocked | null, notice: string | null = null) => {
    // Si guarda adesso, quando il modulo è ancora nella pagina: al prossimo render sparisce.
    const editLost = editGuard.current?.dirty() ?? false;
    if (editLost) editLostRef.current = true;
    setScreen((prev) => {
      if (prev.name === "unlock") {
        return {
          ...prev,
          lockInfo: info ?? prev.lockInfo,
          notice: notice ?? prev.notice,
          editLost: prev.editLost || editLost,
        };
      }
      if (prev.name !== "vault") return prev;
      return { name: "unlock", vaultName: prev.vaultName, lockInfo: info, notice, editLost };
    });
    setSaveWarning(false);
    if (info) lockReasonRef.current = lockReasonText(info.reason);
    const said = [lockReasonRef.current, editLostRef.current ? EDIT_LOST : ""].filter(Boolean);
    if (said.length > 0) setAnnouncement(said.join(" "));
  }, []);

  const openVault = useCallback(
    (vaultName: string, entries: EntryRow[], warnings: Warning[]) => {
      sessions += 1;
      lockReasonRef.current = "";
      editLostRef.current = false;
      setScreen({ name: "vault", vaultName, entries, warnings, session: sessions });
    },
    [],
  );

  // All'avvio: quale schermata mostrare.
  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const status = await api.appStatus();
        if (!active) return;
        if (status.state === "unlocked") {
          const entries = await api.entryList();
          if (active) openVault(status.vaultName ?? "Cassaforte", entries, []);
        } else if (status.state === "locked") {
          setScreen({
            name: "unlock",
            vaultName: status.vaultName ?? "Cassaforte",
            lockInfo: null,
            notice: null,
            editLost: false,
          });
        } else {
          setScreen({ name: "create" });
        }
      } catch (err) {
        if (!active) return;
        if (commandError(err).code === "Locked") {
          // Bloccata tra le due richieste: si ricomincia dallo stato.
          const status = await api.appStatus().catch(() => null);
          if (active && status?.vaultName) {
            setScreen({
              name: "unlock",
              vaultName: status.vaultName,
              lockInfo: null,
              notice: null,
              editLost: false,
            });
            return;
          }
        }
        if (active) setScreen({ name: "unreachable" });
      }
    })();
    return () => {
      active = false;
    };
  }, [openVault]);

  // Eventi dal Rust (§2.4).
  useEffect(() => {
    let active = true;
    const stops: UnlistenFn[] = [];
    const keep = (listening: Promise<UnlistenFn>) => {
      listening.then(
        (stop) => {
          if (active) stops.push(stop);
          else stop();
        },
        () => undefined,
      );
    };
    keep(onVaultLocked((info) => toUnlock(info)));
    keep(onSaveWarning(() => setSaveWarning(true)));
    return () => {
      active = false;
      for (const stop of stops) stop();
    };
  }, [toUnlock]);

  const lockNow = useCallback(() => {
    api
      .lock()
      .catch(() => undefined)
      .finally(() => toUnlock(null));
  }, [toUnlock]);

  // Con la cassaforte aperta: attività dell'utente e Cmd/Ctrl+L (§3.1, §3.2).
  const vaultOpen = screen.name === "vault";
  useEffect(() => {
    if (!vaultOpen) return;
    let last = 0;
    const activity = () => {
      const now = Date.now();
      if (now - last < ACTIVITY_INTERVAL_MS) return;
      last = now;
      api.activity().catch((err) => {
        if (commandError(err).code === "Locked") toUnlock(null);
      });
    };
    const onKey = (event: KeyboardEvent) => {
      const mod = event.metaKey || event.ctrlKey;
      if (mod && !event.altKey && !event.shiftKey && event.key.toLowerCase() === "l") {
        event.preventDefault();
        lockNow();
        return;
      }
      activity();
    };
    const events = ["pointerdown", "pointermove", "wheel", "touchstart"] as const;
    window.addEventListener("keydown", onKey);
    for (const name of events) window.addEventListener(name, activity, { passive: true });
    return () => {
      window.removeEventListener("keydown", onKey);
      for (const name of events) window.removeEventListener(name, activity);
    };
  }, [vaultOpen, lockNow, toUnlock]);

  const saveReport = useCallback((report: SaveReport) => {
    setSaveWarning(!report.confirmed);
  }, []);

  function unlocked(result: UnlockResult) {
    setSaveWarning(result.warnings.some((w) => w.kind === "saveNotConfirmed"));
    openVault(result.vaultName, result.entries, result.warnings);
  }

  function vaultChosen(vaultName: string, configSaved: boolean) {
    setScreen({
      name: "unlock",
      vaultName,
      lockInfo: null,
      notice: configSaved ? null : CONFIG_NOT_SAVED,
      editLost: false,
    });
  }

  return (
    <>
      <div className="sr-only" aria-live="polite">
        {announcement}
      </div>
      {screen.name === "loading" && (
        <main className="schermata">
          <p className="stato">Avvio…</p>
        </main>
      )}
      {screen.name === "unreachable" && (
        <main className="schermata">
          <h1>Blind Protection</h1>
          <p className="riquadro errore" role="alert">
            L'interfaccia non riesce a comunicare con l'app. Chiudi Blind Protection e riaprila.
          </p>
        </main>
      )}
      {screen.name === "create" && (
        <CreaCassaforte
          onCreated={(result) => {
            setSaveWarning(!result.save.confirmed);
            openVault(result.vaultName, [], [
              ...result.warnings,
              ...(result.save.configSaved ? [] : [{ kind: "configNotSaved" } as const]),
            ]);
          }}
          onVaultChosen={vaultChosen}
        />
      )}
      {screen.name === "unlock" && (
        <Sblocca
          vaultName={screen.vaultName}
          lockInfo={screen.lockInfo}
          notice={screen.notice}
          editLost={screen.editLost}
          onUnlocked={unlocked}
          onVaultChosen={vaultChosen}
        />
      )}
      {screen.name === "vault" && (
        <Cassaforte
          key={screen.session}
          vaultName={screen.vaultName}
          initialEntries={screen.entries}
          initialWarnings={screen.warnings}
          saveWarning={saveWarning}
          onSaveReport={saveReport}
          onLocked={(notice) => toUnlock(null, notice ?? null)}
          onLock={lockNow}
          editGuard={editGuard}
        />
      )}
      {(screen.name === "create" || screen.name === "unlock" || screen.name === "vault") && (
        <Informazioni key={screen.name} wide={screen.name === "vault"} />
      )}
    </>
  );
}
