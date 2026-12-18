// Schermata "Sblocca" (design fase 1, §6.2).

import { useEffect, useRef, useState, type FormEvent } from "react";
import { api, commandError, type UnlockResult, type VaultLocked } from "./api";
import { CampoSegreto, type SecretElement } from "./CampoSegreto";
import { Icona } from "./Icone";
import { EDIT_LOST, errorMessage, lockReasonText, lockSaveText } from "./messaggi";

interface Props {
  vaultName: string;
  lockInfo: VaultLocked | null;
  notice: string | null;
  /** Al blocco c'era una modifica in corso, che non è stata salvata. */
  editLost: boolean;
  onUnlocked: (result: UnlockResult) => void;
  onVaultChosen: (vaultName: string, configSaved: boolean) => void;
}

export function Sblocca({
  vaultName,
  lockInfo,
  notice,
  editLost,
  onUnlocked,
  onVaultChosen,
}: Props) {
  const passwordRef = useRef<SecretElement | null>(null);
  const [busy, setBusy] = useState(false);
  const [choosing, setChoosing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    passwordRef.current?.focus();
  }, [vaultName]);

  async function submit(event: FormEvent) {
    event.preventDefault();
    const input = passwordRef.current;
    if (!input || busy) return;
    if (input.value === "") {
      setError("Scrivi la password.");
      input.focus();
      return;
    }
    setBusy(true);
    setError(null);
    try {
      onUnlocked(await api.unlock(input.value));
    } catch (err) {
      setError(errorMessage(commandError(err).code));
      input.focus();
    } finally {
      input.value = "";
      setBusy(false);
    }
  }

  async function openOther() {
    if (choosing || busy) return;
    setChoosing(true);
    setError(null);
    try {
      const chosen = await api.openOther();
      if (chosen) {
        if (passwordRef.current) passwordRef.current.value = "";
        onVaultChosen(chosen.vaultName, chosen.configSaved);
      }
    } catch (err) {
      setError(errorMessage(commandError(err).code));
    } finally {
      setChoosing(false);
    }
  }

  const saveText = lockInfo ? lockSaveText(lockInfo.save) : null;

  return (
    <main className="schermata">
      <p className="sopratitolo">
        <Icona name="lucchetto" /> Cassaforte bloccata
      </p>
      <h1>{vaultName}</h1>

      {lockInfo && (
        <div className={lockInfo.save.result === "failed" ? "riquadro errore" : "riquadro info"}>
          <p>{lockReasonText(lockInfo.reason)}</p>
          {saveText && <p>{saveText}</p>}
        </div>
      )}
      {notice && <p className="riquadro avviso">{notice}</p>}
      {editLost && <p className="riquadro avviso">{EDIT_LOST}</p>}

      <form noValidate onSubmit={submit} aria-busy={busy}>
        <CampoSegreto
          id="password-principale"
          label="Password"
          kind="password"
          inputRef={(el) => {
            passwordRef.current = el;
          }}
          error={error ?? undefined}
          announceError
        />
        <div className="azioni">
          <button type="submit" className="primario" aria-disabled={busy || undefined}>
            Apri
          </button>
        </div>
        <p className="stato" role="status">
          {busy ? "Sto aprendo la cassaforte…" : ""}
        </p>
      </form>

      <p>
        <button type="button" className="collegamento" onClick={openOther}>
          Apri un'altra cassaforte
        </button>
      </p>
    </main>
  );
}
