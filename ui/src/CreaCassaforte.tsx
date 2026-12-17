// Schermata "Crea cassaforte" (design fase 1, §6.1).

import { useEffect, useRef, useState, type FormEvent } from "react";
import { api, commandError, type CreateResult } from "./api";
import { CampoSegreto, type SecretElement } from "./CampoSegreto";
import { errorMessage } from "./messaggi";

interface Props {
  onCreated: (result: CreateResult) => void;
  onVaultChosen: (vaultName: string, configSaved: boolean) => void;
}

const LOCATION_ERRORS = new Set(["AlreadyExists", "NoLocation", "InvalidLocation"]);

export function CreaCassaforte({ onCreated, onVaultChosen }: Props) {
  const headingRef = useRef<HTMLHeadingElement>(null);
  const chooseRef = useRef<HTMLButtonElement>(null);
  const acceptRef = useRef<HTMLInputElement>(null);
  const passwordRef = useRef<SecretElement | null>(null);
  const confirmationRef = useRef<SecretElement | null>(null);

  const [location, setLocation] = useState<string | null>(null);
  const [accepted, setAccepted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [choosing, setChoosing] = useState(false);
  const [locationError, setLocationError] = useState<string | null>(null);
  const [passwordError, setPasswordError] = useState<string | null>(null);
  const [acceptError, setAcceptError] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    headingRef.current?.focus();
  }, []);

  function clearErrors() {
    setLocationError(null);
    setPasswordError(null);
    setAcceptError(null);
    setError(null);
  }

  async function chooseLocation() {
    if (choosing || busy) return;
    setChoosing(true);
    setLocationError(null);
    try {
      const name = await api.chooseLocation();
      if (name !== null) setLocation(name);
    } catch (err) {
      setLocationError(errorMessage(commandError(err).code));
    } finally {
      setChoosing(false);
    }
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    const password = passwordRef.current;
    const confirmation = confirmationRef.current;
    if (!password || !confirmation || busy) return;
    clearErrors();
    if (location === null) {
      setLocationError("Scegli prima dove salvare la cassaforte.");
      chooseRef.current?.focus();
      return;
    }
    if (password.value === "") {
      setPasswordError("Scrivi la password.");
      password.focus();
      return;
    }
    if (!accepted) {
      setAcceptError("Spunta la casella per confermare che hai letto l'avviso.");
      acceptRef.current?.focus();
      return;
    }
    setBusy(true);
    try {
      onCreated(await api.create(password.value, confirmation.value));
    } catch (err) {
      const code = commandError(err).code;
      if (code.startsWith("Password")) {
        setPasswordError(errorMessage(code));
        password.focus();
      } else if (LOCATION_ERRORS.has(code)) {
        setLocationError(errorMessage(code));
        chooseRef.current?.focus();
      } else {
        setError(errorMessage(code));
      }
    } finally {
      password.value = "";
      confirmation.value = "";
      setBusy(false);
    }
  }

  async function openExisting() {
    if (choosing || busy) return;
    setChoosing(true);
    clearErrors();
    try {
      const chosen = await api.openOther();
      if (chosen) onVaultChosen(chosen.vaultName, chosen.configSaved);
    } catch (err) {
      setError(errorMessage(commandError(err).code));
    } finally {
      setChoosing(false);
    }
  }

  return (
    <main className="schermata">
      <h1 ref={headingRef} tabIndex={-1}>
        Crea la tua cassaforte
      </h1>
      <p>
        La cassaforte è una cartella cifrata su questo dispositivo. Dentro ci metti password,
        documenti, polizze, conti e contatti di emergenza, e nessuno può aprirla senza la tua
        password.
      </p>

      <form noValidate onSubmit={submit} aria-busy={busy}>
        {error && (
          <p className="riquadro errore" role="alert">
            {error}
          </p>
        )}

        <fieldset>
          <legend>Dove salvarla</legend>
          <p id="luogo-scelto">
            {location === null
              ? "Ti propongo la cartella Documenti, con il nome «Blind Protection»."
              : `La cassaforte si chiamerà «${location}».`}
          </p>
          <button
            ref={chooseRef}
            type="button"
            onClick={chooseLocation}
            aria-describedby={locationError ? "luogo-scelto luogo-errore" : "luogo-scelto"}
          >
            {location === null ? "Scegli dove salvarla" : "Scegli un altro posto"}
          </button>
          {locationError && (
            <p id="luogo-errore" className="errore-campo" role="alert">
              {locationError}
            </p>
          )}
        </fieldset>

        <fieldset>
          <legend>La password</legend>
          <p id="regole-password" className="aiuto">
            Almeno 12 caratteri. Non servono maiuscole, numeri o simboli: conta la lunghezza. Il
            consiglio è una frase di quattro o cinque parole che ricordi solo tu. Le password più
            usate al mondo non sono accettate.
          </p>
          <CampoSegreto
            id="nuova-password"
            label="Password"
            kind="password"
            required
            inputRef={(el) => {
              passwordRef.current = el;
            }}
            describedBy="regole-password"
            error={passwordError ?? undefined}
            announceError
          />
          <CampoSegreto
            id="conferma-password"
            label="Ripeti la password"
            kind="password"
            required
            inputRef={(el) => {
              confirmationRef.current = el;
            }}
            describedBy={passwordError ? "nuova-password-errore" : undefined}
          />
        </fieldset>

        <div className="riquadro avviso">
          <p id="avviso-password">
            <strong>
              Se dimentichi la password, i dati sono persi: nessuno, nemmeno noi, può
              recuperarli.
            </strong>
          </p>
          <div className="spunta">
            <input
              ref={acceptRef}
              id="ho-capito"
              type="checkbox"
              checked={accepted}
              onChange={(e) => setAccepted(e.currentTarget.checked)}
              aria-describedby={acceptError ? "avviso-password ho-capito-errore" : "avviso-password"}
              aria-invalid={acceptError ? true : undefined}
            />
            <label htmlFor="ho-capito">Ho capito (obbligatorio)</label>
          </div>
          {acceptError && (
            <p id="ho-capito-errore" className="errore-campo" role="alert">
              {acceptError}
            </p>
          )}
        </div>

        <div className="azioni">
          <button type="submit" className="primario" aria-disabled={busy || undefined}>
            Crea la cassaforte
          </button>
        </div>
        <p className="stato" role="status">
          {busy ? "Sto creando la cassaforte…" : ""}
        </p>
      </form>

      <p>
        Hai già una cassaforte?{" "}
        <button type="button" className="collegamento" onClick={openExisting}>
          Apri una cassaforte esistente
        </button>
      </p>
    </main>
  );
}
