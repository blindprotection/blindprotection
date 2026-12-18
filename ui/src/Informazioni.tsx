// "Informazioni", in fondo a ogni schermata (design della beta, §2.8): la versione, che non si
// collega a internet e dove sta il codice. La versione la scrive Vite al momento della
// costruzione, da ui/package.json: nessuna chiamata al guscio, nessuna rete.

import { useEffect, useRef, useState, type KeyboardEvent } from "react";

interface Props {
  /** Nella cassaforte aperta la pagina è più larga. */
  wide?: boolean;
}

export function Informazioni({ wide }: Props) {
  const buttonRef = useRef<HTMLButtonElement>(null);
  const headingRef = useRef<HTMLHeadingElement>(null);
  const [open, setOpen] = useState(false);

  useEffect(() => {
    if (open) headingRef.current?.focus();
  }, [open]);

  function close() {
    setOpen(false);
    buttonRef.current?.focus();
  }

  function onKeyDown(event: KeyboardEvent) {
    if (event.key === "Escape" && !event.defaultPrevented) {
      event.preventDefault();
      close();
    }
  }

  return (
    <footer className={wide ? "piede largo" : "piede"}>
      <button
        ref={buttonRef}
        type="button"
        className="collegamento"
        aria-expanded={open}
        aria-controls="informazioni"
        onClick={() => (open ? close() : setOpen(true))}
      >
        Informazioni
      </button>
      {open && (
        <section
          id="informazioni"
          className="riquadro info informazioni"
          aria-labelledby="titolo-informazioni"
          onKeyDown={onKeyDown}
        >
          <h2 id="titolo-informazioni" ref={headingRef} tabIndex={-1}>
            Informazioni
          </h2>
          <p>Blind Protection, versione {__VERSIONE__}</p>
          <p>Non si collega a internet.</p>
          <p>
            Il codice è pubblico: <span className="indirizzo">github.com/blindprotection/blindprotection</span>
          </p>
          <div className="azioni">
            <button type="button" className="piccolo" onClick={close}>
              Chiudi
            </button>
          </div>
        </section>
      )}
    </footer>
  );
}
