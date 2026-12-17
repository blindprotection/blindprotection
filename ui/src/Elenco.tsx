// L'elenco delle voci, con ricerca e filtri per tipo (design fase 1, §6.3). Le righe hanno solo
// campi di classe elenco: possono stare nello stato di React (§5.3).

import { useMemo } from "react";
import type { EntryRow } from "./api";
import { Icona } from "./Icone";
import { KINDS, kindOf, subtitleText, titleText } from "./voci";

interface Props {
  entries: EntryRow[];
  query: string;
  onQuery: (query: string) => void;
  filter: number;
  onFilter: (kind: number) => void;
  selectedId: string | null;
  onSelect: (id: string) => void;
  onAdd: () => void;
}

const normalize = (text: string) => text.normalize("NFC").toLocaleLowerCase("it");

export function Elenco({ entries, query, onQuery, filter, onFilter, selectedId, onSelect, onAdd }: Props) {
  const visible = useMemo(() => {
    const needle = normalize(query.trim());
    return entries
      .filter((row) => filter === 0 || row.kind === filter)
      .filter(
        (row) =>
          needle === "" ||
          normalize(titleText(row.title)).includes(needle) ||
          normalize(subtitleText(row) ?? "").includes(needle),
      )
      .sort((a, b) =>
        titleText(a.title).localeCompare(titleText(b.title), "it", { sensitivity: "base" }),
      );
  }, [entries, query, filter]);

  return (
    <section className="elenco" aria-labelledby="titolo-elenco">
      <h2 id="titolo-elenco" className="sr-only">
        Voci
      </h2>
      <div className="campo cerca">
        <label htmlFor="cerca">Cerca per titolo o sottotitolo</label>
        <input
          id="cerca"
          type="search"
          value={query}
          onChange={(e) => onQuery(e.currentTarget.value)}
          autoComplete="off"
          spellCheck={false}
        />
      </div>
      <div className="filtri" role="group" aria-label="Mostra solo un tipo di voce">
        <button type="button" aria-pressed={filter === 0} onClick={() => onFilter(0)}>
          Tutte
        </button>
        {KINDS.map((kind) => (
          <button
            key={kind.code}
            type="button"
            aria-pressed={filter === kind.code}
            onClick={() => onFilter(kind.code)}
          >
            <Icona name={kind.icon} />
            {kind.plural}
          </button>
        ))}
      </div>

      {entries.length === 0 ? (
        <div className="vuota">
          <p>
            La cassaforte è vuota. Aggiungi la prima voce: una password, un documento, una
            polizza, un conto o un contatto di emergenza.
          </p>
          <button type="button" className="primario" onClick={onAdd}>
            <Icona name="piu" /> Aggiungi la prima voce
          </button>
        </div>
      ) : (
        <>
          <p className="conteggio" role="status">
            {visible.length === 1 ? "1 voce" : `${visible.length} voci`}
          </p>
          {visible.length === 0 ? (
            <p className="vuota">Nessuna voce corrisponde alla ricerca.</p>
          ) : (
            <ul className="righe">
              {visible.map((row) => {
                const kind = kindOf(row.kind);
                const subtitle = subtitleText(row);
                return (
                  <li key={row.id}>
                    <button
                      type="button"
                      className="riga"
                      data-id={row.id}
                      aria-current={row.id === selectedId ? "true" : undefined}
                      onClick={() => onSelect(row.id)}
                    >
                      {kind && <Icona name={kind.icon} />}
                      <span className="riga-testo">
                        <span className="riga-titolo">{titleText(row.title)}</span>
                        <span className="riga-sotto">
                          {kind?.name ?? "Voce"}
                          {subtitle !== null && ` · ${subtitle}`}
                        </span>
                      </span>
                      {row.needsReview && (
                        <span className="da-verificare">
                          <Icona name="avviso" /> Da verificare
                        </span>
                      )}
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </>
      )}
    </section>
  );
}
