# Sicurezza

Blind Protection custodisce dati molto personali. Se trovi una vulnerabilità, grazie: segnalarla in privato protegge chi usa l'app.

> **Stato del progetto:** in sviluppo (fase 0), non ancora sottoposto ad audit esterno. Non usarlo per dati reali senza tenerne una copia altrove.

## Come segnalare una vulnerabilità

**Non aprire una issue pubblica** e non pubblicare dettagli finché la correzione non è disponibile.

Usa la segnalazione privata di GitHub:

1. Vai nella scheda **Security** del repository.
2. Clicca **Report a vulnerability**.
3. Compila il modulo: resta visibile solo a te e ai manutentori.

Nella segnalazione, se possibile, indica:

- la versione o il commit interessato;
- il sistema operativo e il dispositivo;
- i passi per riprodurre il problema, o una prova di concetto;
- l'impatto che ti aspetti (per esempio: lettura della cassaforte senza password, manomissione non rilevata, segreti in chiaro su disco o in memoria, dati inviati in rete).

**Non includere dati personali veri** né file `.bpvault` con contenuti reali: usa sempre una cassaforte di prova.

## Cosa succede dopo

| Passo | Tempo indicativo |
| --- | --- |
| Conferma di ricezione | entro 7 giorni |
| Prima valutazione (gravità, versioni coinvolte) | entro 14 giorni |
| Correzione e rilascio | dipende dalla gravità; ti teniamo aggiornato |
| Pubblicazione dell'avviso (GitHub Security Advisory) | dopo il rilascio della correzione, in accordo con te |

Il progetto è mantenuto da una sola persona nel tempo libero: i tempi sono un impegno, non una garanzia. Se vuoi, sarai citato nell'avviso e nelle note di rilascio. Al momento non c'è un programma di ricompense (bug bounty).

## Cosa rientra

- Il nucleo crittografico `crates/bp-core` (cifratura, derivazione delle chiavi, formato `.bpvault`).
- Il guscio Tauri `src-tauri` e i comandi esposti all'interfaccia.
- L'interfaccia `ui`, se permette di leggere o esfiltrare segreti.
- La pipeline di build e rilascio (GitHub Actions, dipendenze).

## Cosa non rientra

L'app non può proteggere da:

- un attaccante che controlla completamente un dispositivo già sbloccato;
- chi rivela volontariamente la propria password principale;
- vulnerabilità di sistemi operativi, browser o servizi di terze parti (segnalale ai rispettivi responsabili).

Segnalazioni su questi casi sono comunque benvenute se mostrano che l'app promette più di quanto fa.

## Versioni supportate

Finché non esiste una versione stabile, ricevono correzioni di sicurezza solo l'ultima versione della beta e l'ultimo commit del ramo principale. Una correzione arriva come una nuova versione della beta: quelle già pubblicate non si cambiano, perché le release sono immutabili.

---

## English summary

Please report vulnerabilities **privately** through GitHub: *Security* tab → *Report a vulnerability*. Do not open public issues and do not include real personal data or real `.bpvault` files. We aim to acknowledge reports within 7 days and to publish a GitHub Security Advisory after a fix is released. The project is pre-audit and in early development.
