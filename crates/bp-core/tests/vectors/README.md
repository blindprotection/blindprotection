# Vettori di test del formato `.bpvault`

| File | Contenuto |
| --- | --- |
| `v1-prova.vault` | File `vault` v1 completo: password `vettore di prova v1 è`, record `Blind Protection: vettore di prova del formato v1`, generazione 1. Argon2id con m = 8 KiB, t = 1, p = 1: parametri ammessi **solo nei test**, la build di produzione rifiuta questo file. |
| `v1-allegato/` | Cassaforte v1 completa con un allegato (design §10): stessa password e stessi parametri; record `Blind Protection: vettore v1 con un allegato`; un allegato di 58 byte (`%PDF-1.7 finto: …`) in `allegati/<id>.bpatt`, 4188 byte su disco (76 + 4096 + 16). |

I test `vettore_di_prova_v1` e `vettore_di_prova_v1_con_allegato` verificano che i file si aprano, che l'intestazione si riserializzi identica e che l'allegato si legga.
Se fallisce, il formato è cambiato: serve una nuova versione e una migrazione (regola del progetto, in cima a `docs/design-bpvault-v1.md`), non un nuovo vettore.
