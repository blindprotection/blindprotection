# Vettori di test del formato `.bpvault`

| File | Contenuto |
| --- | --- |
| `v1-prova.vault` | File `vault` v1 completo: password `vettore di prova v1 è`, record `Blind Protection: vettore di prova del formato v1`, generazione 1. Argon2id con m = 8 KiB, t = 1, p = 1: parametri ammessi **solo nei test**, la build di produzione rifiuta questo file. |

Il test `vettore_di_prova_v1` verifica che il file si apra e che l'intestazione si riserializzi identica.
Se fallisce, il formato è cambiato: serve una nuova versione e una migrazione (regola del piano), non un nuovo vettore.
