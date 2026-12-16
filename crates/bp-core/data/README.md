# Dati inclusi in bp-core

## password-comuni.txt

Le 1 000 password più comuni di almeno 12 caratteri, usate da `check_password_rules` per rifiutare una password principale troppo prevedibile (`docs/design-fase-1.md`, §5.2). Una per riga, in minuscolo, in ordine di byte, senza ripetizioni. Il file entra nella libreria con `include_str!`; un test ne verifica la forma.

### Fonte e licenze

- **File di partenza:** `Passwords/Common-Credentials/Pwdb_top-1000000.txt` di [SecLists](https://github.com/danielmiessler/SecLists), al commit `138fe7ddc5e3723371c09bf2b69be500f0553e57`. È un milione di password ordinate dalla più frequente, raccolte da elenchi di credenziali trapelate e resi pubblici.
  - Dimensione: 8 755 171 byte, 1 000 000 di righe.
  - SHA-256: `e9a88f67aafe65496682dc374559ee714e978bee50314767494c3e37a18c9fc8`.
- **Licenze:** entrambe MIT, compatibili con la GPL-3.0 del progetto. Il testo è accanto a questo file, come la licenza MIT richiede:
  - SecLists, © 2018 Daniel Miessler: [LICENSE-SecLists.txt](LICENSE-SecLists.txt);
  - Pwdb-Public, © 2020 Ata Hakçıl, da cui SecLists riprende i dati ([ignis-sec/Pwdb-Public](https://github.com/ignis-sec/Pwdb-Public), commit `9b53917431ed5cd57cd6cbec8c3a19cf9a5cd8dd`): [LICENSE-Pwdb-Public.txt](LICENSE-Pwdb-Public.txt).

### Estrazione

Si scorre il file in ordine di frequenza e si tiene una riga se, dopo la normalizzazione NFC e il passaggio in minuscolo:

1. ha almeno 12 caratteri, tutti ASCII stampabili (da 0x20 a 0x7E);
2. non è un resto della raccolta invece di una password:
   - una riga nella notazione `$hex[…]` di hashcat;
   - un frammento di indirizzo web, cioè una riga che contiene `//`;
   - un indirizzo email;
3. non è già stata scelta.

Ci si ferma a 1 000 righe, alla riga 75 477 del file. Il risultato si ordina per byte. I filtri del punto 2 tolgono 5 righe, comprese un indirizzo email e alcuni indirizzi web, che è meglio non ridistribuire. Le sequenze di sole cifre restano, perché sono schemi come `123123123123`.

Lo script usato, con Python 3 e solo la libreria standard:

```python
import re, sys, unicodedata

EMAIL = re.compile(r'^[^@\s]+@[^@\s]+\.[a-z]{2,}$')
src, out, n = sys.argv[1], sys.argv[2], int(sys.argv[3])
seen, chosen, line_no = set(), [], 0
with open(src, 'rb') as f:
    for raw in f:
        line_no += 1
        try:
            p = raw.rstrip(b'\r\n').decode('utf-8')
        except UnicodeDecodeError:
            continue
        p = unicodedata.normalize('NFC', p).lower()
        if len(p) < 12 or not all(0x20 <= ord(c) <= 0x7e for c in p):
            continue
        if p.startswith('$hex[') or '//' in p or EMAIL.match(p):
            continue
        if p in seen:
            continue
        seen.add(p)
        chosen.append(p)
        if len(chosen) == n:
            break
with open(out, 'w', encoding='ascii', newline='\n') as f:
    f.write(''.join(p + '\n' for p in sorted(chosen)))
print(f"scelte: {len(chosen)}; ultima riga letta: {line_no}")
```

Uso: `python3 -I estrai.py Pwdb_top-1000000.txt password-comuni.txt 1000`. Il risultato ha SHA-256 `bfe09f678b06428152bf1e94f7bcbd48abe0646801491cce019abfbbabc344fe`.

L'elenco è pubblico e non contiene nulla degli utenti dell'app. Non sostituisce il controllo delle password trapelate, previsto per la fase 2.
