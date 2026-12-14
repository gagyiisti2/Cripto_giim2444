# lab3 — RSA + blokktitkosító üzenetküldő rendszer

RSA-2048-ra és a 2. labor blokktitkosítójára épülő, titkosított peer-to-peer
üzenetküldő rendszer három szereplővel (KeyServer, Kliens, Támadó proxy),
majd két támadás ellene (passzív MITM, aktív CBC bitflip).

## Felépítés

```
lab3/
  common/              # tiszta könyvtár, web nélkül
    symmetric.py         # adapter a 2. labor blockcipher moduljához (importálva, nem másolva)
    rsa_oaep.py          # RSA-2048 + OAEP (SHA-256 / MGF1-SHA-256 / üres label), pubkey drótformátum
    keyderive.py         # K = SHA-256(key_A ‖ key_B)[0:L]
    algorithms.py        # algoritmus-leíró + egyeztetés
    envelope.py          # /inbox boríték + hello/ack kódolás
    transfer.py          # utalásüzenet (3.5)
    logbook.py           # naplózás /log-ra és képernyőre
    httpio.py            # HTTP kliens (register / lookup / inbox)
  keyserver/app.py                 # KeyServer
  client/app.py, client/session.py # Kliens (Flask + session-állapotgép)
  attacker/app.py, attacker/proxy.py # Támadó proxy
  tests/                           # pytest
```

## A 2. labor importálva, nem másolva

A `common/symmetric.py` egyetlen helyen teszi a repo gyökerében lévő
`blockcipher/` mappát a `sys.path`-ra, és onnan importálja a `blockcipher`
modult (`encrypt_bytes` / `decrypt_bytes` / `CipherConfig`). A 2. labor
kódjához nem nyúlunk.

## Konfiguráció (környezeti változók)

| Változó | Szereplő | Jelentés |
|---|---|---|
| `CLIENT_ID` | kliens | a kliens azonosítója (pl. `giim2444-1`) |
| `PUBLIC_URL` | kliens, proxy | a saját publikus URL |
| `KEYSERVER_URL` | kliens | a KeyServer URL-je |
| `CONTROL_TOKEN` | mind | a `/control/*` és `/log` fejléc-tokenje (`X-Control-Token`) |
| `ALGORITHMS` | kliens | az algoritmuslista JSON-tömbként (opcionális) |
| `PORT` | mind | a figyelt port (helyi futtatáshoz) |

A kódban nincs beégetett cím.

## Kötelező algoritmus és kulcshosszak

Minden kliens listájában szerepel az **AES-128 / CBC / SF** leírás
(blokkméret 16), így bármely két kliens tud beszélni. Az alap lista csak ezt
tartalmazza; az `ALGORITHMS` env-vel bővíthető/átrendezhető.

A könyvtári algoritmusok szabványos kulcshosszal (L, bájtban): AES-128 → 16,
AES-192 → 24, AES-256 → 32, DES → 8, 3DES → 24. A rendszer **nem kínál saját
(VIGENERE-BIN / CUSTOM) algoritmust** a listában, így nincs saját kulcshossz,
amit külön definiálni kellene.

## Helyi futtatás

```bash
pip install -r lab3/requirements.txt
```

A `lab3/` mappából, külön terminálokban (Linux/macOS):

```bash
CONTROL_TOKEN=secret PORT=8000 python -m keyserver.app
CLIENT_ID=giim2444-1 PUBLIC_URL=http://127.0.0.1:8001 KEYSERVER_URL=http://127.0.0.1:8000 CONTROL_TOKEN=secret PORT=8001 python -m client.app
CLIENT_ID=giim2444-2 PUBLIC_URL=http://127.0.0.1:8002 KEYSERVER_URL=http://127.0.0.1:8000 CONTROL_TOKEN=secret PORT=8002 python -m client.app
PUBLIC_URL=http://127.0.0.1:8003 CONTROL_TOKEN=secret PORT=8003 python -m attacker.app
```

Beszélgetés indítása és napló:

```bash
curl -X POST http://127.0.0.1:8001/control/start -H "X-Control-Token: secret" \
  -H "Content-Type: application/json" \
  -d '{"peer":"giim2444-2","transfer":{"amount":"000000100","token":"3f9a1c0b7d2e4a65","note":"teszt"}}'

curl http://127.0.0.1:8002/log -H "X-Control-Token: secret"
```

Windows PowerShell-ben az env-változókat előbb állítsd be
(`$env:CLIENT_ID="giim2444-1"` stb.), majd `python -m client.app`.

## Tesztek

```bash
pytest lab3 -v
```

Lefedi: RSA-OAEP oda-vissza + könyvtári interop, a 3.3 tesztvektor,
algoritmus-egyeztetés, boríték- és utalás-kezelés, KeyServer
(register/lookup/overwrite/404/400), kliens app, teljes helyi integrációs
beszélgetés, passzív MITM és CBC bitflip.

## CI

A `.github/workflows/ci.yml` minden push-ra lefuttatja a lab2 és a lab3
teszteket (Python 3.10 és 3.12).

## Támadások

A két támadás (passzív MITM, aktív CBC bitflip) leírása és a bitflip
byte-szintű levezetése az [ATTACK.md](ATTACK.md)-ben. A telepítés az
[DEPLOY.md](DEPLOY.md)-ben.
