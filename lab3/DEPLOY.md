# Deploy (lab3)

A négy példányt — KeyServer, két kliens, támadó proxy — saját, az internetről
elérhető **HTTPS** címre kell telepíteni. Szervermentes platform (Vercel,
Netlify Functions) nem jó: a rendszernek állapot kell a kérések között és
háttérmunka a válasz után.

A kitelepítés Renderre, a repo gyökerében lévő **`render.yaml` blueprinttel**
történik: egy lépésben provisionálja mind a négy szolgáltatást.

## Render blueprint (ajánlott)

1. A repo legyen GitHubon, a `render.yaml` benne (a gyökérben).
2. Render → **New +** → **Blueprint** → válaszd ki a repót.
3. A Render beolvassa a `render.yaml`-t, és létrehozza a négy web service-t:
   `lab3-keyserver`, `lab3-client-1`, `lab3-client-2`, `lab3-attacker`.
4. Az **Apply** után mindegyik kap egy `https://<név>-<hash>.onrender.com`
   címet. A `CONTROL_TOKEN` egy közös, generált titok (az `lab3-secrets`
   env-csoportban), a Render felületén megnézhető.
5. Labor előtt „ébreszd fel" a példányokat (az ingyenes csomag alszik — az
   első kérés lassú; a kliens 30 s-os timeouttal dolgozik).

Amit a blueprint automatikusan elintéz:

- **PORT** — a Render adja, a példányok ezt figyelik.
- **Saját URL** — a példányok a Render `RENDER_EXTERNAL_URL`-jéből ismerik fel
  a `PUBLIC_URL`-jüket (nincs beégetett cím).
- **`KEYSERVER_URL`** — a kliensek a `lab3-keyserver` szolgáltatás hosztját
  kapják (`fromService`), és `https://`-sel egészítik ki.
- **`CONTROL_TOKEN`** — közös, generált érték mind a négy példánynak.

## Környezeti változók példányonként

| Példány | Változók |
|---|---|
| KeyServer | `CONTROL_TOKEN`, `PORT` |
| Kliens 1 | `CLIENT_ID=giim2444-1`, `KEYSERVER_URL`, `CONTROL_TOKEN`, `PUBLIC_URL`*, `PORT` |
| Kliens 2 | `CLIENT_ID=giim2444-2`, `KEYSERVER_URL`, `CONTROL_TOKEN`, `PUBLIC_URL`*, `PORT` |
| Támadó proxy | `CONTROL_TOKEN`, `PUBLIC_URL`*, `PORT` |

\* A `PUBLIC_URL` elhagyható Renderen (a `RENDER_EXTERNAL_URL`-ből jön). Más
platformon add meg kézzel. Az `ALGORITHMS` opcionális (JSON-tömb).

Ha a KeyServer újraindul, a regisztrációk elvesznek — ilyenkor a klienseket is
indítsd újra (azok induláskor regisztrálnak; az indulási regisztráció hibája
nem fatális, a `/control/configure` újraregisztrál).

## Alternatíva: saját gép + Cloudflare Tunnel

A négy példány helyben fut (lásd `README.md`, külön portokon), és egy alagút
adja a publikus HTTPS URL-eket. Nincs alvás, de a gépnek online kell lennie a
labor alatt.

## Indító parancs (nem Renderen)

A `lab3/` mappából, a `PORT` env-változóval:

```bash
python -m keyserver.app     # KeyServer
python -m client.app        # kliens (CLIENT_ID / PUBLIC_URL / KEYSERVER_URL szerint)
python -m attacker.app      # támadó proxy
```

## A beadott adatok (kitöltendő a deploy után)

| Szereplő | URL |
|---|---|
| KeyServer | https://lab3-keyserver.onrender.com |
| Kliens 1 (giim2444-1) | https://lab3-client-1.onrender.com |
| Kliens 2 (giim2444-2) | https://lab3-client-2.onrender.com |
| Támadó proxy | https://lab3-attacker.onrender.com |

`CONTROL_TOKEN`: a Canvasban leadva (nem a repóban).
