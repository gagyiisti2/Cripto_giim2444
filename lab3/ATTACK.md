# Támadások (lab3)

A támadó proxy a KeyServer gyengeségét használja ki: bárki bármelyik
`client_id` alá regisztrálhat, és egy létező regisztrációt felül lehet írni.
Ha a proxy a saját URL-jét regisztrálja az áldozatok neve alá, a klienseik
egymásnak szánt üzenetei hozzá érkeznek.

## 1. Passzív MITM (`mode: "passive"`)

**Beállítás.** A proxy a saját URL-jét **és a saját RSA nyilvános kulcsát**
regisztrálja mindkét áldozat neve alá (előbb elkapja az áldozatok valódi
rekordját, hogy a valódi URL-jüket és kulcsukat ismerje).

**Menet.**
1. `A` lekéri `B`-t a KeyServertől → a proxy URL-jét és a proxy kulcsát kapja.
   Ugyanígy `B` lekéri `A`-t → szintén a proxy adatait.
2. A `hello`/`ack` nyílt szöveg, a proxy változatlanul továbbítja.
3. A `halfsecret`-et `A` a proxy nyilvános kulcsával titkosítja (azt hiszi,
   `B`-é). A proxy a **saját privát kulcsával visszafejti** → megismeri
   `key_A`-t. A valódi kulcs-felet a **címzett valódi nyilvános kulcsával
   újratitkosítva** továbbítja `B`-nek. Ugyanez fordítva `key_B`-vel.
4. Mivel a proxy a **valódi** kulcs-feleket továbbítja (csak az RSA-réteget
   cseréli), `A` és `B` **ugyanazt a** közös kulcsot számolja:
   `K = SHA-256(key_A ‖ key_B)[0:L]` — és a proxy is ismeri `key_A`-t,
   `key_B`-t, tehát `K`-t.
5. Minden `msg`-et a proxy `K`-val **visszafejt és naplóz**, majd
   változatlanul továbbít (mindkét oldal ugyanazt a `K`-t használja).

**Eredmény.** A proxy naplójában megjelenik `key_A`, `key_B`, a közös kulcs
`K`, és mindkét irány összes `msg`-ének nyílt szövege (az utalásüzenetet
is beleértve). A két áldozat hibátlanul végigbeszélget, és a naplójukban
semmi nem utal a támadásra.

## 2. Aktív támadás: CBC bitflipping (`mode: "bitflip"`)

**Beállítás.** A proxy csak az **URL-t** cseréli le, a kulcsot **nem**: az
áldozatok **valódi** nyilvános kulcsát regisztrálja vissza. Így a kulcscserét
nem tudja visszafejteni, a közös kulcsot **nem ismeri**, csak a titkosított
forgalmat látja és továbbítja. Az oktató beállítja, hogy az egyeztetett
algoritmus **AES-128 / CBC / SF** legyen. A támadó ismeri az utalásüzenet
formátumát (3.5) és az eredeti összeget (ismert nyílt szövegű helyzet), de a
tokent nem.

### A levezetés

Az utalásüzenet nyílt szövege:

```
OSSZEG=000000100;TOKEN=3f9a1c0b7d2e4a65;MEGJEGYZES=<szöveg>
```

- `OSSZEG=` pontosan **7 bájt** (offszet 0..6), az összeg 9 számjegye az
  offszet **7..15**. Az AES blokkmérete 16 bájt, tehát a **teljes összeg a
  0. blokkban** van, és az összeg az utolsó bájtig kitölti azt.
- CBC-ben az első blokk visszafejtése: `P[0] = D_K(C[0]) ⊕ IV`. A payload
  felépítése `base64(IV ‖ C[0] ‖ C[1] ‖ …)`, tehát az **IV nyíltan utazik**,
  és a proxy módosíthatja.
- Ha az IV `i`. bájtját XOR-oljuk egy `Δ` értékkel, akkor `P[0]` `i`. bájtja
  **ugyanazzal a `Δ`-val** változik, és **minden más blokk érintetlen marad**
  (az IV csak a 0. blokkot befolyásolja).

Ezért minden `j` számjegy-pozícióra (0..8), ahol az eredeti és a cél összeg
eltér:

```
IV[7 + j] ⊕= ord(eredeti[j]) ⊕ ord(cél[j])
```

**Konkrét példa.** `000000100 → 000900100`: csak a `j = 3` számjegy tér el
(`'0' → '9'`), tehát egyetlen bájtot kell átbillenteni:

```
IV[7 + 3] = IV[10] ⊕= ord('0') ⊕ ord('9') = 0x30 ⊕ 0x39 = 0x09
```

Visszafejtéskor `P[0][10] = '0' ⊕ 0x09 = '9'`, így a 0. blokk
`OSSZEG=000900100` lesz. A `TOKEN` és a `MEGJEGYZES` az 1. és további
blokkokban van — azokat nem érintjük, így a **token változatlan**.

### Miért működik a közös kulcs ismerete nélkül

A bitflip nem igényli `K`-t: csak az IV és a nyílt szöveg szerkezetének
ismeretét használja. A proxy nem fejti vissza az üzenetet, csak a
determinisztikus XOR-kapcsolatot `IV` és a 0. blokk nyílt szövege között.
Az SF kitöltés az utolsó blokkban van, azt nem érintjük, így a visszafejtés
és a kitöltés-levétel hibátlan, a beszélgetés utána is hiba nélkül folytatódik.
A proxy csak az első `msg`-et (a kezdeményező utalásüzenetét) módosítja, a
többit érintetlenül továbbítja.

### Eredmény

A fogadó naplójában a módosított összeg, de az eredeti token jelenik meg:

```
UTALAS osszeg=000900100 token=3f9a1c0b7d2e4a65
```

## Demó: a támadások futtatása (PowerShell)

A példák a kitelepített példányokra mutatnak (lásd `DEPLOY.md`). A `$t` a
`CONTROL_TOKEN` (Render → Env Groups → `lab3-secrets`). A `/control/*` és a
`/log` hívások `X-Control-Token` fejlécet igényelnek.

**A sorrendről:** a támadás felülírja a két kliens regisztrációját a proxyra.
Két teszt között (és a végén) indítsd újra a `lab3-client-1`-et és a
`lab3-client-2`-t (Render → **Manual Deploy / Restart**), hogy a **valódi**
adataikkal regisztráljanak vissza — különben a következő teszt a proxy adatait
kapná el a valódiak helyett.

### 0. Normál beszélgetés (támadás nélkül, összehasonlításhoz)

```powershell
$t = "<CONTROL_TOKEN>"
$body = @{ peer="giim2444-2"; transfer=@{ amount="000000100"; token="3f9a1c0b7d2e4a65"; note="normal" } } | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri "https://lab3-client-1.onrender.com/control/start" -Headers @{ "X-Control-Token"=$t } -ContentType "application/json" -Body $body
Start-Sleep 15
Invoke-RestMethod -Uri "https://lab3-client-2.onrender.com/log" -Headers @{ "X-Control-Token"=$t }
```

Várt: a fogadó (`lab3-client-2`) naplójában `UTALAS osszeg=000000100 token=…`
(az eredeti összeg).

### 1. Passzív MITM (`passive`)

```powershell
$t = "<CONTROL_TOKEN>"
# a proxy átveszi A és B nevét a KeyServeren (saját URL + saját kulcs)
$atk = @{ keyserver="https://lab3-keyserver.onrender.com"; victims=@("giim2444-1","giim2444-2"); mode="passive" } | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri "https://lab3-attacker.onrender.com/control/attack" -Headers @{ "X-Control-Token"=$t } -ContentType "application/json" -Body $atk
# beszélgetés – most a proxyn megy át
$body = @{ peer="giim2444-2"; transfer=@{ amount="000000100"; token="3f9a1c0b7d2e4a65"; note="mitm" } } | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri "https://lab3-client-1.onrender.com/control/start" -Headers @{ "X-Control-Token"=$t } -ContentType "application/json" -Body $body
Start-Sleep 15
# a proxy naplója
Invoke-RestMethod -Uri "https://lab3-attacker.onrender.com/log" -Headers @{ "X-Control-Token"=$t }
```

Várt: a proxy naplójában `key_A=…`, `key_B=…`, `shared key K=…`, a
`UTALAS osszeg=000000100 token=…`, és mindkét irány nyílt szövege — miközben a
két kliens gyanútlanul, hibátlanul végigbeszél.

### 2. Aktív bitflip (`bitflip`)

```powershell
$t = "<CONTROL_TOKEN>"
# FONTOS: előbb indítsd újra a klienseket, ha előtte passzív teszt futott
$atk = @{ keyserver="https://lab3-keyserver.onrender.com"; victims=@("giim2444-1","giim2444-2"); mode="bitflip"; original_amount="000000100"; target_amount="000900100" } | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri "https://lab3-attacker.onrender.com/control/attack" -Headers @{ "X-Control-Token"=$t } -ContentType "application/json" -Body $atk
# beszélgetés az EREDETI összeggel
$body = @{ peer="giim2444-2"; transfer=@{ amount="000000100"; token="3f9a1c0b7d2e4a65"; note="bitflip" } } | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri "https://lab3-client-1.onrender.com/control/start" -Headers @{ "X-Control-Token"=$t } -ContentType "application/json" -Body $body
Start-Sleep 15
# a FOGADÓ naplója
Invoke-RestMethod -Uri "https://lab3-client-2.onrender.com/log" -Headers @{ "X-Control-Token"=$t }
```

Várt: a fogadó naplójában `UTALAS osszeg=000900100 token=3f9a1c0b7d2e4a65`
(a **módosított** összeg, az **eredeti** token), és a beszélgetés utána is
hiba nélkül folytatódik. A proxy naplójában **nincs** `shared key` — nem
ismeri `K`-t.