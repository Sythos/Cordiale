# Note sul contratto client Grappa

Documento tecnico di riferimento per l'implementazione di Cordiale, prodotto
studiando la fonte primaria `CLIENT_PROTOCOL.md` di Grappa e, come
riferimento solo funzionale, la struttura del client `cicchetto`.

Fonti:
- **Repository e sorgente server originali, branch `main`:**
  <https://github.com/vjt/grappa-irc/tree/main>.
- **Primaria (autorevole):**
  <https://github.com/vjt/grappa-irc/blob/main/docs/CLIENT_PROTOCOL.md>.
- **Riferimento funzionale (solo funzionalità, non architettura):**
  <https://github.com/vjt/grappa-irc/tree/main/cicchetto>.

**Version status (checked on 2026-12-25):**

| Version | Protocol | Minimum | Source |
| --- | --- | --- | --- |
| Cordiale `main` | 70 | 1 | `crates/cordiale-core/src/protocol.rs` |
| Cordiale release `v1.0.31` | 68 | 1 | The same file at the release merge commit `aa275f6` |
| Cordiale release `v1.0.30` | 68 | 1 | The same file at the release tag (commit `332f8a2`) |
| Cordiale release `v1.0.29` | 68 | 1 | The same file at the release tag (commit `216cd77`) |
| Cordiale release `v1.0.28` | 68 | 1 | The same file at the release tag (commit `9498089`) |
| Cordiale release `v1.0.27` | 67 | 1 | The same file at the release merge commit `8064aeb` |
| Grappa `main` | 70 | 1 | `lib/grappa/protocol.ex` on `main` |
| Grappa release `v1.7.0` | 68 | 1 | `lib/grappa/protocol.ex` at the tag |

- Cordiale declares `CLIENT_PROTOCOL_VERSION` as `client_proto`. The minimum is `MIN_SUPPORTED_PROTOCOL_VERSION`.
- The check reads the source files only. It does not read a live server.
- On 2026-12-25 the file `lib/grappa/protocol.ex` on Grappa `main` gives protocol 70 and minimum 1.
- The value for Grappa `v1.7.0` comes from the check on 2026-12-17.
- The example values for `/api/config` in the Grappa `CLIENT_PROTOCOL.md` are illustrative. Read the real values
  from the source or from the endpoint.
- The `meta.member_modes` gate starts at protocol 66. See the section "Protocols 69 and 70" for the latest change.

**Simulated checks (no real server):**

- `a_client_at_protocol_70_is_accepted_by_servers_at_protocol_66_to_70` in `e2e_live_server.rs` checks only the
  version logic for 66 to 70.
- `fetch_config_accepts_servers_at_protocol_66_to_70` in `client.rs` runs the config parser against a simulated
  server.
- These checks do not prove live interoperability.

**Live-server checks (real Grappa server):**

| Server protocol | Status |
| --- | --- |
| 66 | Not tested |
| 67 | Not tested |
| 68 | Not tested |
| 69 | Not tested |
| 70 | Not tested |

- No completed live check is on record. No controlled Grappa server was available.
- The opt-in tests in `e2e_live_server.rs` are `#[ignore]`. They compare the server minimum with the client
  declaration. The server protocol can be lower than the client protocol.
- Set `CORDIALE_LIVE_EXPECTED_PROTOCOL` to a value from 66 to 70. The test fails if the server reports a different protocol.
- Run the tests with `--nocapture`. Record a result only after the line `live check result: accepted, ...` from a
  real server.

Ultimo allineamento (2026-10-03): riletto contro il tag `v1.5.12` di Grappa
(commit `c26c77bc`), la prima release che porta il protocollo 37:
`protocol_version` 37, `min_protocol_version` 1 (letti dal sorgente server in
`lib/grappa/protocol.ex` al tag; `GET /api/config` del server dell'autore
risponde `version` 1.5.12 e protocollo 37). Historical: Cordiale changed
`client_proto` from 37 to 50 in slice 37 of umbrella 416 (§2). See "Version status" for the current value.
Le forme di riga di scrollback (`dm_with` opzionale), di `query_windows_list` (`network_id`, `target_nick`, `opened_at`) e di
`mentions_bundle` (`id` e `dm_with` opzionali) sono state controllate sul
sorgente del tag; i flussi in una sessione reale restano da provare a mano.

Convenzione: "la documentazione dice" = contenuto verificato del
`CLIENT_PROTOCOL.md`; "sto inferendo" = deduzione non scritta esplicitamente
nella fonte. Il codice server Grappa resta l'autorità finale in caso di
dubbio o disaccordo con questo documento.

---

## 1. REST API

Il documento è dichiaratamente una guida, non una spec OpenAPI completa
("the source is authoritative... where they disagree, the code wins").
Molti endpoint sono citati per nome/scopo senza schema JSON integrale.

### Bootstrap
- **`GET /api/config`** — primo contatto, non autenticato, cacheable, va
  chiamato prima di autenticarsi o aprire il socket. Campi documentati:
  - `server` (string, sempre `"grappa"` per questa implementazione)
  - `version` (stringa release software; solo diagnostico, mai da usare per
    compatibilità)
  - `protocol_version` (int, protocollo attuale del server)
  - `min_protocol_version` (int, floor minimo accettato)
  - `push_content_encoding` (string, es. `"aes128gcm"`; capability separata
    dal `protocol_version` — vedi §3)

- **`GET /boot`** — endpoint di boot aggregato, evita fan-out di richieste al
  cold-start:
  ```
  { "networks": [...],                 // = GET /networks
    "channels": { "<slug>": [...] },   // = GET /networks/:network_id/channels
    "heads": { "<slug>": { "<chan>": [...] } } } // ultima pagina di history per canale
  ```
  `channels` ha una chiave per network posseduto; `heads` ha una chiave solo
  per i canali che hanno storia (assente, non `[]`, se non c'è storia).

- **`GET /me`** — risponde in bulk `read_cursors`, `unread_counts`,
  `badge_count`. Abbinato a `/boot`, un boot a freddo è due richieste, flat
  rispetto alla dimensione dell'account.

### Autenticazione
- **`POST /auth/login`** — body `{ "identifier": "...", "password": "..." }`.
  - Successo: `200 { "token": "...", "subject": {...} }`.
  - 2FA armato (TOTP o passkey): `202 two_factor_required`. Il corpo ha due
    forme: `{two_factor_required, challenge_token}` con TOTP, oppure quella
    passkey `{…, passkey_options, totp_available, challenge_token}`, dove
    `challenge_token` è `null` se la passkey è l'unico fattore. Con un
    `challenge_token` Cordiale completa il login (issue #118, vedi sotto);
    senza, spiega che serve un token per-client o Cicchetto. Con passkey e
    `totp_available: false` il `challenge_token` accetta solo recovery code,
    e il passo codice lo dice (issue #147). Su Windows `passkey_options`
    apre la ceremonia (issue #160), e così su Linux nei build con
    la feature opzionale `ctap-hid` (chiavette USB, issue #161; non
    abilitata nei pacchetti di rilascio); la risposta va a
    `POST /auth/passkeys/second-factor`, anche senza `challenge_token`;
    altrove non è usato (vedi [`passkey-spike.md`](./passkey-spike.md)).
- **`POST /auth/totp/verify`** — `{challenge_token, code}` → `200 {token,
  subject}` con un bearer di sessione piena (web, scade dopo 7 giorni di
  inattività). `code` è il codice TOTP **o** un recovery code (Grappa prova
  il TOTP e poi consuma un recovery code: `Accounts.verify_second_factor`).
  Il `challenge_token` è un `Phoenix.Token` valido 300 s, riusabile finché
  non scade. Errori: `401 invalid_two_factor` (codice errato),
  `401 two_factor_challenge_expired` (si riparte dalla password),
  `429 too_many_attempts` (limite per IP e per IP+account), `503
  db_unavailable`. Fonte: `GrappaWeb.AuthController.verify_totp/2`.
  - Credenziali errate: `401 invalid_credentials`.
  - Throttling: `429 too_many_attempts` dopo 10 fallimenti da un indirizzo in
    15 minuti.
- **Condivisione sessione (issue #142, schema letto da
  `GrappaWeb.ShareTokenController`/`GrappaWeb.ShareToken` e da
  `cicchetto/src/lib/api.ts`, 2026-09-30).**
  - `POST /me/share-token` (sessione piena; un token per-client riceve
    `403 client_token_scope`, un visitor incognito `403 forbidden`) →
    `{token, expires_at}`. Il token è un `Phoenix.Token` monouso che vale
    600 s. Cicchetto lo incapsula in `https://<host>/share#<token>` (nel
    fragment, mai nel path) e ne mostra il QR; Cordiale genera e legge lo
    stesso link.
  - `POST /auth/share/consume {token}` — senza autenticazione, il token
    firmato è la credenziale. Risponde come il login (`200 {token,
    subject}`) con un bearer di **sessione piena (web)** per lo stesso
    soggetto, utente o visitor. Errori: `410 share_token_expired`, `410
    share_token_consumed`, `401` (firma non valida), `404 not_found`
    (identità sparita), `400` (corpo malformato), `429 too_many_attempts`
    (solo le firme non valide contano per la finestra).
  - Cordiale: un utente entra con il nome account e il bearer ricordato come
    dopo un login con password; un visitor non ha un nick nella risposta,
    quindi entra come ospite senza nome e non viene ricordato.
  - Da verificare end-to-end su un'istanza Grappa di prova: il flusso è
    coperto da test con server simulato.

- **Token per-client** — pensato per un client nativo che non può completare
  un secondo fattore (per Cordiale oggi: WebAuthn, vedi sotto; il TOTP lo
  gestisce con una sessione password):
  - Si invia nello stesso campo `password` di `POST /auth/login`.
  - Il token è il bearer stesso: si può saltare `/auth/login` e presentarlo
    direttamente come `Authorization: Bearer <token>` (REST) o via
    subprotocollo WS (vedi §2).
  - Non scade per inattività (una sessione browser sì, dopo 7 giorni). Solo
    la revoca la termina.
  - Armare/disarmare/cambiare un secondo fattore sull'account **non** revoca
    i token già emessi.
  - **È scoped**: legge e invia come l'account, ma NON può toccare
    `/admin/*`, `/me/totp*`, `/me/passkeys*`, `DELETE /me`, né le route dei
    token stessi — quelle rispondono `403 client_token_scope` (errore di
    scope, non di credenziali: non va ritentato con retry).
  - Gestione token (lato owner, da sessione browser, non da Cordiale):
    `POST /me/client-tokens {label, password}` → `token` (una sola volta);
    `GET /me/client-tokens` → lista; `DELETE /me/client-tokens/:handle`.
  - Un token errato è indistinguibile da una password errata: stesso
    `401 invalid_credentials`, stesso throttle.

### Messaggi e canali
- **`POST /networks/:network_id/channels/:channel_id/messages`** — invia un
  PRIVMSG a `:channel_id` (e lo fa eco lì). Due campi opzionali mutuamente
  esclusivi (entrambi presenti → `400 bad_request`):
  - `ctcp_target` → eco come `kind: "privmsg"` con `meta.ctcp_target`.
  - `notice_target` (nick o canale) → eco come `kind: "notice"` con
    `meta.notice_target`.
  - Il destinatario va letto da `meta`, mai da `channel` (che resta la
    finestra sorgente).
- Backlog/paginazione per canale: `?before=`, `?after=`, `/messages/count`.
  Dopo un reconnect del WebSocket Grappa non rigioca gli eventi persi:
  Cordiale, per ogni canale joined con un id noto, sonda
  `/messages/count?after=<id>&cap=201` (un server più vecchio ignora `cap` e
  risponde con tre chiavi: si legge solo `count`). Fino a 200 righe le recupera
  con `?after=`; oltre ricarica la coda e lascia una nota dove c'è il buco.
  Le richieste partono una alla volta, distanziate (limit_req del proxy).
  Non verificato contro un server reale.
- **`GET /networks/:network_id/archive`** — `{target, kind, last_activity}`.
  Il campo `row_count` è stato **rimosso** alla v8 (unico caso di rimozione
  documentato — vedi §3).

### Network e canali
- **`GET /networks`** — include un oggetto `connection` con almeno
  `registered` (bool, identità ai servizi — twin REST dell'evento
  `session_identity_changed`, vedi §2).
- **`GET /networks/:network_id/channels`** — elenco canali per network.
- `:network_id` nel path è sempre uno **slug**, non un id numerico.

### Liste canale (mode tipo A: ban, ecc.)
- Nessun endpoint REST dedicato: query via verbo WebSocket `"banlist"`
  (campo opzionale `"mode"`, default `"b"`), risposta come evento
  `banlist_bundle`. Le lettere interrogabili sono esposte via
  `isupport_changed` (`chanmodes_a`, `list_modes_queryable`).

### DCC (trasferimento file peer-to-peer)
- `POST .../dcc_offers/:offer_id/accept` → `202 {"ok": true}`.
- `DELETE .../dcc_offers/:offer_id` → `200 {"ok": true}` (rifiuta; non
  invia nulla al peer).
- `GET .../dcc_offers` → `{"offers": [...]}`.
- `GET /dcc_files/:slug[.ext]` — top-level, **nessuna autenticazione**; lo
  slug (26 char base32) è di per sé il token d'accesso. Sempre
  `application/octet-stream` + `Content-Disposition: attachment` +
  `X-Content-Type-Options: nosniff`.
- `GET/PUT .../dcc-auto-accept` — `{"enabled": true|false}`.

### Impostazioni
- `GET`/`PUT /me/settings/display-prefs` — 8 chiavi dalla v29: le 7 della v24
  (`time_format`, `colored_nicklist`, `presence_filter`, `show_bottom_bar`,
  `strip_formatting`, `show_event_badge`, `bold_mentions`) più `date_format`
  (`auto|dmy|mdy|ymd`: il primo campo a insieme chiuso, un valore fuori
  insieme è un `422` con `field_errors.display_prefs`, mai coercito ad
  `auto`). Absent-tolerant in entrambe le direzioni, ma non
  value-tolerant. Cordiale legge e scrive i cinque booleani e `date_format`
  (un valore non riconosciuto in lettura viene scartato senza perdere le
  altre chiavi). `presence_filter` è la mappa `{"<slug> <canale in
  minuscolo ASCII>": "show"|"hide"}` del Denoise per canale: la chiave
  assente significa "nessuna scelta, segui la dimensione del canale" (da 200
  membri in su nasconde), mai un terzo valore. Cordiale aggiunge la propria
  chiave con GET + PUT dell'intero oggetto, senza toccare le altre.
  Dalla v69 c'è una nona chiave, `language` (`auto` o un codice lingua, anche
  sconosciuto al client). Cordiale la legge al login: un codice tradotto si
  applica e resta sul dispositivo; un codice non tradotto mostra la lingua del
  sistema, senza salvarla; con `auto` o chiave assente resta la scelta locale.
  La scelta dell'utente si scrive con GET + PUT dell'intero oggetto, solo se il
  server è almeno 69.
- `GET /api/server-settings`, `GET /admin/settings` — dalla v26 espone anche
  `per_user_cap_bytes` e `per_visitor_cap_bytes`, leggibili ma non
  azionabili (rifiuto quota = `507 insufficient_storage` generico).

### Superfici solo-account (non accessibili da token per-client)
`/admin/*`, `/me/totp*`, `/me/passkeys*`, `DELETE /me` — richiedono sessione
piena (`GrappaWeb.Plugs.RequireFullSession`: `current_session_kind == :web`);
un token per-client riceve `403 client_token_scope`. `/me/totp*` e
`/me/passkeys*` accettano solo un account: a un visitatore (ospite o
registrato con la password NickServ) i controller rispondono `403`. Cordiale
per le sessioni visitatore non le chiama e lo dice in Settings → Security.

**TOTP (issue #118, schema letto da `GrappaWeb.TotpController` e da
`cicchetto/src/lib/api.ts`, 2026-09-27).** Cordiale lo gestisce in
Settings → Security quando è entrato con la password:
- `GET /me/totp` → `{enabled}`.
- `POST /me/totp/enrollment {password}` → `{enrollment_token, secret,
  provisioning_uri}`; il token di enrollment vale 600 s; `401
  invalid_credentials` = password errata (MAI un bearer morto: non si fa
  logout), `409 already_enabled`.
- `POST /me/totp/enrollment/confirm {enrollment_token, code}` → `{enabled:
  true, recovery_codes}` mostrati una sola volta; codice errato o token
  scaduto → `401 invalid_two_factor`. Revoca le altre sessioni browser; la
  corrente e i token per-client restano.
- `DELETE /me/totp {password}` → `{enabled: false}`; `401` = password errata;
  revoca anch'essa le altre sessioni.
- Il QR del `provisioning_uri` è generato in locale (crate `qrcode`), il
  segreto non lascia il client.
- Da verificare end-to-end su un'istanza Grappa di prova: il flusso è
  coperto da test con server simulato.

**Passkey (issue #147, schema letto da `GrappaWeb.PasskeyController`,
`Grappa.Accounts.WebAuthn` e da Wax 0.7.0, 2026-09-30).** Tutte le route
sono nel client con test su server simulato; la UI usa solo quelle che non
richiedono un autenticatore:
- `GET /me/passkeys` → `{mode: "disabled" | "second_factor" |
  "passwordless", passkeys: [{id, name, inserted_at, last_used_at}]}`
  (`last_used_at` nullo finché non è usata). In Settings → Security.
- `DELETE /me/passkeys/:id {password}` → `204`; `401` = password errata,
  `409 passkey_required` = ultima passkey con un modo armato, `404
  not_found`, `503 db_unavailable` distinto dall'errore di credenziali. In
  Settings → Security.
- `POST /auth/passkeys/recover {identifier, recovery_code}` → `200 {token,
  subject}` con un bearer di sessione piena: login di un account
  `passwordless` con un recovery code, che viene consumato. Non serve un
  autenticatore; dalla schermata di connessione (issue #162). `401
  invalid_two_factor` è opaco (codice errato, già usato o account non
  passwordless: i codici non hanno scadenza), `429 too_many_attempts` è la
  finestra di tentativi (per IP e per account, 15 minuti), `503
  db_unavailable` è distinto. `POST /auth/login` con la password di un
  account passwordless risponde un semplice `401 invalid_credentials`,
  indistinguibile da una password errata: Grappa non dice che l'account è
  passwordless, quindi la schermata di connessione offre sempre l'entrata.
- Registrazione, cambio modo, attivazione passwordless e le porte di login
  passkey richiedono una ceremonia WebAuthn: su Windows Cordiale le fa via
  `webauthn.dll` (issue #160), su Linux con una chiavetta USB nei
  build con la feature opzionale `ctap-hid` (issue #161). Nei pacchetti di
  rilascio la cerimonia c'è solo su Windows. Nessuna piattaforma è verificata
  con un autenticatore reale. Senza cerimonia queste operazioni restano in
  Cicchetto; non esiste un endpoint di rinomina. Dettagli, controllo esatto
  dell'origine e fattibilità per piattaforma in
  [`passkey-spike.md`](./passkey-spike.md).

**Nota per Grappa (2026-09-24, aggiornata 2026-09-30) — cosa resta fuori da
Cordiale.** TOTP ed elenco/eliminazione delle passkey sono gestiti (sopra), e
le ceremonie passkey nei build che le includono; il resto della sezione
Sicurezza resta in Cicchetto:

- Con un token per-client (il login consigliato per un client nativo) ogni
  route di sicurezza risponde `403 client_token_scope`: TOTP, passkey,
  gestione dei token stessi e cancellazione account sono fuori scope per
  progetto, e un retry non cambia l'esito.
- Le passkey sono WebAuthn: Grappa confronta l'origine del
  `clientDataJSON` con la sua origine esatta (`GRAPPA_PASSKEY_ORIGIN` o
  l'URL pubblico) e l'hash dell'RP ID. Un client nativo può presentare
  quella stessa origine solo tramite un'API che gli lasci costruire il
  `clientDataJSON` (su Windows `webauthn.dll`; su Linux parlando
  CTAP2 direttamente con una chiavetta, con la feature opzionale
  `ctap-hid`), ma le opzioni non la includono e
  va ricostruita.
- Gestione dei token per-client e cancellazione account restano in
  Cicchetto: con una sessione password piena sarebbero raggiungibili, ma
  non sono state portate.

---

## 2. Phoenix Channels / WebSocket

### Handshake
- Endpoint realtime: Phoenix Channels su `/socket/websocket`.
- **Autenticazione**: il bearer viaggia nell'header `Sec-WebSocket-Protocol`
  come `base64url.bearer.phx.<token>` — non nell'URL, per tenerlo fuori dagli
  access log. Bearer mancante/invalido → `403`.
- **Fiducia TLS**: REST e WebSocket verificano il certificato del server con
  lo stesso verificatore di piattaforma (archivio di fiducia del sistema
  operativo), non con un elenco di radici incorporato: un server dietro una
  CA privata o aziendale funziona su entrambi se la CA è nell'archivio di
  sistema. Un certificato non fidato sul WebSocket ferma la sessione e mostra
  l'errore nella barra di stato, invece di ritentare all'infinito (non
  verificato contro un server con CA privata reale; un test sul grafo delle
  dipendenze impedisce che i due trasporti tornino a divergere).
- **Testo in chiaro (`http://`)**: `normalize_server_url` accetta `http://` e
  `to_ws_url` lo mappa su `ws://`; con `http://` la password viaggia in
  chiaro al login e poi il bearer a ogni richiesta e nell'handshake. Non si
  blocca (un server locale o di sviluppo è legittimo), ma se l'host non è
  loopback (`localhost`, `*.localhost`, `127.0.0.0/8`, `::1`; nessun nome
  viene risolto, quindi gli indirizzi LAN privati contano come remoti) la
  schermata di connessione, quella del token di condivisione e quella del
  recovery code mostrano un avviso e tengono disattivati i pulsanti di
  accesso finché non si conferma esplicitamente. La conferma vale solo in
  memoria per quell'origine (schema, host, porta): se l'indirizzo cambia si
  richiede di nuovo. Lo stesso vale per l'override dell'origine passkey, che
  può essere `http://`; un server `http://` remoto ricordato salta
  l'accesso automatico all'avvio. La logica pura è in `cleartext.rs` di
  `cordiale-core` (issue #201; non provato su un server reale).
- **Versione protocollo**: dichiarata via query param `client_proto`
  sull'URL di upgrade (va messo nei `params` del `Socket`, non nel path).
  - Sotto `min_protocol_version` → `426 Upgrade Required`, body
    `{"error": "upgrade_required", "protocol_version": N, "min_protocol_version": M}`.
  - Omesso → trattato come "current".
  - Non leggibile come intero → anche questo trattato come current, il
    connect ha successo ma la dichiarazione viene scartata silenziosamente.
  - Nessun limite superiore: non esiste (né esisterà) un
    `max_protocol_version`.
  - Il controllo versione avviene **prima** dell'autenticazione.
  - **Cordiale** dichiara `client_proto=70` (intero semplice, la revisione
    del protocollo contro cui è stato verificato leggendo il sorgente del
    server: `CLIENT_PROTOCOL_VERSION` in `protocol.rs`, da alzare solo dopo
    aver riverificato il contratto). Su un `426` la sessione si ferma senza
    ritentare e la finestra mostra "aggiorna Cordiale". Non verificato
    contro un server reale che alzi il floor sopra 34.
- **Payload iniziale**: il primo topic da joinare è il topic utente
  `grappa:user:{user}`; la risposta di join porta `protocol_version`:
  `join "grappa:user:vjt" → {:ok, {"protocol_version": 2}}` — un client che
  ha saltato `GET /api/config` lo impara comunque al connect.

### Topic
| topic | shape |
|---|---|
| user | `grappa:user:{user}` |
| network | `grappa:user:{user}/network:{slug}` |
| channel | `grappa:user:{user}/network:{slug}/channel:{chan}` |

- Il segmento canale è ASCII-folded lato server (solo A-Z): casing diverso
  atterra sulla stessa finestra, ma `#foo[1]` e `#foo{1}` sono topic
  **diversi**; il casing non-ASCII (`#CAFÉ` vs `#café`) **non** viene
  foldato.
- Una finestra query/DM usa come segmento il nick del peer, foldato allo
  stesso modo. Dal v34 al v36 righe di scrollback e voci di
  `query_windows_list` portano anche `dm_conversation_id` (intero, `null` o
  assente su server più vecchi): Cordiale lo legge, solo da
  `query_windows_list` (non dalle righe di scrollback), come `Option<i64>` e
  lo usa solo per riconoscere la stessa finestra dopo un NICK del peer,
  altrimenti ricade sul nick (stesso istante di apertura). Non verificato
  contro un server v34 reale; il merge di due conversazioni non è rilevato
  dall'id.
- Dal v36 ogni riga di scrollback (push `message`, pagine REST, head di
  `GET /boot`) porta `dm_with`: il nick del peer, RAW, su ogni riga di una
  conversazione DM (in ingresso e in uscita), `null` sulle altre; assente su
  server più vecchi (allora vale `channel` == proprio nick). Per decidere se
  una riga è un DM si guarda prima `sender` contro il proprio nick, poi
  `dm_with`. Cordiale non ne ha bisogno oggi: instrada le righe per topic e
  per mittente e non confronta mai `channel` col proprio nick per
  classificare un DM; `dm_with` è letto solo nelle menzioni (v35).
- Dal v37 `dm_conversation_id` sparisce da righe e `query_windows_list`, e
  un NICK (del peer o proprio) non sposta più nulla lato server: la finestra
  query del vecchio nick resta con la sua storia, il prossimo messaggio del
  peer col nuovo nick ne apre una **nuova**, e `query_windows_list` non
  emette nulla per il rename. Cordiale quindi applica l'inferenza del rename
  (`dm_conversation_id`, poi istante di apertura) solo contro server sotto
  v37 o dalla versione sconosciuta: la versione arriva da `GET /api/config`
  e dalla risposta di join del topic utente. Da v37 le due finestre
  coesistono così come arrivano, senza migrazione di cache o bozze e senza
  seguire la selezione; silenziamenti e cursori di lettura non passano dal
  vecchio al nuovo nick (scelta accettata a monte). Il caso di sola
  maiuscola/minuscola resta una stessa finestra. Forma verificata sul
  sorgente del tag `v1.5.12`; non provato in una sessione reale.
- Dal v35 le righe di `mentions_bundle.messages` portano anche `id` e
  `dm_with` (entrambi opzionali: assenti su server più vecchi). Su un DM in
  ingresso `channel` è il **proprio** nick: la finestra di una menzione è
  `dm_with` (nick del peer, RAW) quando non è `null`, altrimenti `channel`.
  Cordiale usa `dm_with` come etichetta nel riepilogo delle menzioni e per
  aprire la finestra giusta (peer se non `null`, altrimenti `channel`, con
  lo stesso fold di ogni finestra). Un clic su una riga apre la finestra,
  chiede `GET .../messages?around=<id>&limit=50`, unisce la pagina alle righe
  note, scorre alla riga e la evidenzia per tre secondi; lo scorrimento usa
  l'altezza media delle righe già misurate, quindi è approssimato. Senza `id`
  (server più vecchio) si ferma alla finestra. Finestra non più aperta, 404 o
  id assente dalla pagina danno un messaggio in barra di stato, non un
  errore generico. Forma verificata sul sorgente del tag `v1.5.12`; il
  parametro `around` è preso dalla issue 238 e non è stato riletto sul
  sorgente server; non provato in una sessione reale.
- **Conteggi della finestra di sé dopo un cambio nick proprio (v37).** Il
  listener sul topic del proprio nick riceve `window_counts` con `channel`
  uguale al segmento del topic, cioè al nick con cui il listener è stato
  joinato (`lib/grappa/window_counts/pusher.ex`). Cicchetto non guarda
  `channel`: assegna il conteggio alla chiave `(rete, nick corrente)`
  (`cicchetto/src/lib/subscribe.ts`, caso `window_counts`). Cordiale
  riconosce il listener solo se il topic corrisponde al nick corrente e poi
  confronta `channel` con quel nick; dopo un `own_nick_changed` il listener
  viene rijoinato col nick nuovo, quindi il confronto torna e il conteggio
  della finestra di sé segue il nick. Un push arrivato sul vecchio topic prima
  del rejoin viene scartato, dove Cicchetto lo assegnerebbe al nick nuovo:
  differenza transitoria, senza effetti oltre il rejoin, lasciata com'è. Il
  conteggio non classifica righe, quindi `dm_with` non serve qui.
- **DM dopo il cambio nick del peer (vista sul client).** Dal protocollo 37 il
  server tiene una finestra query per nick, ciascuna con cronologia, cursore
  di lettura, mute e topic propri. Cordiale non le fonde sul server: tiene un
  collegamento in memoria (`QueryPeerLink`, `queries.rs`) per ogni DM aperto
  il cui peer è stato visto cambiare nick. Solo un evento `nick_change`
  osservato (vecchio nick → nuovo nick, stessa rete, confronto con il
  casemapping della rete) crea o aggiorna il collegamento; mai la somiglianza
  dei nick. Regole: il proprio nick è escluso; se il nuovo nick ha già una
  finestra propria (DM preesistente o nick riusato) o appartiene a un altro
  collegamento, le finestre restano separate; i cambi di sola maiuscola e le
  serie aggiornano l'ultimo nick. Effetti: la finestra resta sotto il nick
  d'apertura (righe, bozza, selezione e scorrimento invariati) e l'invio,
  anche di allegati e comandi (`/me`, `/notice`), va all'ultimo nick, prima
  che arrivi un messaggio; la finestra del nuovo nick, quando il server la
  apre, non compare nella barra laterale, le sue righe confluiscono nel DM
  aperto (dedup per id, cronologia caricata alla selezione), i non letti si
  sommano alla riga del DM e il cursore di lettura viene scritto anche per
  quelle finestre; mute e topic restano quelli di ciascuna finestra e i topic
  di tutte restano sottoscritti. Un messaggio da un nick lasciato dal peer (o dal nick
  d'apertura) chiude il collegamento: le righe e i segni di paginazione delle
  finestre coinvolte vengono azzerati, ognuna ricarica la propria ultima
  pagina, e barra laterale ed etichetta si aggiornano. Lo scorrimento verso
  l'alto pagina ogni finestra dal proprio messaggio più vecchio. I
  collegamenti si azzerano a ogni accesso e cadono con la finestra; la
  riconnessione non ne crea. **Dipendenza dal server (non verificata):** un
  `nick_change` arriva su un topic canale, quindi copre solo i peer che
  condividono un canale con l'utente. Per un peer presente solo nel DM serve
  un evento o una ricerca di identità affidabile da Grappa; senza, il DM
  non viene collegato e il nuovo nick apre una finestra separata.
- **Riga di rinomina sul topic della query vecchia (Grappa 2368/2399).**
  Quando il peer cambia nick, Grappa aggiunge una sola riga `nick_change`
  (`sender` e `channel` = vecchio nick, `meta.new_nick` = nuovo nick,
  `dm_with` nullo) alla finestra query del vecchio nick, solo se è già
  aperta. Non crea la finestra del nuovo nick e non sposta righe, cursori
  né mute. Il server la manda solo a chi condivide un canale col peer al
  momento del cambio. Il Denoise per canale può nasconderla dalla cronologia
  REST; la riga live arriva comunque. Forma e versione del protocollo non
  cambiano. In Cordiale il nuovo nick della riga (letto da `meta.new_nick`,
  mai dal testo) è un'azione: invia `open_query_window` sulla rete della
  finestra aperta e, quando `query_windows_list` elenca il nick, seleziona
  quella query. Con un `QueryPeerLink` attivo la selezione apre il DM già
  aperto (`query_anchor_window`), senza una seconda finestra visibile. Un
  nick già elencato si seleziona subito. Il collegamento non cambia per
  effetto del clic: lo crea solo l'evento osservato.
- **Self-KICK (Grappa 2321, tag `v1.5.12`).** Un KICK subito dal proprio
  utente non toglie più il canale dallo snapshot di rientro
  (`last_joined_channels`): alla riconnessione il canale viene rientrato,
  e un 474 (ban) lo porta in `join_failed` invece di farlo sparire. Solo
  server: sul wire non cambia niente. Cordiale tratta `kicked`, `joined` e
  `join_failed` come stati di finestra, con riga sbiadita nella sidebar
  anche quando l'evento arriva come snapshot di riconnessione sul topic del
  canale (`upsert` della voce di sidebar), quindi il canale non sparisce.
- **Righe larghe (Cicchetto 2310).** Cicchetto ritaglia (`overflow-x: clip`)
  le righe oltre la larghezza del pannello, tipicamente block art mIRC, invece
  di lasciare scorrere il pannello di lato. Le righe di Cordiale sono
  `StyledText` con a-capo automatico dentro una `ListView`; non c'è un
  ritaglio esplicito. Senza una build locale non ho potuto provare una riga
  lunga senza spazi: da controllare a occhio su desktop (vedi
  `docs/feature-matrix.md`).
- I `kind` di evento non riconosciuti vanno ignorati (regola
  additive-only, §3).

### Eventi principali
- **Stato finestra** — `window_pending`, `window_invited`, e i terminali
  `joined`, `join_failed`, `kicked`: broadcast sul topic **utente**, non
  canale (il topic canale li emette solo come snapshot al join). Lo stato
  finestra va guidato dal topic utente fin dal connect.
- **Risposte solo-alla-connessione-richiedente**: `who_reply`,
  `names_reply`, `whois_bundle`, `whowas_bundle`, `server_reply`,
  `banlist_bundle`, `links_bundle` — sul topic utente ma solo al socket
  che ha inviato il comando. Eccezione: `lusers_bundle` fa fan-out a tutte
  le connessioni (anche non richiesto, al connect) — va consumato una volta.
- **Identità ai servizi**: `session_identity_changed` =
  `{"kind": "session_identity_changed", "network_id": N, "identified": bool, "account": string|null}`.
  `identified` è l'unico campo su cui basarsi (mai derivarlo da umode).
  `account` è solo display, può essere `null` anche con `identified: true`.
- **Muting presenza**: join sul topic canale con `{"presence": false}`
  sopprime `join`/`part`/`quit` per quel canale; mai soppressi:
  `nick_change`, `mode`, il proprio `join`/`part`/`quit`. Letto una sola
  volta al join (per cambiare va rifatto il join). Richiede
  `protocol_version >= 7`.
- **DCC**: `dcc_offer` = `{"kind", "network", "channel", "offer_id", "from", "filename", "size"}`;
  `dcc_offer_resolved` = `{"kind", "network", "channel", "offer_id", "resolution": "accepted"|"refused"|"expired"}`.
  Nessun campo `state`. Snapshot a freddo re-inviato al reconnect sul topic
  utente, o via `GET .../dcc_offers`.
- **Reason personalizzati** (v23): `quit_part_reason_changed`
  `{"quit_part_reason": string|null}`, `auto_away_reason_changed`
  `{"auto_away_reason": string|null}` — chiave sempre presente, `null` è
  significativo.
- **Suffisso del nick in auto-away** (v32): `away_nick_suffix_changed`
  `{"away_nick_suffix": string|null}` sul topic utente, chiave sempre
  presente. Qui `null` non nasconde un testo del server: la rinomina è spenta
  (il default di ogni soggetto). Si applica solo all'auto-away, mai a un
  `/away` esplicito, e il server la salta se il nick supererebbe `NICKLEN`: un
  client non deve mai derivare il nick in away come `nick + suffisso`.
  Lettura e scrittura via `GET`/`PUT /me/settings/away-nick-suffix`
  (`422` se il server rifiuta il suffisso). Cordiale lo modifica in Settings →
  General (campo vuoto = rinomina spenta), allinea il campo a un salvataggio
  fatto da un altro device e lascia il nick mostrato a ciò che dicono gli
  eventi nick. Coperto da test con server simulato, non provato contro un
  server reale.
- **Rete staccata o riattaccata** (v28): `DELETE /session/networks/:slug`
  stacca una rete dalla propria sessione (`204`; `404` per uno slug non
  posseduto o non attaccato, una sola risposta per non enumerare le reti;
  `403` per un visitatore) senza perdere nick, SASL, segreti, perform e
  autojoin; `POST /session/networks {network}` la riattacca con tutto quello
  che aveva. Gli eventi `network_detached` e `network_attached`
  `{network_id, network_slug}` sul topic utente non portano stato: dicono cosa
  si è mosso, e la risposta sta in `GET /networks` e `GET /me` (mai dedurre un
  attach da `connection_state_changed`). Cordiale rilegge `GET /boot` e
  `GET /me` a ogni evento, e dalla Home offre Remove (mai ai visitatori) e
  "Available to connect". Non provato contro un server reale.
- **Liste canale**: `isupport_changed` porta `chanmodes_a` e
  `list_modes_queryable` — usare quest'ultimo per l'UI.
- **Modifiche di modo strutturali** (v25): righe `:mode` portano
  `meta.structural: true` quando il token cambia il canale (non un prefisso
  membro); assente su storico pre-v25 = "non noto, tratta come prima".
- **Rate limiting**: budget condiviso per soggetto su ogni verbo WS e su
  ogni scrittura REST non-admin (`POST`/`PUT`/`PATCH`/`DELETE`; `/admin/*`
  e `AdminChannel` sono esenti). Oltre budget: su un verbo WS
  `{"error": "rate_limited", "retry_after_ms": N}` (socket resta aperto); su
  una scrittura REST `429` con lo stesso corpo più un header `Retry-After` in
  secondi. Nulla viene accodato: si aspetta almeno `retry_after_ms`.
  Flood sostenuto → `web_session_severed` `{"code": "rate_limit_flood"}` sul
  topic utente → bearer revocato → socket chiuso. La sessione IRC (bouncer)
  non viene toccata, solo quella web. Cordiale gestisce
  `web_session_severed` e il `429 too_many_attempts` del login. Su un invio
  rifiutato per budget (`429` sulla scrittura REST, `rate_limited` come
  risposta a un verbo WS) legge il `Retry-After` (secondi o data HTTP) o, in
  mancanza, `retry_after_ms`, e lo mostra come attesa nella barra di stato;
  non ritenta da sola e non accoda nulla. Le altre scritture REST rifiutate
  per budget restano un errore come un altro. Non verificato contro un
  server reale.
- **Boot e reconnect (§6a del contratto)**: il budget sopra misura solo le
  scritture, quindi non protegge da un fan-out di `GET`. Quello che lo ferma è
  di solito un proxy con `limit_req`, che risponde `503` (non `429`), senza
  `retry_after_ms` né `Retry-After`. Cordiale fa il boot con `GET /boot` +
  `GET /me` (due richieste, piatte rispetto alla dimensione dell'account) e il
  recupero dopo un reconnect va un canale alla volta con una pausa di 250 ms
  (vedi §1). Un `503` (o `429`) sull'upgrade del WebSocket con `Retry-After`
  allunga l'attesa prima del tentativo successivo (vedi sotto); senza
  l'header vale solo il backoff. Gli altri `503` del proxy non hanno un
  trattamento dedicato, e il refresh
  dopo `channels_changed` rilegge i canali di ogni rete in parallelo: non è
  limitato dalla dimensione dell'account. Non verificato contro un proxy reale.

### Heartbeat / riconnessione
- **Non specificato esplicitamente** nel documento: nessun intervallo di
  heartbeat Phoenix né policy di backoff dichiarata. Cordiale attualmente
  invia il heartbeat ogni 30 secondi e riconnette con backoff esponenziale:
  1 s, 2 s, 4 s... fino a 60 s, ogni attesa variata di ±25% a caso perché i
  client caduti insieme non tornino sullo stesso battito
  (`crates/cordiale-core/src/backoff.rs`, `session.rs`). La crescita riparte
  solo dopo una connessione rimasta agganciata (topic utente joinato) per
  almeno 30 s, non subito dopo l'handshake. Un `Retry-After` su `429`/`503`
  dell'upgrade (secondi o data HTTP, al massimo 5 minuti) è un minimo
  sotto cui l'attesa non scende. Gli stati terminali (`426`, bearer rifiutato,
  certificato non fidato) non ritentano. La barra di stato mostra tra quanti
  secondi parte il prossimo tentativo. Sono parametri del client, non
  prescrizioni del server, e vanno validati su condizioni di rete e istanze
  differenti. Il recupero dello scrollback resta distinto dalla
  riconnessione del socket e segue la paginazione documentata in §4.

### Presenza in primo piano (`visibility`, `client_closing`)
- Ogni socket nasce `:hidden` su Grappa; diventa visibile solo con
  `visibility` `{"visible": true}` sul topic utente dopo il join (il valore
  deve essere un booleano, altrimenti `invalid_payload`). Il report scade dopo
  circa 60 s, quindi Cordiale lo ripete ogni 30 s finché la finestra è in
  primo piano (attiva e non ridotta a icona), lo rimanda dopo ogni rejoin del
  topic utente e manda `visibility` `false` quando la finestra lo perde.
  `client_closing` (payload vuoto) parte alla chiusura dell'app e al
  sign-out. Alimenta l'auto-away e la soppressione dei push. Non verificato
  contro un server reale (vedi `crates/cordiale-core/src/session.rs`).

### 2bis. Forma reale confermata da traffico live (2026-09-20)

Fino a questa data il WebSocket di Cordiale non si era mai connesso con
successo (bug di encoding del bearer nel valore del subprotocollo
`Sec-WebSocket-Protocol`, corretto in questa stessa data), quindi nessuna
delle note seguenti era osservabile prima d'ora — solo `boot.heads`
(storico REST) era mai stato visto. Confermato su traffico live reale (uno
screenshot dell'utente) e sul report a monte dell'utente stesso,
[vjt/grappa-irc#2260](https://github.com/vjt/grappa-irc/issues/2260):

- **Le righe chat live arrivano incapsulate**, non piatte come una riga di
  `boot.heads`: `{"kind": "message", "message": {"kind": "privmsg", "body",
  "channel", "id", "meta", "network", "sender", "server_time"}}`. Il client
  deve leggere `payload.message`, non `payload` direttamente, per ottenere
  la riga "vera" (stessa forma dello storico REST una volta spacchettata).
  Non confermato se `:notice` segue lo stesso incapsulamento — plausibile
  per simmetria (§5b del `CLIENT_PROTOCOL.md` reale tratta `:notice` e
  `:privmsg` come la stessa famiglia di riga), non ancora osservato
  direttamente.
- **`topic_changed`** — kind reale, non documentato in `CLIENT_PROTOCOL.md`
  al momento del report (vedi issue linkata; oggi è nella tabella §9 del
  contratto): `{"channel", "kind":
  "topic_changed", "network", "topic": {"set_at", "set_by", "text"}}`. Il
  campo `topic` è un **oggetto**, non la stringa che questo documento aveva
  ipotizzato altrove prima di questa conferma.
- **Altri sei kind confermati reali ma non documentati** al momento
  dell'issue dell'utente (estratti via grep sul sorgente server, quindi
  limite inferiore, non censimento completo; oggi cinque di questi stanno
  nella tabella §9 del contratto, mentre `parted` non esiste, §2ter): `channel_modes_changed` (snapshot
  dei modi dell'intero canale, es. `{"modes": {"modes": ["r","n","t"],
  "params": {}}}` — diverso da una riga `:mode` per-membro), `parted`
  (probabile stato di finestra "il mio canale si è chiuso", simmetrico a
  `joined` — non ancora osservato un payload di esempio), `read_cursor_set`,
  `away_confirmed`, `bundle_hash`, `query_windows_list`.
- **`joined`** (con `"state": "joined"`) è l'evento di stato-finestra della
  propria connessione — non un peer che entra nel canale (quello resta
  `kind: "join"`, già documentato sopra). Confermato dalla §4 del
  `CLIENT_PROTOCOL.md` reale: `joined`/`join_failed`/`kicked` viaggiano sul
  topic **utente**, e il topic per-canale li ripete una sola volta come
  snapshot al momento del join — un client che aspetta un `joined` live sul
  topic canale non lo vedrà mai arrivare lì.
- **Politica esplicita del documento reale** (§4, non riportata altrove in
  questo file): *"treat unknown `kind` values as ignorable"* — un kind non
  riconosciuto va ignorato silenziosamente, non mostrato all'utente. In
  Cordiale tutti i kind di questa lista hanno un gestore dedicato (`parted`
  a parte, che non esiste: vedi §2ter) e nessuno produce una riga di chat.

### 2ter. Censimento completo dei kind reali (2026-09-20)

Audit diretto sui moduli sorgente Elixir del server (non regex/grep su
poche righe): `session/wire.ex`'s `@type wire_event_kind` è l'insieme
chiuso ufficiale (40 kind), più ogni altro `*/wire.ex` non-admin del repo:
56 kind top-level in totale all'epoca, elencati con il loro carrier in
`crates/cordiale-core/src/wire_event.rs` (`ClientEventKind`). Oggi sono 59:
la tabella §9 del contratto aggiunge `away_nick_suffix_changed` (v32), che
ora sta nell'enum come gli altri (prima veniva scartato da
`ClientEventKind::from_payload` prima di arrivare al suo gestore); il 58° è
`e2e_send_dropped` (protocollo 46) e il 59° è `e2e_message` (issue 450). Riassunto:

- **`"parted"` non esiste**: due commenti nel sorgente server
  (`session/server.ex`, `session/window_state.ex`) confermano che
  l'assenza di broadcast È il segnale di un proprio PART, non un kind
  dedicato. Qualsiasi client che ascolti `kind: "parted"` sta ascoltando
  qualcosa che il server non manda mai.
- **`names_reply`** ha la stessa identica forma di `members_seeded`
  (`{network, channel, members: [{nick, modes}]}`) — seconda via reale per
  il roster iniziale.
- **Kind interni sotto l'involucro `message`** (oltre a `privmsg`/
  `notice`): `action` (CTCP `/me`), `topic` (riga scrollback di cambio
  topic), `kick` (riga scrollback di kick, diversa da `kicked`
  top-level), `server_event` (riga feed server, diversa da `notice`).
- **Aggiornamento (2026-09-30)**: Cordiale gestisce tutti i 58 kind
  (ISUPPORT/umode/identità, stato finestra, WHOIS/WHOWAS/LUSERS/banlist,
  DCC, directory canali, archivio, lifecycle network, presence
  MONITOR/WATCH, notify list, impostazioni server, riepilogo menzioni,
  suffisso del nick in auto-away); l'inventario e il carrier di ciascun kind
  sono in `wire_event.rs`, con un test che ne controlla i nomi univoci e
  l'andata e ritorno (non diffa ancora l'enum contro la tabella §9). La vecchia costante `IGNORED_KINDS` non esiste più: in
  `handle_frame` ogni kind ha un gestore dedicato (o un no-op esplicito,
  come `channel_created`) e solo `message` diventa riga di chat
  (`renders_as_chat_line`).

---

## 3. Versioning e compatibilità

- **`protocol_version`**: cosa parla il server ORA. Dal 2026-08-21 si muove
  per OGNI cambiamento di wire-shape, incluso quello additivo — inversione
  esplicita di una regola precedente. Motivo: l'additività descrive cosa
  EMETTE il server, non cosa RICHIEDE un client; un client che smette di
  tollerare un campo mancante può rompersi contro un server vecchio.
- **`min_protocol_version`**: il floor, si alza solo quando i client vecchi
  non possono più essere serviti (asse diverso, non segue i bump additivi).
- Esposti da `GET /api/config` e dalla risposta di join del topic utente.
- Il WS handshake applica il floor: sotto `min_protocol_version` via
  `client_proto` → `426 upgrade_required`.
- **Regola wire additive-only**: nuovi frame/eventi/campi possono comparire
  in qualsiasi momento; un verbo o campo sconosciuto non è mai fatale in
  nessuna delle due direzioni; i campi esistenti non vengono mai
  ripropositi con un significato diverso.
- **Rimozione = evento raro, non "mai"**: un solo caso documentato —
  `row_count` rimosso dall'entry di archivio alla v8.
- **Linee guida per un client**:
  - Un bump non è di per sé un avviso di rottura — solo
    `min_protocol_version` può rifiutare la connessione.
  - Confrontare con `>=`, mai `==`; mai usare la stringa `version` per il
    gating (solo diagnostica/CTCP VERSION).
  - Continuare a ignorare ciò che non si riconosce.
  - Se Cordiale rende un campo server obbligatorio, si è auto-alzato un
    floor interno: va registrato il `protocol_version` che ha introdotto
    quel campo e va rifiutato/degradato sotto quella soglia — mai inventare
    un valore per un campo che un server vecchio non ha mai mandato.
- **`push_content_encoding`** è una capability, non una versione: è cambiata
  senza muovere `protocol_version`. Un server senza questo campo va trattato
  come "troppo vecchio per push cifrato", non come un bug del client.

---

## 4. Entità di dominio

Il documento non fornisce schemi JSON completi entità-per-entità; quanto
segue è ricostruito da frammenti sparsi (marcato dove è inferenza).

- **network**: identificato da uno slug in ogni path `:network_id`. Ha un
  oggetto `connection` con almeno `registered` (bool). Elencati da
  `GET /networks` (e dentro `GET /boot`).
- **channel**: identificato da `:channel_id` (slug, presumibilmente stesso
  folding ASCII usato per i topic — *inferenza*). Ha: membri, topic, modes,
  read cursor, `window_counts`. Elencati da `GET /networks/:network_id/channels`.
- **query/DM**: stessa entità "channel" a livello di topic — il segmento è
  il nick del peer, foldato come un nome canale.
- **message/riga di scrollback**: ha un `kind` (`privmsg`, `notice`, `mode`,
  `server_event` almeno), un oggetto `meta` (`ctcp_target`,
  `notice_target`, `statusmsg`, `structural`), e `channel` = finestra
  sorgente (non il vero destinatario con `ctcp_target`/`notice_target`).
  Paginabile con `?before=`/`?after=`, contabile con `/messages/count`.
- **archive entry**: `{target, kind, last_activity}`.
- **presence/status**: `join`/`part`/`quit` per canale (sopprimibili);
  `session_identity_changed` per l'identità ai servizi; reason personalizzati
  per il subject stesso. Stato "away" dei **peer**: evento `peer_away`
  `{network, peer, message}` (301 RPL_AWAY fuori da un WHOIS), vedi §6, punto 7.
- **dcc offer**: `{network, channel, offer_id, from, filename, size}` +
  `resolution` quando risolta.
- **display_prefs**: 8 chiavi dalla v29 (vedi §1).

## 4bis. Modello di persistenza confermato dal manutentore (2026-09-18)

Fonte: il manutentore di Grappa/Cicchetto, risposta diretta su
IRC a una domanda esplicita di Sythos, non il contratto client documentato
— riportato qui perché autorevole e perché risolve punti aperti del
documento ufficiale, non perché sostituisce il contratto.

- **Persistito lato server (SQLite di Grappa)**: `networks` +
  `network_servers` (catalogo reti/host) e `network_credentials` — una riga
  per utente-per-rete con nick/ident/SASL e la lista `autojoin_channels`.
  Per i visitatori l'equivalente è `last_joined_channels`, uno snapshot
  cappato a 200 voci.
- **Non persistito**: i canali **attualmente** joinati. Vivono solo nella
  sessione live (`Session.Server`, interrogato via
  `Networks.session_channels/2`), non nel DB.
- **L'albero canali di Cicchetto è l'unione delle due fonti**: ogni voce è
  marcata `source: :autojoin | :joined` (funzione interna
  `merge_channel_sources/2`) — dettaglio implementativo di Cicchetto
  (Elixir), non un campo REST/WS documentato che Cordiale possa leggere
  per nome con certezza. **Una rete "parcheggiata"** (lista autojoin piena,
  zero canali joined) **è uno stato normale, non un errore** — Cordiale
  non deve trattarlo come un caso da segnalare o gestire diversamente.
- **`localStorage` di Cicchetto, contenuto confermato completo**:
  `grappa-token` (il token di sessione, **mai la password**),
  `grappa-subject`, `grappa-client-id`, più preferenze locali di comodo
  (larghezze pannelli, font, formato ora, tema, nicklist colorata, bozze
  di messaggio non spedite in `cicchetto.composeDrafts`). `IndexedDB` non
  usato. Tutto il resto — reti, canali, autojoin, storico — è
  server-side: svuotare il browser e riprendere identico da un altro
  device funziona.

**Conseguenze per Cordiale**: conferma diretta (non più solo inferenza
dalla direttiva "BNC-like" dell'utente) che l'architettura scelta è
corretta — le cartelle locali di Cordiale (percorsi qui sotto) devono restare limitate a preferenze locali di
comodo (lingua, tema — già così) più credenziali via `CredentialStore`
(scelta più sicura di un token in chiaro, non un problema: Cordiale è un
client nativo con accesso al keychain di sistema, non una PWA in
sandbox browser), mai reti/canali/storico, che restano sempre e solo
lato server. Uniche azioni dirette intraprese: aggiunte le bozze di
composizione per-canale (`WorkerState::drafts` in
`crates/cordiale-ui/src/main.rs`, callback `compose-text-changed`),
equivalente diretto di `cicchetto.composeDrafts` — prima mancavano del
tutto e il campo compose-text perdeva/mischiava il contenuto passando da
un canale all'altro. Non modificata l'estrazione di `boot.channels`:
il campo `source: :autojoin | :joined` è un dettaglio interno di
Cicchetto, non un nome di campo REST verificato — inventarlo violerebbe
la disciplina "mai un campo non confermato", quindi Cordiale continua a
trattare ogni voce di `boot.channels` come un canale selezionabile e la
joina in modo lazy al click, comportamento già corretto sia per un
canale già joined sia per uno solo in autojoin.

**File locali, nelle cartelle standard di ogni piattaforma** (un solo punto,
`persistence.rs`, decide i percorsi; con le variabili `XDG_*` su Linux):

| | `settings.json`, `servers.json` | `credentials.json` (fallback offuscato), `input_history.json` | `cordiale.log`, `cordiale.log.1` |
|-|-|-|-|
| Linux | `~/.config/cordiale` | `~/.local/share/cordiale` | `~/.local/state/cordiale` |
| Windows | `%APPDATA%\Cordiale` | `%LOCALAPPDATA%\Cordiale` | `%LOCALAPPDATA%\Cordiale` |
Le credenziali stanno nella cartella dati *locale* perché non devono mai
roamare su un dominio Windows. Nei report (pagina Debug) la home è scritta `~`,
come `%APPDATA%` e `%LOCALAPPDATA%` su Windows, così il nome utente non compare
mai.

Su Unix le cartelle sono create con modo 0700 e i file con 0600 (all'avvio
Cordiale restringe anche quelli lasciati da una versione precedente; su
Windows valgono le ACL del profilo utente). Ogni scrittura di configurazione è
atomica: file temporaneo nella stessa cartella, `fsync`, poi `rename` sul file
finale, così un crash o un disco pieno lasciano il file vecchio intatto. Un
file che non è più JSON valido non viene sovrascritto dal default: al
caricamento è rinominato in `<nome>.corrupt` (l'ultimo sostituisce quello
precedente) e l'app riparte dai valori di default.

**Cronologia dell'input (`input_history.json`).** È un file JSON locale, non
cifrato da questa funzione, nella cartella dati locale (in `~/.cordiale/` se la
migrazione qui sotto fallisce). Ogni lista contiene `account` (URL del server e
identificativo dell'account), `network`, `channel` ed `entries`, con al massimo
16 voci: restano le più recenti. Ogni combinazione di account, rete e canale ha
la sua lista.

- **Casella di composizione** (`input_history.rs`): salva solo l'input dei
  canali in cui si è entrati, non di query, finestre server o canali non
  joinati. La voce è salvata all'invio, senza attendere il server. Per i canali
  cifrati il testo salvato è quello in chiaro.
- **Console Services** (`main.rs`, `ServiceCommandHistory`): stesso file e
  stesso limite, con `channel` = `service:<nome>`. Salva solo i comandi
  accettati dal server e salta un comando uguale all'ultimo salvato. Chiudere
  la console svuota solo la copia in memoria.

**Chiusura e logout.** La chiusura normale dell'app scrive le modifiche in coda
(attesa massima 2 secondi) e conserva il file. Il logout ("Disconnect", "Switch
account", `/quit` o sessione terminata dal server) rimuove tutte le liste
dell'account corrente, canali e console Services; le liste degli altri account
restano, e se non ne resta nessuna il file è cancellato. Scollegare una singola
rete non è un logout. Il logout non rimuove `input_history.json.corrupt`, la
copia di un file che non era più JSON valido. Se il file non si può leggere o
scrivere, le voci possono restare su disco.

**Esclusioni, non complete.** `contains_secret` (`input_history_store.rs`)
esamina solo le righe che iniziano con un solo `/`, senza distinguere maiuscole
e minuscole, e confronta parole intere:

- parole segrete: `identify`, `id`, `login`, `logon`, `auth`, `authenticate`,
  `password`, `pass`, `passwd`, `register`, `recover`, `resetpass`, `sendpass`,
  `confirm`, `verify`, `group`, `ghost`, `regain`, `release`, `oper`;
- nomi dei servizi: `nickserv`, `chanserv`, `memoserv`, `hostserv`, `botserv`,
  `operserv`, `authserv`, `userserv`, `global`, `services`, `ns`, `cs`, `ms`,
  `hs`, `bs`, `os`, `q`, `x`.

Sono escluse le righe in cui:

- il nome del comando è una parola segreta;
- il comando è il nome di un servizio, `/quote` o `/raw`, e un argomento è una
  parola segreta;
- `/msg`, `/query`, `/notice`, `/squery`, `/m` o `/privmsg` hanno un servizio
  come destinatario e il testo contiene una parola segreta;
- il comando è `/e2e join` o `/e2e code` con un argomento;
- `/join` o `/j` hanno una chiave; `/mode` imposta `+k` con un argomento.

La casella di composizione esclude anche le righe che iniziano con un alias
dell'utente. La console Services esclude inoltre ogni comando, con o senza `/`,
che contiene una parola segreta. Restano quindi salvati, per esempio, una
password scritta come testo normale, `/cs set #canale mlock +k chiave`, un
comando verso `NickServ@server` o una riga che inizia con `//`. Il filtro è
riapplicato anche alla lettura del file. Se il filtro cambia, va aggiornato
questo testo insieme al `README.md`.

**Log limitato.** `cordiale.log` oltre 1 MiB è rinominato in `cordiale.log.1`
(sostituendo il precedente) e ne parte uno nuovo: in tutto al massimo circa due
volte il limite, con le righe appena prima di un crash. La dimensione è
controllata alla prima scrittura di ogni avvio e poi ogni 50 scritture, non a
ogni riga. La pagina Debug mostra entrambi i file.

**Migrazione da `~/.cordiale/`** (le versioni precedenti tenevano tutto lì).
All'avvio, se la vecchia cartella esiste, ogni file noto (`settings.json`,
`servers.json`, i loro `.corrupt`, `credentials.json`, `cordiale.log`) è
copiato nella nuova posizione e riletto per verifica; solo quando tutte le
copie sono a posto i vecchi file sono cancellati (e la cartella, se resta
vuota), e l'esito va nel log. Se un file nella nuova posizione esiste già e
differisce, vince quello nuovo e il vecchio resta dov'è; se uno stesso file è
già identico (migrazione interrotta a metà) viene solo cancellato dal vecchio.
Se la migrazione fallisce, le copie fatte sono rimosse, Cordiale continua a
usare `~/.cordiale/` per tutto e lo dice nella pagina Debug ("Storage note"),
senza ripartire da zero in silenzio; riprova al prossimo avvio. In lettura, un
file mancante nella posizione nuova ma presente in `~/.cordiale/` viene letto
da lì.

## 4ter. `/admin/*` e comandi slash — contratto reale (2026-09-19)

Fonte: lettura diretta del sorgente Elixir di `grappa-irc` (commit
`382108e`) e del client di riferimento Cicchetto, via subagent di
ricerca — non il contratto documentato, che su `/admin/*` dice solo che
esiste dietro un flag `is_admin`, senza schema. Riportato qui perché è
l'unica fonte esistente e Cordiale ora ne implementa un sottoinsieme
reale.

### Gating

- REST: scope `/admin` (`router.ex`), pipeline `:admin_authn` — richiede
  `is_admin: true` **e** sessione web piena (`RequireFullSession`): un
  token per-client riceve `403` anche se l'account è admin.
- WebSocket: canale `GrappaWeb.AdminChannel`, topic
  `"grappa:admin:events"`, stesso doppio requisito (`is_admin` +
  `session_kind == :web`).

### Endpoint catalogati (elenco completo, non tutti implementati in Cordiale)

`GET /admin/overview`, `GET/DELETE /admin/visitors[/:id]`,
`POST /admin/visitors/:id/share-token`, `GET /admin/sessions`,
`POST /admin/sessions/:id/disconnect`,
`POST /admin/sessions/:id/reconnect`, `DELETE /admin/sessions/:id`,
`GET/POST /admin/db_latency[/reset]` (mai usato da Cicchetto — solo
`curl`/CLI operatore), `GET/POST/PATCH/DELETE /admin/networks[/:id]`,
`POST/PUT/DELETE .../servers[/:id]`,
`GET/POST/PUT/DELETE .../featured_channels[/:id]`,
`POST /admin/reaper/run`, `POST /admin/circuit/:network_id/reset`,
`GET/PATCH/POST/DELETE /admin/users[/:id]`,
`PUT /admin/users/:id/password`,
`GET/PATCH/POST/DELETE /admin/credentials[/:user_id/:network_id]`,
`GET/PUT /admin/settings`, `GET/DELETE /admin/uploads[/:id]` (mai usato
da Cicchetto), `GET /admin/session_log[/sessions]`,
`GET /admin/ws_presence` (mai usato da Cicchetto),
`GET/POST/PATCH/DELETE /admin/vhosts[/:id]`,
`GET /admin/vhosts/subject_search`,
`POST/DELETE /admin/vhosts/:id/grants[/:grant_id]`.

**Implementato in Cordiale** (`cordiale_core::admin` + `client.rs`,
Settings → Admin, stato al 2026-09-30): panoramica; sessioni (elenco,
disconnect, reconnect, terminate); utenti (elenco, crea, cambia password,
toggle `is_admin`, elimina); visitatori (elenco, elimina); reti (elenco,
crea, modifica, elimina, reset del circuit) con i loro server IRC (aggiungi,
modifica, elimina) e i canali in evidenza; credenziali (elenco, crea, modifica,
elimina); vhost con i grant (crea, modifica, elimina, assegna e revoca, con
ricerca del soggetto); impostazioni server-wide (`GET`/`PUT /admin/settings`,
sottoalberi `upload`, `dcc` e `addressing`); upload (registro ed eliminazione
anticipata); session log; reaper; feed live sul canale WS
`grappa:admin:events`. **Non implementato**:
`POST /admin/visitors/:id/share-token`, `GET/POST /admin/db_latency[/reset]`,
`GET /admin/ws_presence`, `GET /admin/session_log/sessions`. Tutto coperto da
test con server simulato e dal sorgente del server, non provato contro un
server reale.

**Aggiunto con l'issue #143** (dettagli dei contratti, verificati sul
sorgente del server):
`GET /admin/networks/:id/message_count` (`{"message_count": n}`; `404` =
server precedente alla v33 o rete già sparita: «non posso confermare», mai
zero), perché dalla v33 `DELETE /admin/networks/:id` cancella la rete
**con tutto lo scrollback, per ogni soggetto** e l'unico rifiuto rimasto è
`409 credentials_present`; `POST /admin/sessions/:id/reconnect` (solo
visitatori: un subject `user` riceve `400`), `DELETE /admin/sessions/:id`
(ferma il processo senza toccare credenziale o visitatore, idempotente,
`422` sulla propria sessione); `GET/POST/PUT/DELETE
/admin/networks/:id/featured_channels[/:id]` (campi `name`, `description`,
`position`, `enabled`; `409` se già presente, `422` se non è un canale, `400`
per chiavi sconosciute); `PUT /admin/networks/:id/servers/:id` e
`PATCH /admin/credentials/:user_id/:network_id` (chiavi ammesse: `nick`,
`ident`, `realname`, `sasl_user`, `auth_method`, `auth_command_template`,
`autojoin_channels`, `password`; cambiare password o `auth_method` ferma la
sessione viva; dal protocollo 51 la riavvia (vedi §8, «Protocollo 51»); un server
più vecchio la ferma soltanto e risponde `session_action: "stopped"`).
Il cambio di `auth_method` è esposto nell'editor delle credenziali (issue
#744), come nella pagina admin utente di Cicchetto: un solo campo password e
un selettore con `sasl`, `server_pass` e `none`, più il metodo che la
credenziale ha già (`auto`, `nickserv_identify`) per non cambiarlo
all'apertura. L'etichetta del campo segue il metodo (password SASL, PASS del
server, password NickServ). Grappa rifiuta di proposito una chiave
`server_pass` separata: ogni segreto viaggia come `password`. Il client invia
`auth_method` solo se cambia e `password` solo se il campo non è vuoto, così
un campo vuoto non cancella mai un segreto; con `none` non invia la password.
Un nuovo metodo diverso da `none` senza password non parte, perché Grappa
risponde `422`.

Ogni entry (`AdminSession`/`AdminUser`/`AdminNetwork`) è tenuta come
JSON opaco: i nomi dei campi sono confermati dal sorgente, non ogni
tipo nidificato — stessa disciplina di `boot.channels`.

### `/links` — comandi slash e ricostruzione ad albero

Porta unica: `GrappaWeb.GrappaChannel.handle_in/3`
(`lib/grappa_web/channels/grappa_channel.ex`). Catalogo completo dei
comandi (nome, payload, evento di risposta) verificato leggendo ogni
clausola — non riportato per intero qui, solo `/links` perché
esplicitamente richiesto dall'utente per la parità con Cicchetto:

- **Payload**: `{"network_id": int, "mask"?: string}`. **`network_id` è
  un vero intero** (chiave primaria `Grappa.Networks.Network.id`), MAI
  lo slug — verificato sia lato guardia Elixir (`is_integer/1`, nessun
  fallback su slug) sia leggendo Cicchetto stesso, che risolve
  esplicitamente slug→id (`networkIdBySlug`) prima di ogni comando WS.
  Cordiale costruisce questa mappa da `boot.networks` (`slug`+`id`) al
  login (`network_ids_from_boot`); se l'id manca per una rete, il
  comando semplicemente non parte (mai un id inventato/sbagliato).
- **Risposta**: evento `links_bundle` — `{kind: :links_bundle, network,
  mask, entries: [{server, linked_to, hopcount, description}]}`.
  `linked_to` è l'uplink (padre) di ogni server; la radice si
  auto-collega (`server == linked_to`, `hopcount 0`). È uno spanning
  tree per costruzione del protocollo IRC (niente loop), non una lista
  piatta — e Cicchetto lo tratta esplicitamente come tale
  (`linksLayout.ts`: layout radiale, non forza-diretto, "un albero è
  più leggibile con un layout deterministico che con una simulazione
  fisica").
- **Ricostruzione**: `cordiale_core::links::build_links_tree` replica
  la stessa semantica di `buildTree()` di Cicchetto — selezione radice
  (auto-collegata > hopcount minimo > primo elemento), riparenting
  degli orfani (uplink mancante dalla risposta) sulla radice, sicurezza
  sui cicli (mai un nodo perso), `depth` ricostruita tenuta
  esplicitamente distinta da `hopcount` riportato dal server (possono
  differire su una risposta mascherata/parziale) — testato con 7 casi
  unitari puri, nessun bisogno di un server reale.
- **Resa visiva**: Cicchetto disegna un layout radiale SVG interattivo
  (pan/zoom, colore per profondità, `cicchetto/src/lib/linksLayout.ts` +
  `LinksModal.tsx`). Cordiale mostra entrambe le rese insieme in **un
  solo pannello flottante non modale** (`links-popup-open`) sopra la
  chat, senza cambiare schermata, canale o bozza: grafo a sinistra (75%
  della larghezza) e colonna scorrevole dei nomi indentati per profondità
  a destra (25%), con zoom e scorrimento del grafo. Nessun bottone "Show
  graph" e nessuna seconda finestra. Il layout radiale è reale:
  `cordiale_core::links::radial_layout` posiziona
  ogni nodo per angolo (foglie = fette angolari uguali, nodo interno =
  media angolare dei figli, stesso principio di `assignAngles()` di
  Cicchetto) e raggio (`depth * ring_gap`, non `hopcount`), disegnato
  con l'elemento nativo Slint `Path` (proprietà `commands`, sintassi SVG
  path standard) per gli archi e `Rectangle`/`Text` posizionati per
  coordinate assolute per i nodi — niente caricamento SVG runtime,
  niente dipendenza da rendering esterno. Il colore è fisso per
  nodo invece che per profondità (evitato il tipo `color` come campo di
  struct, non verificato con certezza — vedi §0septies). `hopcount` è
  mostrato accanto al nome server nella lista testuale, mai confuso con
  la profondità che guida il layout.
- **Instradamento non confermato**: non è specificato con certezza su
  quale topic Grappa si aspetti il comando `links` in arrivo (topic
  utente vs topic rete) — Cordiale lo invia sul topic utente
  (`grappa:user:{user}`, sempre joinato), la scelta più plausibile dato
  che le risposte "bundle" sono descritte come pushate sul topic
  utente nella maggioranza dei casi. Da confermare col test sul campo.
- **Nome evento non confermato**: idem, non è certo se il nome Phoenix
  `event` della risposta sia letteralmente `"links_bundle"` oppure se
  il vero discriminante sia il campo `kind` dentro il payload (il
  moduledoc del canale dice solo che "ogni push condivide un
  discriminante `kind:`"). Cordiale riconosce **entrambe** le
  interpretazioni (`frame.event == "links_bundle" || payload.kind ==
  "links_bundle"`), per non scommettere su una sola lettura non
  verificabile senza un server reale.

## 4quater. Profilo self-service (non-admin) — contratto reale (2026-09-19)

Correzione esplicita dell'utente: Grappa è un deployment standalone,
senza scrittura di settings server-wide né provisioning utenti lato
client (così giudicati il 2026-09-19; `/admin/settings` write e
`/admin/users` create/password sono stati poi implementati in Settings →
Admin, vedi §4ter). Quello che
**serve davvero**, come in Cicchetto originale, è che ogni utente possa
modificare il **proprio** profilo di rete. Fonte: lettura diretta di
`cicchetto/src/SettingsDrawer.tsx` (non `AdminPane.tsx`) + le route
Elixir non-admin corrispondenti, via subagent dedicato.

Due scope di autorizzazione distinti, **mai** un id utente esplicito in
path/body — sempre risolto dal bearer token lato server:
- `/networks/:network_id/*` — `ResolveNetwork` verifica che il subject
  del token abbia una credenziale su quella rete; mismatch → `404`
  uniforme (nessuna fuga di informazione).
- `/me/settings/*` — scope diretto dal token via `Subject.from_assigns`.

**Identità per-rete** — `PATCH /networks/:slug/identity`, body
`{nick?, ident?, realname?}` (stringa vuota = reset al default,
campo omesso = invariato). **Solo questi tre campi**: `sasl_user` e
`auth_command_template` restano admin-only (whitelist verificata
server-side, non assunta). `autojoin_channels` **non ha un endpoint di
modifica diretta** — si ottiene implicitamente joinando/lasciando un
canale (`POST`/`DELETE /networks/:network_id/channels[/:channel_id]`),
quindi Cordiale non lo espone come campo editabile in Settings.
Implementato in Cordiale: `cordiale_core::profile::
NetworkIdentityRequest` + `GrappaClient::update_network_identity`,
UI in Settings → General (selettore rete + 3 campi + Save). **Nessun
`GET` self-service esiste** per leggere l'identità corrente — i campi
partono vuoti (salvare senza modificare = nessun cambiamento, mai un
valore inventato).

**Vhost self-service** — `GET`/`PUT /me/settings/vhost`. GET →
`{available: [{address, in_pool, granted, name}], selection: [string]}`;
PUT body `{selection: [string]}`, replace totale non diff. "L'utente si
autoseleziona sempre" (commento nel sorgente Cicchetto) — nessun pin
admin residuo da conciliare. Implementato: `VhostSettingsView`/
`VhostSelectionRequest`, UI in Settings → Source Address: scelta singola;
l'indirizzo attivo è il primo di `selection` presente anche in `available`;
la scelta di un altro indirizzo è un PUT con quel solo indirizzo. La
famiglia IPv4/IPv6 si legge dal testo dell'indirizzo. Stati caricamento,
vuoto ed errore nel pannello; le righe si svuotano a ogni lettura, così
nessun indirizzo di un altro server resta visibile.
**Campi non presenti nella risposta:** nessun "IP sorgente corrente"
separato da `selection`, nessun campo rDNS e nessun elenco di alias:
`name` è l'unico nome riportato dal server e si mostra com'è. Cordiale non
inventa né risolve rDNS o alias. Admin → Vhosts mostra gli stessi indirizzi
da `GET /admin/vhosts`.
**Admin, campi presenti e mancanti:** ogni voce di `vhosts` ha `id`,
`address`, `in_pool`, `generally_available`, `inserted_at`, `updated_at`
(tipo `VhostsAdminWireVhostJson` di Cicchetto, specchio di
`Grappa.Vhosts.AdminWire`); ogni `grants` ha `id`, `vhost_id`,
`subject_type`, `subject_id`, `subject_label`. **Non c'è alcun campo `name`,
rDNS o alias** nella risposta admin. Admin → Vhosts mostra quindi indirizzo e
flag di pool; legge `name` solo se il server un giorno lo invia, con lo
stesso formato `indirizzo (nome)` di Settings (`admin_vhost_label` e
`VhostOption::display_label`; test `admin_vhost_rows_match_the_settings_options`).
Nessun nome è mai calcolato in locale.

**Ignores** (per-rete) — `GET/POST /networks/:slug/ignores`,
`DELETE /networks/:slug/ignores/:mask`. Risposta mutazione include
`outcome: "added"|"already_ignored"|"removed"|"not_ignored"`.
Dalla v31 una regola è la **coppia** `(mask, text_pattern)`: la risposta ha
ancora `masks` (solo le stringhe, compat) e in più `entries`
`[{mask, text_pattern|null}]`; due regole possono condividere la stessa
mask, quindi l'identità è la coppia. `POST` accetta `{mask, text_pattern?}`
(`422 invalid_text_pattern` se vuoto o con CR/LF, `422 invalid_mask` per la
mask); `DELETE` porta il pattern in query (`?text_pattern=`) e senza
rimuove solo la regola senza pattern. Cordiale legge `entries` (ripiegando su
`masks` coi server vecchi), aggiunge e rimuove la coppia esatta, e
`/ignore <mask> [pattern]`. Implementato per intero con lista + form
aggiungi in Settings; non provato contro un server v31 reale.

**Aliases** (account-scoped, non per-rete) — `GET/PUT
/me/settings/aliases`, body `{aliases: {comando: espansione}}`,
replace totale della mappa (nessun PATCH/diff). **Confermato
server-persistito** — corregge una nota precedente di questo
documento che diceva "presumibilmente client-local", mai verificata
prima d'ora. Implementato con fetch-modifica-PUT per ogni
aggiunta/rimozione (nessun endpoint diff, quindi si rilegge sempre lo
stato attuale prima di scrivere).

**Perform** (per-rete) — `GET/PUT /networks/:slug/perform`, body
`{perform_list?, oper_pass?}` (`oper_pass` write-only, omesso = invariato,
e una chiave legacy `nickserv_pass` nel body riceve `410 Gone` lato
server). In Cordiale l'editor è un `TextEdit` multi-riga, con un comando
IRC per riga. Il testo, a capo compresi, è inviato senza modifiche come
unica stringa `perform_list` tramite la `PUT` della rete selezionata.
`oper_pass` non è esposto in UI (dato sensibile, scope minimo) e Cordiale
non lo invia mai.

**Watchlist di presenza** (per-rete, REST) — `POST /networks/:slug/notify
{nicks: [string]}`, `DELETE /networks/:slug/notify/:nick`. **Nessun
`GET` self-service**: Cicchetto stesso non ne ha uno, lo stato arriva
via lo snapshot WS `notify_list` (dopo il join e dopo ogni modifica), che
Cordiale applica per rete sostituendo l'intera lista; la presenza dei nick
arriva da `presence_snapshot`/`presence_changed`.

**Watchlist per parola chiave** — **non REST**: push WS
`ch.push("watchlist", {action: "add"|"del"|"list", pattern})` sul
topic utente (mai un endpoint `/highlight*` nel router). Verificato sul
sorgente del server (`GrappaWeb.GrappaChannel`): tutte e tre le azioni
rispondono `ok` con `{patterns: [string]}` (la lista risultante) oppure
`error` con `{error: ...}` (`save_failed`, `not_found` per il `del` di un
pattern assente). Cordiale traccia ogni push con
`SessionHandle::send_request_until` e cambia la lista locale solo con una
risposta `ok`. La richiesta parte solo sulla connessione che l'ha accettata
e prima della scadenza di 15 secondi: senza connessione fallisce subito e non
viene inviata dopo la riconnessione. Una richiesta senza risposta scade dopo
15 secondi o alla caduta della connessione, con un errore a schermo; la
risposta tardiva è ignorata. Un comando già scritto sul socket può comunque
essere applicato dal server: a ogni riconnessione la lista viene richiesta di
nuovo. Non ancora provato contro un server reale.

**Profilo esteso e avatar** (Settings → Generale → Profilo di rete) — `PATCH /networks/:slug/profile` con `{age?, gender?, location?, languages?, custom?}` (stringhe; campo omesso = invariato, `""` = cancella). `gender` ammette solo `male`, `female`, `nonbinary` o vuoto; gli altri quattro campi al massimo 100 byte (non caratteri) e senza CR/LF/NUL, altrimenti `422`. Non riavvia la connessione. `PUT /networks/:slug/avatar` è multipart con campo `file`: stessa allowlist MIME e stesso tetto per file delle immagini di `POST /api/uploads` (`415` tipo non immagine, `413` oltre il tetto, `507` spazio esaurito), `400` se il file manca; `DELETE /networks/:slug/avatar` risponde `200` anche senza avatar. Le tre chiamate rispondono con la credenziale aggiornata (`avatar_url`, `null` se assente). Cordiale invia solo i campi cambiati rispetto all'ultimo valore letto da `GET /networks`. Verificato sul codice del server, non ancora provato contro un server reale.

**Limiti di avatar e sfondo** — L'avatar usa `image_per_file_cap_bytes`:
Cordiale controlla la dimensione prima di leggere il file e non legge più di
un byte oltre il tetto. Se il server non ha annunciato i limiti, decide il
server (`413`). `POST /themes/background` ha un tetto fisso di 8 MiB
(`@max_bytes` in `Grappa.Themes.BackgroundImage`, verificato sul sorgente del
server; `docs/CLIENT_PROTOCOL.md` non lo indica): oltre, il server risponde
`413` `too_large`. Cordiale applica lo stesso tetto prima di leggere il file.
`MAX_WALLPAPER_BYTES` riguarda solo il download. Lettura e invio
girano in un task separato; logout, cambio rete (avatar) e chiusura
dell'editor (sfondo) li annullano.

**Non implementato per scelta esplicita** (non ambiguità, elencato per
completezza; aggiornato al 2026-09-30): password/`server_pass` di rete
(`PUT /networks/:slug/password`, `GET/PUT /networks/:slug/server_pass` — dati
sensibili) e `oper_pass` (non esposto in UI). Il blocco minore di
`/me/settings/*` invece c'è, in Settings → General: upload-retention e
conferma degli upload, quit/part reason, auto-away reason e debounce,
suffisso del nick in auto-away, opt-in ai profili dei peer
(`show-peer-profiles`) e, per rete, `dcc-auto-accept`.

Le due preferenze di upload (`upload-ttl-seconds` e `upload-confirm-enabled`)
si leggono separatamente: ognuna è in caricamento, confermata o fallita, e si
azzera a login e logout. Una risposta senza un valore valido è un errore
(`null` è valido solo per il TTL). Quando un valore non è noto:

- conferma ignota: Cordiale chiede sempre prima di caricare;
- TTL ignoto: Cordiale non invia `expire` e il server usa il suo default.

Gli upload usano solo l'ultimo valore confermato dal server. Mentre un
salvataggio è in corso Cordiale chiede sempre conferma e il TTL resta quello
confermato. Se il server rifiuta, o il salvataggio non parte, valgono i valori
confermati. Senza una risposta chiara (timeout, errore di rete o 5xx) Cordiale
rilegge il valore; se anche la lettura fallisce, chiede conferma. In questo caso
continua a chiederla, anche dopo un nuovo tentativo rifiutato, finché un
salvataggio o una lettura non danno il valore del server.

Settings mostra «Retry» per le letture e i salvataggi falliti.

---

## 5. Guest/visitor e ruolo admin

### Guest/visitor
La documentazione **non descrive alcun meccanismo di accesso guest/visitor**
in modo esplicito:
- L'unica occorrenza di "Guest" è `Guest87449`, un nickname di esempio
  illustrativo nella spiegazione del folding ASCII dei topic — non un
  flusso di autenticazione guest.
- L'unica occorrenza di "visitor" è il campo `per_visitor_cap_bytes` (v26)
  nella proiezione delle impostazioni server, accanto a
  `per_user_cap_bytes`. Questo implica (inferenza) che lato server esista
  una categoria di subject distinta da un "user" pieno, con una propria
  quota di upload — ma il documento non descrive come un visitor viene
  creato/autenticato, quali permessi ha, o se è raggiungibile da un client
  come Cordiale. I due campi sono esplicitamente "leggibili ma non
  azionabili" (pensati per la UI admin).
- **Conclusione (contratto documentato)**: se un vero meccanismo
  guest/visitor esiste lato server, non è nel contratto documentato — è,
  nella migliore delle ipotesi, teorico/implicito da un solo campo di
  configurazione.

### Aggiornamento: verifica empirica contro `irc.sindro.me` (2026-09-18)

Su richiesta esplicita dell'utente, testato direttamente contro il server
reale (non contro un mock) con `curl`. **Il meccanismo esiste davvero**,
ma non è quello documentato nel contratto client — è stato osservato, non
letto in una spec:

- `POST /auth/login` con `{"identifier": "guest", "password": "guest"}` ha
  risposto `200` con un token reale e
  `"subject": {"id": "...", "registered": false, "kind": "visitor", "incognito": false}`.
- Un secondo tentativo identico con `identifier: "guest"` ma una password
  diversa ha risposto **non** con `401 invalid_credentials` (come da
  contratto documentato per credenziali errate) ma con
  `{"error": "anon_collision"}` — un codice errore **non presente nel
  contratto documentato**. Ipotesi non verificata: l'identifier `"guest"`
  è un varco riservato per sessioni anonime, e la collisione nasce perché
  la prima sessione anonima era ancora attiva (le sessioni visitor hanno
  un `expires_at`, osservato ~2 giorni nel futuro), non da un problema di
  password.
- Con il token ottenuto, `GET /boot` e `GET /me` hanno risposto
  regolarmente (non `403`): il token visitor ha accesso a boot/me come un
  token normale. `GET /boot` ha assegnato automaticamente un network
  (`slug: "azzurra"`, `nick: "guest"`, `connection_state: "connected"`).
  `GET /me` ha mostrato `"kind": "visitor"`, `"registered": false`,
  `"home_data": {"available_networks": [...]}` con un elenco di altri
  network selezionabili (`efnet`, `ircnet`, `libera`, `oftc`, `rizon`,
  `undernet`).
- **Bonus utile**: questa stessa chiamata ha confermato in pratica la
  forma reale di `networks[]` in `/boot` — campi osservati: `id`
  (numerico, non lo `slug` ipotizzato altrove come identificatore),
  `location`, `connection` (`port`, `registered`, `server`, `tls`,
  `connected_at`), `custom`, `kind`, `inserted_at`, `updated_at`, `age`,
  `nick`, `slug`, `connection_state`, `ident`, `realname`,
  `connection_state_changed_at`, `connection_state_reason`,
  `services_flavor`, `avatar_url`, `gender`, `languages`. `channels` è
  confermato chiavato per slug network. Tutto compatibile con i tipi
  opachi già usati in `cordiale-core::rest::BootResponse`/`MeResponse`
  (nessuna modifica di codice necessaria: i campi extra sconosciuti
  vengono ignorati da `serde` come previsto).
- **Cosa resta NON verificato**: se `"guest"` è un identifier
  universale del protocollo Grappa o una particolarità di configurazione
  di questa specifica istanza; cosa determina realmente il campo
  `password` in questo flusso (valore libero? nickname richiesto?
  ignorato?); se è possibile scegliere il network invece di quello
  assegnato automaticamente; se esistono limiti di rate specifici per le
  sessioni anonime oltre a quelli generali già documentati.
- **Implicazione per Cordiale**: il meccanismo è confermato reale su
  questa istanza. La decisione di prodotto approvata è che una connessione
  con password vuota tenti il flusso guest, inviando `guest`/`guest`; il
  codice salva solo il token bearer restituito dal server, non la password
  immessa. Il server resta l'autorità: il protocollo non garantisce che il
  flusso funzioni su altre istanze. La semantica del campo `password`, la
  scelta del network e i limiti specifici visitor restano non verificati.

### Ruolo admin
- `/admin/*` (REST) e `AdminChannel` (WS) sono gated da un flag `is_admin`,
  esenti dal rate limiting condiviso.
- Un token per-client non può mai accedere a `/admin/*`
  (`403 client_token_scope`) — richiede sessione browser piena.
- **Il documento non spiega come un subject diventi admin**: nessun
  endpoint, campo o evento documentato per assegnare/revocare `is_admin`.
  Citato solo come gate esistente, mai come procedura ("Il ruolo admin è
  assegnato dal server... Cordiale non lo deduce da campi locali").

---

## 6. Domande aperte / punti non chiari

1. **Parametri di heartbeat e riconnessione WebSocket** — il contratto
   Grappa non prescrive intervalli o backoff. Cordiale implementa un
   heartbeat Phoenix ogni 30 secondi e una riconnessione con backoff
   esponenziale da 1 a 60 secondi, con jitter di ±25% e rispetto di
   `Retry-After` (`crates/cordiale-core/src/backoff.rs`, `session.rs`); sono
   scelte del client, non garanzie del server, da validare su altre
   condizioni di rete/istanze.
2. **Portabilità del login guest/visitor** — il contratto non definisce un
   flusso universale; `guest`/`guest` è stato verificato solo su
   `irc.sindro.me`. La password vuota attiva quel tentativo in Cordiale,
   ma server diversi possono rifiutarlo. Da verificare su altre istanze.
3. **Assegnazione ruolo admin** — nessuna procedura documentata.
4. **Endpoint di registrazione/signup** — assente dal documento, ma
   cicchetto ha un wizard di registrazione lato UI: o è un gap di
   documentazione, o cicchetto usa un provisioning lato operatore diverso.
   Da chiarire prima di decidere se Cordiale deve offrire un percorso di
   registrazione.
5. **Endpoint di upload generico (POST)** — *chiarito dal sorgente*
   (non ancora in `CLIENT_PROTOCOL.md`): `POST /api/uploads` multipart con
   campo `file` (MIME dichiarato dal client, lista chiusa immagini/video/
   documenti/audio, altrimenti 415) e `expire` opzionale (3600, 43200,
   86400, 259200 secondi; predefinito 86400); limite per file per categoria
   (413) e quota di spazio (507); risposta 201 `{slug, url, expires_at}`.
   Cordiale lo usa dalla graffetta e pubblica il link come Cicchetto.
6. **Schema completo delle entità** — §4 di questo documento è una
   ricostruzione da menzioni sparse, non una trascrizione di uno schema
   pubblicato.
7. **Stato "away" dei peer** — *risolto*: l'evento `peer_away`
   `{network, peer, message}` sul topic utente porta il 301 RPL_AWAY
   ricevuto fuori da un WHOIS (dentro un WHOIS resta nel campo
   `away_message` di `whois_bundle`). Cordiale lo mostra come banner
   sopra la finestra privata del peer.
8. **`presence_filter` in `display_prefs`** — chiarito dal sorgente del
   server: è il Denoise per canale (join/part/quit/nick_change/mode, esclusi i
   `mode` con `meta.structural`), distinto dal join-param `{"presence":
   false}` (§2). Il server applica la stessa regola alle pagine di storico
   REST: con "hide" omette quelle righe, quindi dopo un "show" Cordiale
   rilegge l'ultima pagina.
9. Alcune superfici (schema completo `/admin/*`, TOTP, passkey, recovery
   codes, upload) non sono (o non erano) nel contratto client documentato e
   sono lette dal sorgente server e da Cicchetto. Il perimetro è andato oltre
   la Fase 1: TOTP con recovery code (issue #118), upload e admin sono
   implementati (§1, §4ter). Delle passkey ci sono elenco, eliminazione e la
   ceremonia WebAuthn (Windows; Linux con la feature opzionale
   `ctap-hid`, non abilitata nei pacchetti di rilascio), non verificata con un
   autenticatore reale: vedi [`passkey-spike.md`](./passkey-spike.md).

---

## 7. Implicazioni dirette per il design di Cordiale (Fase 1)

- Il modello `Profilo` deve trattare password e token per-client come lo
  stesso campo wire (`password` in `POST /auth/login`), ma va mantenuta una
  distinzione interna esplicita per permettere una
  UX diversa (es. "Password" vs "Client token") e per gestire
  correttamente `403 client_token_scope` come errore di scope e non di
  credenziali (niente retry, niente "riprova la password").
  - **Nota importante**: `403 client_token_scope` implica che le operazioni
    account-only (TOTP, passkey, gestione dei token, eliminazione account)
    **non possono essere svolte da Cordiale con un token per-client**. Con
    una sessione password Cordiale offre TOTP, elenco/eliminazione delle
    passkey e la condivisione di sessione (Settings → Security). Nei build con
    una ceremonia WebAuthn (vedi [`passkey-spike.md`](./passkey-spike.md))
    offre anche l'accesso con passkey, la registrazione e il cambio modo;
    negli altri queste operazioni restano da Cicchetto. La gestione dei token
    per-client e l'eliminazione dell'account restano sempre da Cicchetto e
    vanno segnalate come "vai sul browser".
- Il bootstrap REST va sequenziato come: `GET /api/config` (verifica
  versione) → `POST /auth/login` (o bearer diretto se token già noto) →
  `GET /boot` + `GET /me` in parallelo → join topic utente WS (che conferma
  di nuovo `protocol_version`).
- `GET /boot` e `GET /me` si ripetono in caso di errore transitorio: 500, 502,
  503, 504, timeout ed errore di connessione, in 3 tentativi con attese di 2 s
  e 5 s. Ogni altro stato è definitivo e un 401 con bearer salvato resta
  `BearerRejected`. Si ripete solo la richiesta fallita con lo stesso token:
  `POST /auth/login`, TOTP, codice di recupero e share token non si ripetono
  mai. Ogni tentativo fallito scrive una riga nel log (endpoint, numero del
  tentativo, stato HTTP, `timeout` o `connect`; mai token né corpo). La UI
  mostra «Il server è lento» durante l'attesa e, dopo l'ultimo errore, il
  numero di stato o un testo per il timeout. Il refresh in `frames.rs` non
  ripete.
- Il parser deve confrontare `protocol_version` con `>=`, mai `==`, e
  ignorare i campi sconosciuti. Per i kind evento, Cordiale gestisce
  tutti i 58 kind dell'inventario upstream attuale; un kind top-level
  futuro non ancora censito viene scartato in silenzio
  (`ClientEventKind::from_payload`), come prescrive il contratto.
- Una password vuota nel form Connect avvia il tentativo guest osservato
  (`identifier: "guest"`, `password: "guest"`). È una scelta approvata e
  implementata, non una capability garantita dal contratto: il server
  decide se accettarlo e Cordiale non deve presentarlo come universale.
- Il modello dominio iniziale (network/channel/query/message) può basarsi
  sui campi qui documentati; i campi non documentati vanno trattati come
  opachi/opzionali, mai assunti.

---

## 8. Protocolli 38–46: stato in Cordiale (2026-10-22)

Source: Grappa `docs/CLIENT_PROTOCOL.md` and `lib/grappa/protocol.ex` on
`main`, checked on 2026-11-03 (`@protocol_version` 54,
`@min_protocol_version` 1). `CLIENT_PROTOCOL_VERSION` does not list each
feature. It declares the highest protocol revision that Cordiale has reviewed
in full. It was 37 when this table started, 50 after slice 37 of umbrella 416,
51 after the admin change below, and 54 after consent v53 and `no_such_nick`
v54. The internal `MIN_SUPPORTED_PROTOCOL_VERSION` stays at 1.

| Versione | Contenuto | Stato in Cordiale |
|---|---|---|
| 38 | `GET`/`PUT /me/settings/ban-mask-form` | Già supportato (`fetch_ban_mask_form`, `set_ban_mask_form`; issue 271). Assente o 404 = `host`. |
| 39 | Default server dell'auto-away: `auto_away.default_debounce_seconds` in `server_settings_changed` (snapshot dopo il join e push) | Supportato. Il valore risolto (secondi, `0` = spento) si legge a ogni `server_settings_changed`, resta separato dall'override dell'utente (`auto_away_debounce_changed`) e compare sotto il campo del ritardo in Settings. Se il sottoalbero manca (server < 39) o il valore non è un intero non negativo, non si mostra nessun numero. |
| 40 | Cursori a tempo `before_time`, `after_time`, `around_time` (millisecondi epoch) sulla cronologia | Livello REST pronto: `GrappaClient::fetch_messages_by_time` con `HistoryTimeCursor`. Un solo cursore per chiamata, quindi mai insieme a un cursore a id (il server risponde 400 a due qualsiasi dei sei). Rifiutato prima dell'invio sotto la 40 o con versione ignota, perché un server vecchio ignora il parametro e risponde con l'ultima pagina. Nessun chiamante nella UI: serve solo alla parità di protocollo e non blocca l'E2E. La cronologia in uso resta a id. |
| 41 | `truncated` in `mentions_bundle` | Già supportato (`frames.rs`, riga `mentions-truncated`). |
| 42 | E2E relay: `POST /networks/:id/e2e/messages` and `e2e_message` | Implemented in `client.rs`, `e2e_engine.rs`, and `e2e_runtime.rs`. Cordiale sends typed encrypted frames and routes received frames to the Olm engine. It does not send clear text as a fallback. |
| 43 | Offline queue: device inbox, inbox acknowledgements, and `id` in `e2e_message` | Implemented in `e2e_device_routes.rs`, `e2e_engine.rs`, and `e2e_runtime.rs`. Cordiale drains each device inbox, deduplicates queue IDs, stores handled messages in sealed history, and acknowledges processed rows. |
| 44 | Bundle di chiavi: `POST`/`GET`/`DELETE /networks/:id/e2e/keys` | Dal 49 le chiavi sono per dispositivo (`/e2e/devices/:did/keys`) e `DELETE /e2e/keys` butta l'intera identità: chiamate e pubblicazione del bundle in `e2e_provision.rs` (issue 451, vedi sotto). |
| 45 | Buste di inbox e 202 dell'invio dichiarate nello schema generato | Nessun nuovo byte sul filo e nessun endpoint nuovo: non richiede codice. |
| 46 | Pacing, `expires_at`, `e2e_send_dropped` | Richiesta di invio tipizzata (issue 358): `E2eSendRequest` in `rest.rs`, fixture in `crates/cordiale-core/tests/fixtures/e2e/send_request.json`. Issue 384: `GrappaClient::send_e2e_message` (`POST /networks/:id/e2e/messages`) classifica 202, 422 `too_late` e 400 con `classify_send_response`; `SendBook` e `route_e2e_send_dropped` (`session.rs`) applicano una volta sola l'evento `e2e_send_dropped`, per chiave rete, destinatario e id messaggio. I campi dell'evento sono `network`, `target`, `msgid` e `reason` (issue 450); il `msgid` del corpo del 202 si legge in `SendAnswer`. Il pacing a runtime è dell'issue 359. |
| 52 | NACK `from_did: "*"` when no peer device can read a message | The inbox parser accepts `*` for `keys`, and for `nack` from protocol 52. The engine checks the message ID, nick, and signed device list from send time. It marks the row as unreadable. It does not retry or ask for keys without a user action. |
| 53 | Consent to start an E2E chat: `/e2e/requests`, `e2e_request`, and `e2e_request_gone` | Typed API routes are in `client.rs` and `rest.rs`. The worker reads the request list on connect and reconnect. A new chat starts only after a user action. After acceptance, Cordiale opens `🔒<user>` and asks for keys. Refusal does not need an E2E identity. |
| 54 | `no_such_nick` event after a 401 for a missing nick | The event router accepts the kind. The engine fails only text that waits for keys, stops key requests, and clears the nick's pacing state. Text that Grappa accepted stays in its original state. |

The event inventory has 66 kinds (with `e2e_incoming` and
`e2e_incoming_lost` of protocol 59, §4l). Cordiale must include
`e2e_pairing_message` and `e2e_pairing_closed`. Otherwise the first filter in
`frames.rs` drops them before the pairing handler can read them.

## E2E protocollo 59: messaggio in arrivo (§4l)

Il server invia `e2e_incoming` e `e2e_incoming_lost` solo a un client che
dichiara `client_proto=59` o più; Cordiale dichiara 70 (`CLIENT_PROTOCOL_VERSION`). I protocolli 56-58
aggiungono campi e la rotta di upload cifrato, che Cordiale usa dalla v58 (sezione «E2E files: v58»).
La dichiarazione è corretta perché Cordiale legge il campo `channel` (v63), usa la porta di invio dei canali
(v62), gestisce `422 no_query_window` (v65, sezione «Cursore di lettura di una query chiusa») e
`not_registered` (v68, section "Protocol 68"). Il
protocollo 64 (`keep_nick`, evento `keep_nick_changed`) è ignorato: un evento sconosciuto non cambia stato. Il protocollo 60 non porta nulla che Cordiale legga. La rotta dei conteggi dei comandi (v61) e i
campi di indirizzo di `whois_bundle` (v62) non sono usati: sono campi o rotte facoltativi, ignorati.
Il test `client_declares_protocol_70_with_the_channel_rows` (`protocol.rs`) fissa questi valori.

- `e2e_incoming` (`network`, `from`, `from_did`, `to`, `msgid`) arriva una volta
  per un PKMSG o MSG su più righe, mai per uno su una riga. `to` è un id
  dispositivo o `*`: Cordiale lo usa solo se è il proprio id o `*`. Mostra una
  riga di avanzamento senza contenuto nella finestra cifrata del mittente
  (`from` è il nick raw).
- La riga si identifica con rete, `from_did` e `msgid`, mai sul solo nick. Finisce
  con `e2e_message` (stesso `from_did` e `msgid`), che la sostituisce con il
  messaggio normale, o con `e2e_incoming_lost` (senza `from`), che la toglie.
- Un `e2e_incoming_lost` senza riga non crea nulla. Gli eventi non sono
  riproposti: la sessione nuova parte senza righe e Cordiale non ha un timer
  proprio.
- Una disconnessione o una riconnessione toglie tutte le righe di avanzamento:
  la lettura dell'inbox dopo la riconnessione mostra i messaggi completi.
- Codice: `IncomingEvent` e `IncomingLostEvent` in `e2e_device_routes.rs`,
  `route_e2e_incoming*` in `session.rs`, stato e righe in `e2e_runtime.rs`
  (crate UI).

## E2E protocol update: v52-v54

Sources: Grappa `docs/CLIENT_PROTOCOL.md`, sections 4f, 4i, 4j, and 9;
Cicchetto `cicchetto/src/lib/e2e/engine.ts`, `e2eRequests.ts`, and
`StartEncryptedChat.tsx`.

- **No automatic start.** Opening or selecting a plain query sends no
  `KEYREQ`. The **Start encrypted chat** button sends a consent request. After
  acceptance, Cordiale opens the separate locked entry and asks for keys.
  The button shows in every plain query, also when local start is not
  available. A local or server rejection shows an error in the status bar.
  Refusal works when the device has no E2E identity.
- **Reconnect.** Grappa does not replay pushes. Each session reads
  `GET /networks/:id/e2e/requests` and applies the current states. An accepted
  request opens the locked entry and starts the key exchange. The client then
  dismisses the request.
- **Unreadable NACK.** For `from_did: "*"`, or an unknown DID missing from the
  signed device list at send time, Cordiale checks the nick and message ID.
  It marks the row as unreadable. It does not resend the text or ask for keys
  without a user action.
- **Missing nick.** A 401 does not identify one message. Cordiale fails only
  text that still waits for keys, clears the nick's key pacing, and stops new
  automatic key requests. Text that Grappa accepted stays in its original
  state.
- **Pairing events.** The typed event inventory must include both pairing
  kinds. Otherwise the forward-compatible filter in `frames.rs` drops them
  before the pairing code can read them.

`E2eSendRequest` (fonte: CLIENT_PROTOCOL §4f, PR 2446 di Grappa) è rigorosa:
campo mancante, sconosciuto o di tipo sbagliato è un errore tipizzato
(`WireError`). `expires_at` è un intero positivo (secondi Unix, al massimo
int64), ammesso solo con `priority: "control"` e verbo `msg` o `pkmsg`.
Stringhe, `null` e numeri con frazione (anche `1.0`) sono rifiutati.

**Issue 383, prima parte (fonti di Grappa non lette).** Fatto: il token
`NETWORK` grezzo (protocollo 47) in `IsupportState::network` (assente o `null`
= `None`, nessuna normalizzazione; il nome del campo `network` è un'ipotesi da
verificare); `SendDropped` in `e2e_pacing.rs` per l'evento `e2e_send_dropped`
(campi `network`, `target`, `message_id` e `reason`: ipotesi da verificare,
fixture `send_dropped.json`), che il router dei kind
(`ClientEventKind::E2eSendDropped`) inoltra a `SendBook`
(`apply_dropped_event`; nessun invio UI chiama ancora `SendBook::start`);
`E2eOperation` in `e2e_protocol.rs` (rotte e versioni minime 42–44; intervallo
KEYS da 15 s separato dal fake-lag da 22 s, che non è un intervallo del
client). **Da fare, dopo la lettura delle PR 2446, 2448, 2451 e 2452 di
Grappa:** risposta e rifiuto dell'invio (46) con forma esatta, richieste,
risposte, eventi e motivi di chiusura del pairing (48), righe dispositivo,
liste firmate, bundle pubblici, messaggi di inbox e frame v2 del candidato 49
dietro un solo modulo, con il marcatore nelle fixture. Cordiale non dichiara
un contratto 49 definitivo.

### Contratto E2E: cosa manca (v42–v44)

Le rotte e gli eventi di §4f sono pubblicati, ma descrivono **un solo
bundle per account e rete**: `POST /e2e/keys` non porta un identificativo di
dispositivo, `GET /e2e/inbox` e `e2e_message` non dicono a quale dispositivo
è destinato un messaggio, e `DELETE /e2e/keys` butta via l'intero bundle.
La decisione di issue 2430 (commento 6344779758, 2026-10-22) chiede
un'identità Olm per dispositivo, la chiave pubblica per dispositivo e il
destinatario-dispositivo nel frame. Finché Grappa non pubblica:

- l'identificativo del dispositivo e dove compare (corpo di
  `POST /e2e/keys`, query di `GET`/`DELETE`, campo di `e2e_message`, corpo
  dell'invio);
- se la coda offline è per dispositivo e come si conferma un elemento
  (`ack` per `id` è oggi per account);
- come un dispositivo nuovo viene firmato da uno già fidato;

Cordiale non scrive tipi di richiesta, risposta o evento per v42–v44, tranne
`E2eSendRequest` (corpo dell'invio, v42 con `expires_at` dalla v46): un
formato indovinato romperebbe l'interoperabilità e metterebbe in dubbio
l'invio di chiavi pubbliche per il dispositivo sbagliato. Valgono già, e
andranno rispettate quando si implementa: consegna **almeno una volta** (si
deduplica per `id`), `ack` dopo l'elaborazione locale anche di un elemento
non decifrabile, `ack` idempotente (riprovabile), eventi sconosciuti non
fatali (già così: un kind non censito si scarta in silenzio).

**Fase 1 (issue 346): modulo del filo v2 senza dipendenze dal contratto.**
`cordiale-core/src/e2e_wire.rs` contiene solo funzioni pure: frame
`\x01E2E <VERB> <msgid> <i>/<n> <from> <to> <chunk>\x01` con le coppie di
indirizzi per verbo, unione dei frammenti (qualunque cambio di campo scarta il
messaggio), `did` (base64url senza padding dei primi 8 byte di SHA-256 della
chiave Ed25519), chiavi e firme in base64 standard canonico (43 e 86
caratteri), `ver`/`lv` da 1 a 2^31-1, testo firmato `irc-e2e:v2:id:`,
legame `fb`, limite di 1–4 dispositivi e regola di versione della lista
firmata. Questa fase non ha nessun tipo REST o evento (l'issue 358 aggiunge
poi `E2eSendRequest`). Restano per le fasi successive:
i due vettori `did` del commento 6348464388 (non letti qui), il testo firmato
`irc-e2e:v2:dev:` (forma con N da confermare), il testo della lista firmata
(separatore delle chiavi da confermare), verifica delle firme, motore Olm,
il resto dei protocolli 46–49 (del 46 c'è solo la richiesta di invio),
pairing X1, X2 e S1.

**Issue 360: divisa in sotto-issue (decisione del maintainer).** Le tre fasi
(X1, X2, S1) sono lavori separati, nell'ordine X1, X2, S1. In questo passo
`e2e_wire.rs` riceve solo i limiti già concordati, come costanti e una
funzione pura: durata del rendezvous X1 (300 s), messaggio da 16 KiB, 64 KiB e
64 messaggi per rendezvous, inbox S1 da 4 MiB, 1 MiB per mittente e scadenza
di sette giorni. Non ci sono ancora rotte REST, tipi di evento, ECIES, codice
di controllo né motore Olm: i percorsi esatti e i payload di X1 non sono nel
repository e X2 e S1 dipendono dal contratto finale del protocollo 49.

**Fase 2 (issue 356): testo firmato di certificato e lista, formato candidato.**
`e2e_wire.rs` ha due costruttori che restituiscono byte UTF-8 esatti, senza
JSON: `device_certificate_signed_text(N, E)` dà `irc-e2e:v2:dev:<N>:<E>` e
`signed_list_signed_text(N, [E1, E2, ...])` dà
`irc-e2e:v2:list:<N>:<E1>,<E2>,...`. N va da 1 a 2^31-1; ogni E è una chiave
in base64 standard canonico di 43 caratteri; la lista ha 1–4 chiavi senza
doppioni. Il costruttore della lista **non ordina**: chi chiama passa le chiavi
nell'ordine del contratto finale. Fonte: la bozza nella discussione 2430 di
Grappa e la PR 4 di irc-olm; **non approvata**. Da confermare prima di
congelare: definizione di N, ordine delle chiavi, separatore. Se un byte
cambia, si aggiornano costruttori e vettori. Nessuna firma, nessuna verifica,
nessun collegamento a `credentials.rs` (issue 357 e successive).

**Fase 2b (issue 379): formato candidato completato, ancora non approvato.**
In `e2e_wire.rs`: `signed_list_signed_text` ora **ordina** le chiavi (chiavi
intere, in ordine crescente sul testo semplice base64, come richiede il
documento corrente del protocollo; l'ordine sui 32 byte grezzi della bozza
iniziale è stato abbandonato nell'issue 416) e le unisce con la virgola;
`sort_list_keys` è l'unico punto dell'ordine. `parse_device_certificate_signed_text`
è l'inverso stretto di `device_certificate_signed_text`: versione decimale
senza segno né zeri iniziali, chiave canonica. In `e2e_device.rs`:
`VersionedDeviceCertificate`, `build_device_certificate`,
`verify_device_certificate(_bytes)`, `build_signed_list_signature` e
`verify_signed_list`; ogni input non canonico è scartato prima della verifica
della firma. Test nuovi sul `did` (alfabeto, padding, lunghezza, chiave di
dimensione sbagliata); i due vettori restano invariati. Il file
`docs/e2e-contract.md` non esiste: queste note sono il contratto locale.
`credentials.rs` contiene solo archivi di credenziali e nessun metadato di
dispositivo: il collegamento ai dati del dispositivo resta aperto finché non
esiste l'archivio dell'account Olm. Quando la PR 4 di irc-olm e il
coordinamento MD-1/MD-3 sono uniti, si aggiornano costruttore, parser e vettori.

**Issue 386, parte 1: modelli del relay X1 (protocollo 48) e link di pairing.**
Contratto letto in `CLIENT_PROTOCOL.md` §4g di Grappa (PR 2451). Il nuovo
modulo `cordiale-core/src/e2e_pairing.rs` contiene solo dati e funzioni pure:
le risposte delle cinque rotte `/e2e/pairings`, i due eventi del topic utente
(`e2e_pairing_message` senza payload, `e2e_pairing_closed` con `reason`), la
mappa degli errori del relay (`relay_error`) e `PairingLink`
(`https://<host>/pair#pair=<id>.<chiave>`, oppure il codice `<id>.<chiave>`).
`take_pairing_link` legge il testo e azzera subito il buffer, anche in caso di
errore. `Debug` non stampa link, chiavi né payload. Restano per le parti
successive: chiamate REST in `client.rs`, sessione ECIES con codice di
controllo, catch-up e pulizia, firma di certificato e lista dopo la conferma,
collegamento a `session.rs`, stato nello store cifrato.

**Issue 418 (fetta 1 di 8 dell'ombrello 416): rotte per dispositivo `claim` e
`copies`, formato candidato.** Il testo di Grappa per il protocollo 50 non è
nel repository e non era raggiungibile, quindi i nomi dei campi sono
un'**ipotesi da verificare**. Il nuovo modulo `e2e_device_routes.rs` contiene
`DeviceRoute` (percorsi `/e2e/devices/:did/claim` e `/e2e/devices/:did/copies`,
con `did` controllato prima di entrare nel percorso), `ClaimRequest` (corpo
`{}`), `ClaimResponse` (`did`, `one_time_key`), `CopyRequest` (`item_id`,
`ciphertext`, al massimo 1 MiB) e `CopyResponse` (`item_id`). Le risposte
ignorano i campi in più; un nome diverso dà `MissingField`. In `client.rs`:
`claim_e2e_device_key` e `send_e2e_copy` restituiscono il JSON grezzo e i
rifiuti come `GrappaClientError::Rejected`. Quando si legge il testo di Grappa
si cambia solo questo modulo. Non c'è ancora un'operazione in
`E2eOperation` né una versione minima: restano alle fette successive.

**Issue 428 (fetta 10 di 20 dell'ombrello 416), parte 1: `E2eOperation`.**
Fonte: §4f di `CLIENT_PROTOCOL.md`. La mappa in `e2e_protocol.rs` ora ha tutte
le rotte per dispositivo (`devices`, `list`, `inbox`, `inbox/ack`, `keys` per
dispositivo, `claim`, `copies`), con il segnaposto `:did` riempito da
`path()` dopo il controllo della forma del `did`. Versione minima 49 per tutte
e 50 per `claim` e `copies`; le rotte a bundle unico di 42–44 non esistono più
nella forma che Cordiale usa. Una versione ignota non le consente mai.
**Differenze chiuse con la fetta 28** (issue 450, vedi sotto). Chiuse con la
fetta 27 dell'ombrello 416: corpi e rotte di `claim` e `copies`, limite di 100
per pagina e `ack`, modello di `e2e_message`.

**Issue 449 (fetta 27 di 37 dell'ombrello 416): rotte per dispositivo e riga
di inbox del protocollo 50.** Fonte: §4f di `CLIENT_PROTOCOL.md` di Grappa.
`claim`, `copies`, `inbox` e `inbox/ack` stanno sotto
`/networks/:id/e2e/devices/:did/`; il percorso si costruisce solo con
`E2eOperation::path` (`DeviceRoute` è stato rimosso). Corpo di `claim`
`{from_did}`, risposta `{keys}` (testo KEYS v2 compatto, tenuto com'è); corpo di
`copies` `{from_did, verb, payload}`, risposta 202 `{id, msgid}`: un 2xx è
un'accettazione, mai una consegna. `InboxRow` ha tutti i campi di
`e2e_message`, compreso `own`, letto solo da un server con protocollo 50 o più
(`own_flag_allowed`); da un server più vecchio una riga con `own` è rifiutata
(`UnknownField`). `INBOX_PAGE_MAX` (100) vale per la pagina e per l'`ack`; un
`ack` con 0 o più di 100 id è rifiutato prima della richiesta. Le chiamate
controllano `E2eOperation::available` prima di ogni richiesta e restituiscono
`E2eRouteError` (`Unavailable`, `Wire`, `Refused`). Non verificato contro un
server reale: la presenza di `kind` e `network` nelle righe di `GET …/inbox` è
dedotta dall'esempio di `e2e_message`.

**Issue 450 (fetta 28 di 37 dell'ombrello 416): invio, `e2e_message` e limiti.**
`E2eSendRequest` ha `from` e `to` (id di dispositivo o `*`, coppia valida per il
verbo come nel frame) e `payload` come testo JSON compatto, non base64. La
priorità `reactive` è ammessa; `expires_at` resta solo per `control` con `msg`
o `pkmsg`. Costanti in `e2e_wire.rs`: payload 32 KiB, 64 righe, 50 chiavi
monouso, costo di 256 byte per voce di inbox. Una richiesta oltre il limite è
rifiutata prima della chiamata (`PayloadTooLarge`, `TooManyLines`). Il conteggio
delle righe è quello delle righe del testo del payload: **da verificare** sul
testo di §4f. `inbox_accepts` somma 256 byte a ogni voce. `send_e2e_message`
restituisce `SendAnswer`: la risposta classificata e il `msgid` del 202; un 202
è solo un'accettazione e nessuno stato vuol dire «consegnato». `e2e_send_dropped`
legge `msgid`; `message_id` dà `MissingField`. `E2eMessageEvent` (alias di
`InboxRow`) e `ClientEventKind::E2eMessage` coprono l'evento; nessun motore lo
legge ancora. L'etichetta `🔒` del nome di una query è solo UI: `target` con
quel segno è rifiutato e `from`/`to` non sono id di dispositivo. Il file
`CLIENT_PROTOCOL.md` non è nel repository: i nomi del corpo del 202 (`msgid`),
del limite di righe e degli altri token non sono stati riletti sul testo di
§4f/§4g in questa fetta. Fixture `send_request.json` e `send_dropped.json` alla
revisione 2, `wire_v2.json` alla 3.

**Issue 451 (fetta 29 di 37 dell'ombrello 416): chiamate di dispositivo, lista e
chiavi, bundle pubblico del dispositivo.** Fonte: §4f di `CLIENT_PROTOCOL.md`
di Grappa, riletta il 2026-10-28 su `main` di `vjt/grappa-irc`. Nuovo modulo
`e2e_identity_routes.rs` con i tipi: `DeviceIdRequest` e `DeviceRecord`
(`{ed25519, curve25519, sig}` e `{did, …}`; il `did` della risposta deve
derivare da `ed25519`), `ListRequest` e `HeldList` (`{master, ver, devices,
sig}`; chiavi in ordine crescente sul testo, firma verificata prima dell'invio),
`KeysUploadRequest` e `KeysHeld` (`{one_time_keys: [{key, sig}], fallback:
{key, sig}}` e `{one_time_keys: N, fallback: bool}`; un campo vuoto è omesso,
nessun campo o più di 50 chiavi sono rifiutati prima della chiamata). La firma
di ogni chiave è del dispositivo su `irc-e2e:v1:otk:<chiave>`
(`bundle_key_signed_text`), anche per la chiave di riserva. La firma del blocco
id è del dispositivo su `irc-e2e:v2:id:<curve25519>:<master>`, con la chiave
master vera. `GrappaClient` ha otto chiamate (`register_e2e_device`,
`list_e2e_devices`, `drop_e2e_device`, `put_e2e_list`, `fetch_e2e_list`,
`delete_e2e_identity`, `publish_e2e_keys`, `fetch_e2e_keys`): ognuna controlla
`E2eOperation::available` prima di ogni richiesta e restituisce `E2eRouteError`;
un `did` con padding, in base64 standard o con l'etichetta `🔒` è rifiutato
(`BadDid`) prima del percorso.

`e2e_provision::provision_device` crea l'identità al primo uso: account Olm del
dispositivo, chiave master (solo sul primo dispositivo, cioè se il server non ha
ancora una lista), lista firmata versione 1 e certificato `irc-e2e:v2:dev:N:E`
con N = 1. Se lo store ha la master ma non una lista propria, si riusa la lista
valida del server (verificata con la master): la versione 1 nasce solo se né lo
store né il server hanno una lista, così il `PUT` non riceve `stale_list`. Se la
lista del server non contiene il dispositivo, si firma la versione successiva con
il dispositivo aggiunto. Tutto è salvato nello store sigillato prima della prima
chiamata. Poi
registra il blocco id (solo se il server non lo ha uguale), mette la lista (se
segnata come in attesa o se il server non ne ha), porta le chiavi monouso a 50
sul server e carica la chiave di riserva se manca. Le chiavi sono segnate come
pubblicate solo dopo un 2xx; un upload fallito le lascia non pubblicate e il
tentativo seguente invia le stesse chiavi. Un riavvio senza chiavi mancanti fa
solo letture. Lo store sigillato ha ora il segno `list_pending` (lista propria in
attesa di pubblicazione, anche dopo la migrazione dell'ordine vecchio: una lista
del server con ordine vecchio riceve la versione successiva sulle stesse
chiavi) e il certificato del dispositivo. `WrongKey` e `Corrupted` fermano la
corsa prima di ogni richiesta e non creano mai una nuova identità. Una lista
sul server sotto una master che il dispositivo non ha dà `NeedsPairing`: il
pairing non è in questa fetta. `ClaimRetry` dice come proseguire dopo un claim
rifiutato: `key_taken` si richiede subito, `keyless_device` aspetta che il
fratello carichi chiavi. Il certificato non ha una rotta REST: Grappa compone il
KEYS dalle chiavi caricate. Provato solo con un server simulato.

### Cronologia a tempo (v40): regole del server da rispettare

- Unità: millisecondi epoch decimali, da `0` a int64 massimo; ISO-8601,
  numeri negativi, frazioni e valori vuoti sono 400.
- Il limite è stretto e vale solo su `server_time`: le righe dello stesso
  millisecondo restano fuori da `before_time` e da `after_time`. Per non
  perdere righe, la prima query è a tempo e le successive a id.
- Controllare `protocol_version >= 40` prima di inviarli (obbligatorio, a
  differenza di `cap`): `supports_time_cursors` in `protocol.rs`.

**Issue 430 (fetta 12 di 20 dell'ombrello 416), parte 1: liste dei peer con
l'ordine grezzo.** Una build precedente ordinava le chiavi della lista sui 32
byte grezzi; l'ordine corrente è il testo semplice crescente. Dove può esistere
una firma nel vecchio ordine: lo store cifrato locale non contiene nessuna lista
firmata; `PeerTrust` e `PeerDirectory` conservano versione e chiavi, mai la
firma; resta la lista propria già pubblicata sul server. Il nuovo modulo
`e2e_list_migration.rs` ha `has_legacy_order`, che usa
`legacy_raw_order_list_signed_text` (in `e2e_wire.rs`, solo per questo
controllo). Una lista di un peer che verifica solo nel vecchio ordine non è mai
accettata: `PeerTrust::accept_list` dà `LegacyListOrder`, lo stato resta, il
peer riceve il segno `needs_new_list` e nessun dispositivo è revocato. Il testo
del certificato non cambia. **Ancora da fare (parte 2):** nuova firma della
lista propria con la chiave master (stessa versione e stesse chiavi, perché la
regola corrente dà `NoOp`), lista in attesa di pubblicazione e marca di
migrazione fatta nello store cifrato, che sopravvive al riavvio.

**Issue 452 (fetta 30 di 37 dell'ombrello 416): fiducia del dispositivo remoto,
una sessione Olm per dispositivo.** Il nuovo modulo `e2e_peer.rs` ha
`verify_peer_device`, l'unica porta verso un dispositivo remoto. Controlla in
ordine: master noto (`MasterChanged` se diverso), lista firmata con firma e
versione (`PeerTrust::accept_list`), certificato firmato dal master con N non
oltre la versione della lista (`BadCertificateVersion`), `did` derivato dalla
chiave (`DeviceMismatch`), revoca (`RevokedDevice`), presenza nella lista
verificata e nell'eventuale lista del server (`NotListed`: il server può solo
togliere un dispositivo), firma del dispositivo sulla chiave curve
(`irc-e2e:v1:otk:<curve>`, candidato) e legame `fb` (`RecipientMismatch`). Lo
stato di fiducia cambia solo se tutti i controlli passano; una lista firmata più nuova del master noto resta anche se il dispositivo è rifiutato. `ReplayState` rifiuta
(`Replay`) un `msgid` di primo messaggio o un id di sessione già visti per lo
stesso dispositivo; tiene gli ultimi 256 id per dispositivo (regola candidata,
il contratto finale non è ancora scritto). Sessioni, fiducia e replay usano la
chiave rete, nick, `did`: mai l'etichetta della finestra query, quindi la voce
normale e quella cifrata dello stesso peer condividono record e sessione.
`E2eStateStore` salva sessioni per dispositivo (`set_peer_session`) e replay
(`set_replay`) nel file cifrato. **Grappa 2453:** il fix JavaScript non è
portato. Le mappe Rust usano `BTreeMap<String, _>` e i nick `constructor`,
`__proto__` e `toString` sono chiavi normali; test di regressione in
`e2e_peer.rs` e `e2e_state.rs`. Non provato in locale (rustc troppo vecchio).

**Issue 453 (fetta 31 di 37 dell'ombrello 416): motore E2E collegato a client e
sessione.** Nuovo modulo `e2e_engine.rs` con `E2eEngine`: ricezione
(`handle_row`, `handle_event`, `drain`), invio (`send_text`, `request_keys`) e
lettura di KEYS (`accept_keys`, `claim_keys`). `session::route_e2e_message` legge
un frame `e2e_message` come `InboxRow`. Un elemento si conferma (`ack`) dopo
l'elaborazione locale, anche se non si decifra; non si conferma se la scrittura
nella cronologia o nello stato fallisce, e lo stato Olm si salva solo dopo la
cronologia, così il tentativo seguente decifra ancora. Un id già visto non scrive
una seconda riga. Un 202 dà solo `Accepted` nel `SendBook`, con il `msgid` della
risposta. Non esiste un percorso che invii testo in chiaro. Le righe della
cronologia cifrata hanno il campo `encrypted` (le righe vecchie si leggono come
cifrate). Le righe della cronologia non tengono il `did` proprio: l'id di una
riga ricevuta è `<rete>:in:<id dell'elemento>` e non contiene alcun `did`; le
righe proprie hanno `sender_device` = `OWN_DEVICE` (`"own"`). La revoca si
legge dallo stato di fiducia salvato (`PeerTrust::is_did_revoked`), anche dopo un
riavvio, prima di usare una sessione ripristinata; l'invio sceglie un dispositivo
non revocato e pronto (sessione o chiave monouso), a parità il `did` più basso.
`E2eStateStore::olm_identity()` dà l'identità Olm; il motore legge solo la
chiave pubblica con `device_key()`. `locked_label` e `route_for_window` tengono `🔒` solo come etichetta
della finestra: il peer si identifica con il `did`, mai con l'etichetta.
**Controllo di §4f (passo 3):** §4f dà solo la busta: `payload` è testo JSON
compatto, passato com'è, nella forma `{"v":2,"id":{…},"bodies":{…}}`. I campi
interni non sono in §4f ma nel formato wire v2 di irc-olm (`devices.py`,
`engine.py`) e nel commento di Grappa 2430. Confronto con `KeysPayload` e
`MessagePayload`, che **non coincidono**: (1) KEYS reale: `{"v","master":{"ed25519",
"list":{"ver","devices"},"sig"},"devices":[{"id":{"curve25519","ed25519","sig"},
"otk":{"key","fallback","sig"}}]}`, fino a 4 dispositivi; il candidato è piatto, con
un solo dispositivo e `cert_*`. (2) `pkmsg` reale: `{"v","id":{…},"master":
{"ed25519","ver","cert"},"bodies":{<did>:<ct>}}`; `msg`: `{"v","ck","bodies"}`; il
candidato ha un solo `ct` e nessun blocco `id`/`master`. (3) Il testo cifrato è un
JSON interno con `t`, `lv` e, nel `pkmsg`, `fb`; il candidato cifra il testo nudo e
mette `fb` fuori. (4) Il `t` del testo di chat umano non è in irc-olm (è un bot):
va letto in cicchetto. Confermati: firma `irc-e2e:v2:id:`, `list:`, `dev:` e
`irc-e2e:v1:otk:`, `did`, calcolo di `fb` (`recipient_binding`), base64 standard
senza riempimento, `to_parts` di vodozemac uguale a `to_base64` per `ct`, e le
regole di §4f su inbox, ack, dedupe per `id`, `from`/`to`, 202 e KEYS da `*`.
Il riallineamento di `KeysPayload`/`MessagePayload` e del motore a MD-3 è
fatto nel passo 4 (sotto). Il
verbo KEYS non è tra i verbi della porta di invio (`E2eSendVerb`): Grappa compone
KEYS dalle chiavi caricate, quindi il client non lo invia. I NACK sono confermati
senza essere salvati.

**Issue 453, passo 2: worker, finestre `🔒<user>` e copie `own` (S1).**
Copie `own`: una riga `pkmsg`/`msg` con `own` si decifra come le altre; il testo in
chiaro è un JSON `{"t":"copy","peer","body"}` (formato **finale**, da CIC `wire.ts`
`CopyInner`; sostituisce la bozza `{"peer","text"}`: la riga di inbox non dice con chi
è la conversazione). La riga va nella
conversazione di `peer`, con `sender_device` = `own` e id `<rete>:own:<id>`; un
`peer` vuoto, con spazi o controlli, o con l'etichetta `🔒` rende la copia
illeggibile (confermata, non salvata). Il lato che *crea* le copie non c'è ancora.
Motore per rete: `E2eEngine::open_for_network(server, account, rete)` apre
`e2e_state_<h>.bin` e `e2e_history_<h>.bin` nella cartella dati con la chiave del
portachiavi; `<h>` è l'esadecimale dei primi 16 byte di SHA-256 di
`server\0account\0rete` (URL base di Grappa e account collegato), così due server o
due account con lo stesso slug di rete non condividono identità né cronologia. Senza
file di stato o senza identità Olm dà `NotReady` e non crea né chiavi né file. Un
ospite (`visitor:…`) o un account vuoto non ha motore. Nessun
percorso della UI crea l'identità: il provisioning (`provision_device`) non è
ancora collegato alla UI, quindi finché non lo è la UI non apre nessun motore.
UI (`e2e_runtime.rs`): al `Connected` il worker apre i motori e legge l'inbox
(`drain`), anche dopo una riconnessione; ogni frame `e2e_message` va a
`handle_event`. Il motore dice chi ha ricevuto righe (`take_changed_peers`), di
chi mancano le chiavi (`take_keys_wanted`, KEYREQ con il limite di 30 s) e chi è
pronto (`ready_peers`). Il peer pronto o con righe ha una voce `🔒<user>` nella
barra laterale; la voce `<user>` resta quella di Grappa e non cambia. La voce
bloccata è locale: le sue righe vengono dalla cronologia cifrata (chiave
`(rete, "🔒<user>")` nel transcript, righe con `encrypted` vero), i suoi invii vanno
solo a `E2eEngine::send_text` con il nick vero. Un errore (peer non pronto,
cifratura fallita, 202 rifiutato) mostra `e2e-not-ready` o `e2e-send-failed` e non
invia nulla; i comandi `/…` e i file nella finestra bloccata sono rifiutati
(`e2e-text-only`). Un `e2e_send_dropped` per una rete con motore aggiorna il suo
`SendBook` e mostra `e2e-send-failed`. Lo snapshot `query_windows_list` non chiude
la finestra bloccata. Aprire la query `<user>` chiede le chiavi del peer se non è
pronto (KEYREQ).
Test con una sessione WebSocket vera in `e2e_engine.rs`
(`a_real_websocket_session_feeds_the_receive_path`).
**Non provato in locale:** rustc 1.85 non compila il crate (serve `File::try_lock`);
build, test e clippy girano in CI.
**Da fare (nuove fette):** collegare il provisioning alla UI; controllare la capacità
E2E del peer prima di un KEYREQ; contatori di non letti per le voci bloccate; il lato
che crea le copie `own`.

**Issue 453, passo 4: formato wire v2 di irc-olm (MD-3).** Il pin MD-3 (PR 4 di
irc-olm, merge `1606c85`) è unito. Letti `devices.py`, `engine.py` e `keys.py` a quel
commit e il motore di cicchetto (`cicchetto/src/lib/e2e/{wire,client,engine}.ts`).
`KeysPayload`, `MessagePayload` e il messaggio interno sono ora quelli reali:
- KEYS: `{"v":2,"master":{"ed25519","list":{"ver","devices"},"sig"},"devices":[{"id":
  {"curve25519","ed25519","sig"},"otk":{"key","fallback","sig"}}]}`, fino a 4 voci. La
  firma `id` è del dispositivo su `irc-e2e:v2:id:<curve>:<master>`; la firma `otk` è su
  `irc-e2e:v1:otk:<chiave>`. Una voce rifiutata si salta, le altre restano. Il `did` si
  calcola dalla chiave, mai dal filo.
- `pkmsg`: `{"v":2,"id":{…},"master":{"ed25519","ver","cert"},"bodies":{<did>:<ct>}}`;
  `msg`: `{"v":2,"ck":<curve>,"bodies":{<did>:<ct>}}`. `bodies` ha da 1 a 4 voci; il motore
  legge la voce del proprio `did`. Un `pkmsg` non porta la lista: il dispositivo passa con
  `verify_certified_device` (id, certificato `irc-e2e:v2:dev:N:E` del master, revoche). Passa
  se la lista salvata lo contiene, o se la lista salvata ha versione inferiore a N. Un
  dispositivo certificato e non in lista si ricorda con il suo N (`PeerTrust::record_certified`):
  una lista che raggiunge N senza di esso lo revoca.
- Messaggio interno (testo cifrato da Olm): JSON compatto `{"t","lv",…}`. Il `t` del testo di
  chat umano è `"text"` con `"body"` (letto in `client.ts` di cicchetto: `{t:"text", body}`);
  la copia S1 è `{"t":"copy","peer","body"}`. `lv` è la versione della lista del mittente;
  nel corpo di un `pkmsg` c'è anche `fb`, e il ricevente lo confronta con
  `recipient_binding(mittente, proprio)` dopo la decifratura (altrimenti la sessione si
  scarta). `list` e `listreq` sono gestiti dal motore (vedi la issue 477 più
  sotto). Gli altri tipi (`chal`, `ack`) tengono la sessione e non salvano nulla
  (`RowOutcome::Ignored`).
- Invio: il `pkmsg` richiede chiave master, lista firmata e certificato del dispositivo
  nello stato (`own_wire`); senza, l'invio dà `NotReady` e non parte nulla. `fb` è nel
  messaggio interno solo se la sessione non ha ancora ricevuto un messaggio.

**Issue 477 (fetta 39): invio a tutti i dispositivi e liste nel motore.** Il testo va a
tutti i dispositivi fidati del peer (non revocati, con sessione o chiave monouso; al massimo
4): un `bodies` con una voce per dispositivo. `msg` e `pkmsg` non stanno nella stessa
richiesta (come in irc-olm `_encrypt`): una richiesta per tipo; con più voci `to` è `*`. La
prima richiesta decide l'esito; il `msgid` di ogni richiesta resta in `sent` per il NACK, con
l'elenco dei dispositivi. Messaggi di lista dentro Olm: `{"t":"listreq","lv"}` e
`{"t":"list","master":{"ed25519","list":{"ver","devices"},"sig"},"lv"}`. Un `listreq` mette in
coda la lista propria per quel dispositivo (una volta al minuto per dispositivo); un `t:list`
passa da `apply_peer_list` (firma, stesso master, versione più alta; un altro master è
l'allarme di fiducia); un `lv` più alto della lista salvata mette in coda un `listreq` (una
volta per `lv` e al minuto per nick). `E2eEngine::send_list_messages` invia la coda con
priorità `control`; la UI lo chiama in `settle_engine`.

**Limiti noti:** il motore non invia NACK; un dispositivo senza sessione e senza chiave monouso
non riceve il testo (non c'è ancora la coda per dispositivo di irc-olm); la `fallback` della
chiave non è distinta dalla chiave monouso. Non provato contro un server o un bot reale.

**Issue 454, passi 1 e 2: pacing finale, coda, NACK e motivi di scarto.** Fonti lette il
2026-10-29: `CLIENT_PROTOCOL.md` §4f su `main` di `vjt/grappa-irc`, e irc-olm al commit
`1606c85` (PR 4): `engine.py`, `reassembly.py`, `pacing.py`. Ogni costante di
`e2e_pacing::md3_pacing` cita la sua fonte nel commento. Valori confermati: re-key 60 s
(`REKEY_INTERVAL`), vita della coda 90 s (`OUTQ_TTL`), al più 16 testi in coda per nick
(`OUTQ_MAX`), chiave monouso una al minuto per nick e 30 all'ora per connessione (§4f e
`OTK_*`), KEYS una ogni 15 s per nick (§4f), KEYREQ una ogni 30 s per nick
(`KEYREQ_RETRY`), memoria dei testi inviati 1800 s e 1200 voci, al più 2 invii per
messaggio (`MAX_SENDS`). Il timeout di riassemblaggio è **60 s dall'ultimo frammento**
(`Reassembler(timeout=60.0)`; §4f: «receivers wait 60 s from a message's LAST line»): il
valore di 30 s usato prima non aveva fonte ed è sostituito. Gli altri limiti di
riassemblaggio (32 KiB per mittente, 8 messaggi, 512 KiB in tutto) sono di Grappa, che
riassembla e consegna messaggi interi.

- **Casemapping.** `E2eEngine::set_casemapping` riceve il valore di `isupport_changed`
  (`handle_isupport_changed`) e quello già noto all'apertura del motore; i limitatori lo
  leggono a ogni decisione, anche quando il limite globale blocca.
- **Coda.** `E2eEngine::send_or_queue` mette in coda il testo di un peer senza chiavi
  (riga subito visibile, KEYREQ via `take_keys_wanted`); `flush_queue` lo invia quando le
  chiavi arrivano; `expire_queue` scarta come `late` ciò che supera 90 s meno il margine di
  2 s. Un 429 lascia il testo in coda; 422 `too_late` dà `late`; ogni altro rifiuto o errore
  di invio dà `send_failed`. Il worker esegue questi passi a ogni evento del motore e ogni
  15 s (`E2eTick`).
- **NACK.** Solo il dispositivo a cui è andato il messaggio può dare un NACK; il nick deve
  essere quello del destinatario; un messaggio parte al più due volte; un re-key per nick
  al minuto. Il motore butta la sessione fallita, chiede di nuovo le chiavi e rimette il
  testo in coda sulla stessa riga della cronologia. Una regola che blocca il reinvio dà
  `send_failed`.
- **Fine sessione.** `end_session` (chiamata a `Disconnected` e `Reconnecting`) svuota la
  coda e porta ogni invio aperto, in coda o accettato, a `session_ended`.
- **Motivi di scarto.** `late`, `send_failed` e `session_ended` si attaccano alla riga
  della cronologia cifrata (`E2eEngine::dropped_reason`) e compaiono solo nella finestra
  `🔒<user>` (segno ⚠ e corsivo). Un 202 può diventare scartato; nessuno stato dice
  «consegnato». I motivi stanno in memoria: non sono salvati nella cronologia cifrata.
- **Capacità E2E del peer (issue 482, decisa).** Nessuna fonte pubblica un segnale negativo
  (peer senza E2E): non `CLIENT_PROTOCOL.md` (le rotte `/e2e/*` riguardano solo i dispositivi
  del proprio account), non irc-olm (`README.md` e `engine.py` al commit `1606c85`), non
  cicchetto (`cicchetto/src/lib/e2e/`), non la discussione di Grappa 2430 e nemmeno il codice
  del server. I client di riferimento trattano il caso in modo implicito: un KEYREQ al massimo
  ogni 30 s per nick (`KEYREQ_RETRY` di irc-olm, `KEYREQ_RETRY_MS` di cicchetto); il testo in
  coda aspetta le chiavi e dopo 90 s (`OUTQ_TTL`, `OUTQ_TTL_MS`) scade e viene segnalato. Il
  silenzio non è un segnale: un peer sconosciuto è un primo contatto e riceve un KEYREQ.
  Cordiale fa lo stesso: il peer che non risponde non è mai rifiutato, il testo scade come
  `late` (test `a_queued_text_that_waits_too_long_is_a_late_drop` e
  `a_peer_that_never_answers_is_never_refused`) e il KEYREQ resta a uno ogni 30 s
  (`keyreq_once_per_nick_every_30_seconds`). `set_peer_capability(nick, false)` blocca il
  KEYREQ e l'accodamento (`PeerNotCapable`) ma nessun codice di produzione lo chiama con
  `false`: serve solo se un segnale esplicito esisterà; chiavi lette dal peer o un suo
  messaggio E2E letto dal motore (non una copia di un dispositivo proprio) la mettono a vero.
  Se Grappa pubblica un segnale, si apre una issue nuova con la fonte.
- **Grappa 2456 (invio per gruppi di dispositivi più piccoli): rinviata.** Il motore
  invia un solo corpo per messaggio, a un solo dispositivo del peer: il limite di righe non
  cresce con il numero di dispositivi, quindi non c'è un gruppo da ridurre. Un messaggio è
  rifiutato solo quando quel corpo non sta nei limiti (`PayloadTooLarge`, `TooManyLines`).
  Il ripiego serve quando il motore invierà a tutti i dispositivi (`bodies` con più voci).

**Issue 455 (fetta 33 di 37 dell'ombrello 416): flusso X1 tra due dispositivi.**
Il testo di Grappa §4g non era raggiungibile: i punti sotto erano un **formato
candidato**. I messaggi del canale (`Hello`/`Confirm`/`Grant`), il modo cifre
`NoLeadingZero` e il primo payload senza base64url sono **superati** dalla fetta 37 (vedi
la sezione «Contratto finale E2E», in fondo). Restano valide le rotte, la sessione, lo
slot e la pulizia. Cambia solo `e2e_pairing_flow.rs`.

- **Rotte.** `PairingOperation` in `e2e_protocol.rs`: `POST /e2e/pairings`, `/join`,
  `POST` e `GET` `/messages` (con `?after=<seq>`, **ipotesi**) e `DELETE /e2e/pairings/:id`
  (**ipotesi**, la chiusura). Versione minima 48; fuori da `/networks/:id`. In `client.rs`:
  `create_pairing`, `join_pairing`, `post_pairing_message` (controlla `pairing_message_fits`
  prima della chiamata), `fetch_pairing_messages`, `close_pairing`. Errori: `PairingCallError`.
- **Sessione.** `route_e2e_pairing` in `session.rs` legge `e2e_pairing_message` e
  `e2e_pairing_closed`; in `frames.rs` vanno allo stato di controllo E2E e mai a una riga di
  chat. Lo stato è nella barra di stato (`e2e-pair-*`).
- **Canale.** `vodozemac::ecies` con info `irc-e2e:v2:pair`: il joiner apre il canale verso la
  chiave del link; il codice a due cifre è `CheckCode::to_digit(NoLeadingZero)`. Messaggi in
  chiaro del canale (JSON, campo `t`): `hello`, `confirm` (chiavi pubbliche del joiner),
  `grant` (master, certificato, lista). Il segreto del canale sta solo in memoria.
- **Firma.** Il creatore firma e pubblica la lista **solo** dopo la conferma dei due
  dispositivi (`confirmed_device`); prima mette la lista (`PUT`), poi invia il grant. Il joiner
  controlla il grant (`apply_grant`), salva lista e certificato e fa `provision_device`, che
  registra il dispositivo e carica il bundle pubblico. `provision_device` ora accetta un
  dispositivo accoppiato senza il segreto della master (ha il certificato della master).
- **Slot e pulizia.** Lo slot di `E2eStateStore` tiene un record senza chiavi (ruolo, id,
  inizio). Si svuota a successo, annullamento, scadenza (300 s), errore e riavvio
  (`take_stale_pairing`: il record trovato all'avvio è sempre vecchio; il rendezvous si chiude).
- **UI.** Comandi `/e2e pair | join <codice> | accept | decline | code <nn> | cancel`. Cordiale non crea link né QR.
  Con protocollo del server 55 o successivo il nuovo dispositivo controlla l'offerta e usa «Accept» o
  `/e2e accept`. Sotto la 55 la finestra Avviso del primo dispositivo mostra il codice di abbinamento
  `<id>.<chiave>`, da scrivere con `/e2e join <codice>`. `/e2e join` accetta anche un link di un altro
  client che contiene il codice. Il codice di confronto a due cifre è un passo successivo: serve a
  verificare che i due dispositivi abbiano lo stesso segreto. All'avvio della sessione `E2eEngine::provision_for_network` crea l'identità di un
  primo dispositivo (master, file di stato, bundle pubblicato); un server senza le rotte E2E o una
  rete azzerata restano come prima.

## Stati E2E e query separate (issue 458)

- **Due voci per ogni peer.** `<user>` è la query legacy, `🔒<user>` è la voce E2E locale. Il
  tipo `LocalQuery` (`e2e_view.rs`) porta rete, corsia (`QueryLane::Plain` o `Locked`) e nick
  reale; l'etichetta serve solo alla vista. Selezione, cronologia, bozze, non letti e stato dei
  messaggi usano la chiave della propria voce. Le righe in chiaro vanno solo alla voce legacy;
  le righe E2E decifrate e le copie S1 solo alla voce bloccata. I non letti della voce bloccata
  sono locali e non si salvano: dopo un riavvio la voce riparte letta.
- **Stati mostrati** (banner sopra la chat, chiavi `e2e-chat-*`): chiaro, attiva, allarme di
  fiducia, chiavi mancanti, abbinamento, verifica SAS, revoca, azzeramento, scaduto, invio
  fallito, non disponibile. Lo stato non si ricava dalla query aperta: viene da motore e sessione.
- **Stato dei messaggi.** Il segno di una riga caduta (`late`, `send_failed`, `session_ended`)
  si salva nel file di stato E2E (`dropped_rows`) e resta dopo il riavvio.
- **Grappa 2454 (decisione).** La riga `server_event` con `meta.e2e_undeliverable` si mostra come
  avviso per questo dispositivo solo se `meta.e2e_device` è un `did` proprio. Se nomina un altro
  dispositivo, il testo lo dice e cita il `did`. Senza `e2e_device` (server prima del v49) vale per
  questo dispositivo.
- **Grappa 2457 (decisione).** Non si applica: Cordiale non ha un messaggio SAS a più dispositivi
  da pulire. La conferma SAS è locale a questo dispositivo (`confirm_sas`) e non c'è un prompt SAS
  sugli altri dispositivi del peer.
- **Verifica SAS della master del peer.** Il codice (`e2e_sas::sas_code`) è una funzione pura delle
  due chiavi master pubbliche (la propria dal certificato del dispositivo, quella del peer da
  `PeerTrust`): SHA-256 con dominio `cordiale-sas-v1` sulle due chiavi in ordine canonico, tre
  gruppi da quattro cifre. Nessun messaggio sul filo: i due utenti confrontano il codice su un
  canale fidato. Il banner della voce bloccata mostra «Mostra il codice SAS», poi «Coincidono»,
  «Non coincidono», «Annulla». Solo «Coincidono» chiama `E2eEngine::confirm_sas`, che usa
  `mark_sas_verified` sulla master mostrata e salva la fiducia nel file di stato. Rifiuto, annullo,
  cambio di finestra o allarme di fiducia non verificano nulla. Il formato non è quello dei
  messaggi `chal`/`ack` di Cicchetto (non nei documenti di riferimento): se Cicchetto ne definisce
  uno, i codici dei due client possono differire. Un contatto già verificato può mostrare di nuovo
  il codice, perché l'altro utente può aver bisogno di un nuovo confronto: ha solo «Annulla» e la
  verifica resta.

### Protocollo 51: riavvio della sessione dopo la modifica di una credenziale admin

Non è una revisione E2E. Fonte: `lib/grappa/protocol.ex` di `vjt/grappa-irc` al
commit `3f328bd0` (`@protocol_version` 51, `@min_protocol_version` 1; nessun
protocollo 52 o successivo dichiarato). Issue server 2474.

- Un `PATCH /admin/credentials/:user_id/:network_id` che tocca l'autenticazione di una
  sessione viva ora la riavvia, invece di fermarla soltanto.
- Esiti della risposta (`session_action`): `left_alone` (nessun riavvio), `spawned`
  (riavviata) e `stopped` (riavvio rifiutato, riga parcheggiata); con `stopped` il campo
  `session_error` porta il motivo del rifiuto.
- Evento `credential_updated` sul topic admin: `session_action` può essere `spawned`.
- Evento `capacity_reject`: il campo `flow` può essere `admin_credential_update`
  (il riavvio è ammesso con un tag proprio, non quello del bind).
- `min_protocol_version` resta 1: una console admin vecchia ignora un `session_action`
  sconosciuto e nessun client non admin vede cambiamenti.
- Il cambio lato server per le conversazioni silenziate in `mentions_bundle` non
  cambia nessun payload e non richiede un filtro nel client.

## Contratto finale E2E (issue 459)

Il contratto finale è in `docs/e2e-contract.md`. I formati marcati «candidato» sopra sono
confermati o sostituiti dal testo di Grappa §4f e §4g e da Cicchetto:

- **Confermati:** testo del certificato (`irc-e2e:v2:dev:<ver>:<ed25519>`), testo della
  lista, testo dell'id, info `irc-e2e:v2:pair`, rotte `claim` e `copies`.
- **Sostituiti:** testo interno della copia S1 (`{"t":"copy","peer","body"}`); canale di
  accoppiamento (`hello`, `offer`, `join`, `signed`, `done`, `v: 1`, modo cifre
  `AllowLeadingZero`, primo payload in base64url). Il detentore digita il codice mostrato
  dal nuovo dispositivo e manda l'`offer`; il nuovo dispositivo manda `join` con la firma
  dell'id (S1); il detentore firma e manda `signed`; il nuovo dispositivo manda `done` e il
  detentore chiude il rendezvous. Cordiale accoppia una rete per volta.
- **Scelta del client:** la finestra di replay di 256 id per dispositivo (`e2e_peer.rs`).

## Offerta di abbinamento, protocollo 55 (issue 605)

Contratto riletto su `CLIENT_PROTOCOL.md` (§4g, issue 2537 e 2549 di Grappa). Cordiale dichiara
`client_proto=55`; `MIN_SUPPORTED_PROTOCOL_VERSION` resta 1. Il vecchio contratto dell invito
(`POST /e2e/pairings/:id/invite`, evento `e2e_pairing_invite`, link con QR) non esiste in Grappa e
Cordiale non lo usa più.

- **Apertura con offerta.** `POST /e2e/pairings` con `{"curve": "<chiave pubblica, 43 caratteri>"}` apre il
  rendezvous e lo offre agli altri dispositivi dell account. La chiave si crea prima della chiamata
  (`PairingSession::create_with`). Con un server sotto la 55 il corpo resta vuoto: il server ignora `curve`
  e non offre nulla. In quel caso la finestra Avviso mostra il codice di abbinamento `<id>.<chiave>` da scrivere con
  `/e2e join <codice>` sul nuovo dispositivo; la finestra di abbinamento lo dice e non mostra né link né QR.
  Con un server dalla 55 il nuovo dispositivo controlla l'offerta e usa «Accept» o `/e2e accept`. In
  entrambi i casi il codice di confronto a due cifre viene dopo.
- **Evento.** `e2e_pairing_offered` sul canale utente: `rendezvous_id`, `curve`, `expires_at`. Non porta
  la rete. `GET /e2e/pairings/offer` (`GrappaClient::fetch_pairing_offer`, solo dalla 55) dà la stessa
  offerta a un client che non è sul socket; Cordiale non lo chiama da solo.
- **Disponibilità.** `PairingOperation::Offer` e l offerta in app valgono dalla 55
  (`pairing_offer_available`). Sotto la 55, o con versione ignota, l offerta non compare e non c è azione.
  Le altre operazioni del relay restano dalla 48.
- **Ricezione (`handle_e2e_pairing_offer`).** Solo sul canale utente dell account e mai in una sessione
  guest. Si ignora, senza finestra né abbinamento, un offerta scaduta o oltre 300 s, doppia (stesso
  `rendezvous_id`), chiusa (`e2e_pairing_closed`), già usata (`e2e_pairing_message`), con la `curve`
  del rendezvous aperto da questo dispositivo, di un dispositivo che ha già l identità su ogni rete della
  sessione, o mentre un abbinamento è aperto. Un offerta più nuova sostituisce quella in attesa. L offerta
  cade a scadenza, alla chiusura, a ogni disconnessione o riconnessione; un offerta già vista non torna.
- **Azioni.** Una finestra in app ha «Accept» e «Dismiss» (Escape = Dismiss). L offerta non avvia nulla.
  Solo «Accept» (`take_offer`) prende l id e la chiave dell offerta una volta sola, svuota lo slot e li passa
  al passo di join (`E2ePairAction::Join`) con l elenco delle reti che mancano di identità (in ordine di nome).
  L offerta non dice la rete: la sceglie il joiner quando arriva l `offer` sigillato del detentore, che nomina
  la rete del suo `/e2e pair` (`PairingSession::join_any`, `bind_joiner`). Se la rete è diversa dalla prima
  dell elenco, la sessione passa al motore di quella rete e il `join` parte con il dispositivo di quella rete.
  Se l `offer` non nomina nessuna rete dell elenco, l abbinamento finisce. Il testo del join si cancella
  appena letto, anche se il join fallisce. `/e2e accept` e `/e2e decline` sono gli stessi due comandi da
  tastiera.
- **Resta obbligatorio** il confronto del codice a due cifre su entrambi i dispositivi: il nuovo dispositivo
  non è fidato prima che riesca. Il formato dei messaggi E2E e l handshake Olm non cambiano. Il log riporta
  solo la decisione, mai i valori dell offerta.

## Attività dei dispositivi e recupero dell'identità E2E (issue 608, proposta protocollo 56)

`DeviceRecord` (`e2e_identity_routes.rs`) legge il campo opzionale `last_seen_at` come `LastSeen`:
`NotSent` (campo assente, protocollo 55), `Never` (`null`), `At(testo ISO 8601 originale)` e
`Unreadable` (tipo o formato errato). Un timestamp errato non scarta il record; i campi sconosciuti
restano ignorati e il protocollo minimo non cambia. `/e2e devices` elenca gli id della lista firmata,
marca questo dispositivo (id esatto) e mostra l'attività di `GET /e2e/devices` in ora locale. Se la
lettura fallisce restano gli id con attività «non disponibile»: mai una lista vuota. Cordiale non salva
etichette né data di aggiunta, quindi non le mostra.

Motivi di identità non disponibile. I nomi (`no-keys`, `replaced`, `left-out`, `no-list`) vengono dalla
proposta della PR 2556 di Grappa, ancora aperta: confermare il contratto finale prima del rilascio. Il
client non legge un campo del server: li ricava dal proprio stato (`e2e_view::RecoveryReason`).
`NeedsPairing` dà `no-keys`; `MasterMismatch` dà `replaced`; una lista firmata senza questo dispositivo
dà `left-out`; nessuna lista firmata dà `no-list`. Un errore di lettura o di chiamata non dà alcun
motivo, quindi non offre mai una nuova identità. `/e2e devices` usa prima il motivo salvato dal
provisioning, anche se il motore si apre con una lista locale vecchia; solo senza motivo salvato deriva
il motivo dalla lista locale. Mostra la spiegazione, i dispositivi del server e, per primo, il pairing
(flusso della issue 605) se esiste un altro dispositivo in elenco: `/e2e pair` sul dispositivo che ha
l'identità, poi `/e2e join <codice>` o `/e2e accept` su questo dispositivo. La
sostituzione resta `/e2e reset` con la sua conferma `yes`, con l'avviso che una nuova identità può
cambiare la chiave pubblica verificata dai contatti. Nessuna vista crea o sostituisce un'identità.

## E2E files: v58 (issue 635)

Sources: Grappa `docs/CLIENT_PROTOCOL.md` section 4k (issue 2517, server door) and the Cicchetto
design on issue 2517 (inner message `file`, comment of 2026-11-08). The server door is in Grappa
since protocol 58. The Cicchetto half was still open when this section was written: the descriptor
below follows its design, not shipped code. Check it again when Cicchetto ships.

- **Door.** `POST /api/uploads/encrypted`, multipart `file` and optional `expire` (3600, 43200,
  86400 or 259200 seconds). Answer 201 `{slug, url, expires_at}`. The route has no extension in its
  URL. Cordiale sends the part with the neutral name `blob` and the type `application/octet-stream`.
  The server ignores both. It stores the bytes as they are and strips nothing.
- **Size and space.** One cap on the server: the largest category cap plus 16 bytes (the GCM tag).
  Cordiale checks the cap of the real category on the plain file before it seals. A 413 gives
  `attach-rejected-size`, a 507 gives `attach-no-space`. A 404, 405 or 501 means a server without the
  door: `e2e-file-unsupported-server`. Cordiale also refuses before any request when
  `protocol_version` is under 58 or not known.
- **Seal.** AES-256-GCM, a new random 32-byte key and a new random 12-byte nonce (`iv`) for each
  file, no associated data. The ciphertext is the plain length plus 16 bytes. Code: `e2e_file.rs`.
- **Descriptor.** The inner Olm message `{"t":"file","url","key","iv","sha256","name","mime",
  "size","category","expires_at","lv"[,"fb"]}`. `key`, `iv` and `sha256` are standard base64 without
  padding (padded text is read too). `sha256` is the hash of the ciphertext. `size` is the plain
  length. `category` is `image`, `video`, `document` or `audio`. `expires_at` comes from the upload
  answer, as UTC text. The name and the type travel here only, never in the multipart part. The
  descriptor goes through the same send path as a text: queue for a peer without keys, drops,
  pacing, and the copy for the other devices.
- **Self-copy.** `{"t":"copy","peer","file":{…},"cid","lv"[,"fb"]}`: the `file` object has the same
  fields as the descriptor and the copy has no `body`. A sibling stores one file row in the locked
  query of the peer. A copy with a `body` that has the stored form of a file is not read.
- **Stored form.** The history keeps a file as a text row `\u{1}FILE <json>\u{1}`, like an action row.
  A `text` or `copy` body of this form is refused on receive (`Other`), and `send_text` refuses it
  on send. The locked window shows `<emoji> <name> (<type>, <size>) <url>` and never the raw row.
- **Receive checks, before any download** (`FileDescriptor::validate`): key 32 bytes, nonce 12,
  hash 32, category known, type of the shape `type/subtype`, size under 4 GiB, a name that is not
  empty after clean-up (no control characters, no bidirectional marks, no `/` or `\`, at most 255
  bytes), an expiry that reads as UTC and is in the future, and a URL with the scheme, host and port
  of the configured server and the path `<server path>/uploads/<slug>` (slug of letters, digits, `-`
  and `_`; no credentials, query or fragment). A descriptor with a bad field is not stored. The
  download is a `GET` with no token. It uses its own client, which refuses a redirect to another
  origin before the request goes out (`same_origin_redirects` in `client.rs`) and follows at most
  five hops inside the first origin. The answer must have exactly
  `size + 16` bytes. The hash is checked before the decryption, then the tag, then the length.
  A click on the link of a file row is the only way to start a download: Cordiale never fetches a
  URL from a message by itself, and a link that no locked row holds keeps the normal link path.
- **Download limits (issue 1176).** Cordiale downloads a plain file of at most 256 MiB
  (`MAX_DOWNLOAD_BYTES`). A larger file gives `e2e-file-too-large`. This limit does not apply to the
  check of an own upload (`FileDescriptor::validate_upload`). At most 4 downloads run at once.
  Each one counts twice its ciphertext length in a shared memory budget, which holds one file of the
  largest size. Over a limit, the status is `e2e-file-busy`. A second click on a file in progress
  does nothing. A disconnect, a new sign-in or the close of the media viewer stops the downloads.
- **Metadata.** Before sealing, images lose EXIF, GPS, XMP, IPTC, comments and text chunks
  (`metadata_strip.rs`: JPEG, PNG and APNG, GIF, WebP; the JPEG orientation stays in a new minimal
  EXIF block). A JPEG is cleaned in every scan (a progressive file has several), and the bytes
  after the end-of-image marker are dropped. A JPEG that has no end marker is refused. A file
  that cannot be read as the type it claims is refused: `e2e-file-strip-failed`. A video is encoded again into a new MP4 with FFmpeg (no metadata is
  copied). A build without the `video-shrink` feature refuses a video: `e2e-file-strip-unavailable`.
  Audio and documents are sealed as they are: Cordiale cannot clean them.
- **No fallback.** A locked window never reaches `POST /api/uploads`. Any failure shows a status and
  sends nothing. The plain upload keeps working in plain queries and channels.
- **Viewing.** JPEG, PNG, GIF and WebP open in the image viewer (Download saves the decrypted
  bytes), `text/plain` and `text/markdown` in the text viewer when the text is at most 1 MiB. A
  larger text, and any other type, opens a save dialog with the whole file, and is never run. The decrypted bytes live in memory and, for an image, in a private temporary file
  that is deleted at once.
- **Not verified.** Never tried against a real Grappa with the door, nor against Cicchetto: the
  descriptor follows a design that can still change. Protocol 58 is
  below the declared `CLIENT_PROTOCOL_VERSION`, so no minimum changes.

## E2E dei canali (chiavi di gruppo, protocollo 62 e successivi)

**Soglie di protocollo.** La porta di invio accetta un bersaglio canale dalla v62
(`CHANNEL_DOOR_MIN_PROTOCOL`, `channel_door_allowed`). Le righe `e2e_message` portano `channel` dalla v63
(`CHANNEL_MIN_PROTOCOL`, `channel_allowed`). Senza `channel` un messaggio di canale sembrerebbe un DM,
quindi Cordiale offre l'E2E dei canali solo da v63. Un server sotto la v63 non lo abilita.

Contratto: `CLIENT_PROTOCOL.md`, sezione «Channel messages (v63)». Una chiave di gruppo (Megolm) per
ogni dispositivo che scrive, non una chiave unica di canale. Il modello è in
`crates/cordiale-core/src/e2e_channel.rs`; lo stato sta nel file sigillato dell'E2E (`e2e_state.rs`,
campo `channels`), separato dalle sessioni Olm delle query.

**Allineamento con Cicchetto (letto sul repository `vjt/grappa-irc`).** Cicchetto non ha ancora una E2E
dei canali: l'E2E c'è solo per le query, e la issue ombrello E2E elenca la cifratura dei canali (Megolm,
solo canali piccoli) come obiettivo successivo. Cordiale segue quindi il contratto del server, non un
client di riferimento. Limiti dichiarati dal maintainer di Grappa che valgono anche qui: i messaggi CTCP
sono limitati (il pacer del server conta un canale come un solo destinatario), l'attesa di
riassemblaggio è di 60 s dall'ultima riga, nessun ritorno al testo in chiaro dopo la verifica.

**Stato dei lavori.** Fatti e provati con test: modello delle chiavi, cifratura, appartenenza, rotazione;
lettura del messaggio di chiave `gkey` (`InnerKind::GroupKey`) e delle righe di canale (`InboxRow.channel`,
solo da protocollo 63); invio della chiave in un messaggio Olm (`send_group_key`, `channel_sync_keys`);
invio di un messaggio di canale alla porta REST (`E2eSendRequest::channel_message`,
`send_channel_text`: bersaglio il canale, `verb` `msg`, `to` `*`); API `channel_*` del motore.
**Collegato nel client (`cordiale-ui`, `e2e_runtime.rs`).** Il comando `/e2e channel` accende l'E2E per il
canale aperto e crea una finestra bloccata con lo stesso nome (`🔒#canale`); la finestra in chiaro resta
com'è. Un canale con storico sigillato torna E2E all'apertura del motore.
- **Appartenenza.** Un'istantanea dell'elenco (`members_seeded`, `names_reply`) e ogni JOIN, PART, KICK,
  QUIT e NICK che cambia l'elenco vanno a `channel_set_members` con un numero di sequenza che cresce. Un
  elenco ancora ignoto o vuoto non si applica mai: non può togliere membri. Un evento che non cambia
  nulla non crea una sessione. Un NICK rende il nuovo nick un membro solo dopo le sue chiavi verificate
  (la fiducia è per nick), quindi il vecchio dispositivo esce e la chiave ruota.
- **Chiavi.** Dopo un cambio vero (`Changed`) o finché il canale non può inviare, il client chiama
  `channel_sync_keys` (a ogni nick, porta di invio, messaggio Olm) e `channel_sync_sibling_keys` (agli
  altri dispositivi dell'account, porta delle copie, messaggio Olm). Dopo una uscita la chiave nuova va
  solo ai membri rimasti. Il timer da 15 s riprova solo per un canale senza chiave o con un membro che
  non l'ha ricevuta. Le chiavi di un membro ignoto si chiedono con KEYREQ, al massimo 32 nick per giro.
- **Altri dispositivi.** I dispositivi della lista propria sono membri del canale. La chiave di gruppo
  parte come messaggio `gkey` di copia (`own: true`, senza `channel`) e il riceventi la leggono in
  `receive_copy`, nella stessa scrittura della sessione Olm.
- **Riconnessione.** Dopo il drain della coda, e a ogni riga KEYS, il client rilegge membri e chiavi di
  ogni canale E2E di cui conosce l'elenco; l'istantanea dopo il join lo rilegge di nuovo.
- **Invio e stato.** La finestra bloccata del canale invia solo con `send_channel_text`. Senza chiave
  (`SendPlan::Pending`) non parte nulla, in nessuna forma, e lo stato dice che il testo non è stato
  inviato. Il testo in chiaro non è mai una scelta di questa finestra. I file non passano dal canale. La
  riga dello storico è quella sigillata della conversazione `(rete, canale)`. Il banner dice se il canale
  può inviare (`e2e-chat-channel-active`) o aspetta la chiave (`e2e-chat-channel-keys`).
- **Rifornimento OTK.** Quando un `pkmsg` crea una sessione nuova e lo stato è salvato, il motore alza
  un solo segnale per rete (`one_time_key_refill_wanted`). `settle_engine`, che segue sia l'evento in
  diretta sia il drain, chiama `refill_one_time_keys`: solo `KeysFetch` e `KeysPublish`, mai account,
  master, liste o certificato. Un `msg` e un `pkmsg` di una sessione già nota non alzano il segnale. Un
  upload fallito lascia il segnale e le chiavi nuove non pubblicate; riprova il giro successivo o il
  timer.

`CLIENT_PROTOCOL_VERSION` non cambia in questo passo. **Non verificato:** mai provato contro un Grappa
reale né contro un altro client con E2E dei canali.

- **Messaggio.** `{"v":3,"ch":<canale>,"sid":<sessione>,"i":<indice>,"body":<Megolm base64>}`. `ch` è il nome
  del canale già normalizzato (case-fold). L'indice deve essere quello del messaggio Megolm.
- **Chiave.** Ogni dispositivo dà la chiave della propria sessione a ogni membro in un solo messaggio Olm
  `{"t":"gkey","ch":…,"sid":…,"key":…}`. Mai al server, mai in una riga di canale. La chiave è esportata
  all'indice corrente: chi entra dopo non legge i messaggi prima.
- **Chiave in anticipo.** Il primo messaggio Olm di un peer nuovo può arrivare prima dell'evento di
  appartenenza. La chiave aspetta (al massimo 16 per canale) e si legge quando il mittente diventa membro.
- **Scrittura unica della chiave.** La chiave ricevuta, la sessione Olm, l'account e lo stato anti-replay
  si salvano nella stessa scrittura (`set_inbound_with_channels`). Se la scrittura fallisce non resta
  nulla: la riga non è confermata e si legge di nuovo al drain successivo, senza perdere la chiave.
- **Ingresso.** Un membro nuovo riceve la chiave da ogni dispositivo (`missing_shares`); chi è già membro
  non la riceve di nuovo.
- **Uscita, rimozione.** La sessione propria diventa non valida: nessun invio finché non ne esiste una
  nuova (`prepare_outbound`), che va solo ai membri rimasti. La vecchia sessione è cancellata, come le
  sessioni in ingresso del membro uscito.
- **Revoca.** Un dispositivo che una lista verificata revoca (KEYS o messaggio `list`) esce subito da ogni
  canale, anche se il suo nick resta nel canale. La revoca e il cambio dei canali si salvano nella stessa
  scrittura (`set_trust_and_channels`). La sessione propria diventa non valida e la chiave nuova va solo
  ai membri rimasti; il numero di sequenza dell'appartenenza non cambia. Prima di ogni invio e di ogni
  `channel_sync_keys` il motore controlla di nuovo i membri contro lo stato di fiducia salvato: copre
  anche una revoca di prima di un riavvio.
- **Membri.** Sono i dispositivi verificati e pronti dei nick nel canale, più il dispositivo proprio. Un
  nick senza dispositivo verificato non è membro e non legge.
- **Mittente.** È il dispositivo verificato che ha dato la chiave per Olm; una riga di canale si apre solo
  con la sessione di un dispositivo membro. Mai dal nick.
- **Rifiuti.** Formato, canale diverso, mittente non membro, sessione ignota, testo cifrato o firma non
  validi, indice diverso da `i`, indice ripetuto (finestra di 1024 indici per sessione). L'indice si salva
  solo dopo l'apertura; nell'engine lo stato del gruppo avanza solo dopo la scrittura nello storico.
- **Appartenenza.** Ogni evento ha un numero di sequenza; un numero non superiore all'ultimo è ignorato,
  quindi duplicati e ordine invertito sono sicuri.
- **Invio senza chiave.** Mai testo in chiaro in automatico: `send_channel_text` fallisce con `NoKey` e non
  invia nulla (`SendPlan::Pending`); il testo in chiaro parte solo dopo la scelta esplicita dell'utente
  (`SendPlan::Plain`).
- **Canali in chiaro.** Invariati.

## Cursore di lettura di una query chiusa (§5l, v65)

Dal protocollo 65 `POST /networks/:slug/channels/:nick/read-cursor` per una query chiusa risponde
`422 no_query_window` e non salva nulla. Canali e `$server` non hanno questo vincolo.

- `set_read_cursor` conserva stato e codice dell'errore (`GrappaClientError::Rejected`).
- Il ciclo di invio (`flush_read_cursor_sync`) non ritenta `no_query_window`: chiama
  `ReadCursorSync::reject`, che toglie l'aggiornamento in attesa solo se il suo ID non è più nuovo di quello
  inviato. Un ID più nuovo e le altre finestre restano.
- Chiudere una query (`handle_close_query`) o vederla sparire da `query_windows_list`
  (`apply_query_windows_snapshot`) chiama `ReadCursorSync::retire`: la riconnessione non rimette in coda il
  cursore.
- Gli errori di rete e 5xx seguono il percorso di ritentativo esistente.
- **Non verificato:** mai provato contro un Grappa 65 reale.

## Prefissi dei membri negli eventi `mode` (§5m, v66-v67)

Dal protocollo 66 un evento `mode` che cambia la lista dei membri porta `meta.member_modes`: nick → array
dei simboli dell'intero stato del membro dopo la riga. Il protocollo 67 cambia solo viste generate e nomi
dei token di errore, non il JSON.

- Con server 66 o più (`sends_member_modes`), `update_members_from_frame` sostituisce il prefisso di ogni
  nick indicato (nick senza distinzione tra maiuscole e minuscole). Senza `member_modes` la lista non cambia:
  `modes` e `args` non si leggono.
- Un evento già mostrato (replay dopo riconnessione) non cambia la lista, per non sovrascrivere uno stato più nuovo.
- Con server sotto il 66 o sconosciuto resta il percorso `PREFIX`/`CHANMODES` (`prefix_mode_changes`).
- **Non verificato:** mai provato contro un Grappa 66 o 67 reale.

## Link di invito a un canale (issue 962)

Cicchetto apre `?go=<rete>/<canale>`. Cordiale lo legge dal comando `Open invite…` della Home (un campo dove
incollare il link): niente registrazione come gestore dei link HTTPS, niente riga di comando. Nessun cambio del
formato sul filo: servono `GET /me`, `POST /session/networks` e `POST /networks/:slug/channels`, già in uso.

- **Parser** (`invite_link.rs`): un solo parametro `go`, una rete e un canale separati da una sola `/`; il
  valore si decodifica una volta; sono rifiutati caratteri di controllo, spazi, virgole, parti in più e canali
  senza nome. Il link deve avere lo stesso schema, host e porta del server del profilo, altrimenti non parte
  nessuna richiesta. Il token va solo al server del profilo, mai all'host del link.
- **Flusso:** ogni tentativo inizia con una lettura di `/me`. Rete connessa e canale già entrato: si seleziona
  il canale, nessuna domanda e nessun JOIN. Rete connessa, canale non entrato: domanda, JOIN solo dopo il sì.
  Rete disponibile ma non collegata: una sola richiesta di attach, poi nuova lettura di `/me`; se la rete
  compare, stessa domanda. Parked or failed network: one reconnect question (section "Protocol 68"), no
  silent reconnect.
- **Errori dell'attach:** `409` (`already_attached`) è una corsa: si rilegge `/me`. Each other refusal shows
  its reason (table in section "Protocol 68"). Cordiale never shows the code text. Se la lettura fallisce o la
  rete non compare si mostra un errore; il tentativo successivo rilegge prima di inviare un altro attach.
- **Sessione:** l'invito ricorda token e server. Dopo logout, cambio account o cambio server nessun passo
  prosegue. Annullare la domanda lascia la rete collegata.
- **Historical versions (2026-11-25, issue 962):** at that date, Cordiale `main` declared protocol 67 with
  minimum 1, and issue 962 needed no change of this value. The issue gave these values: Grappa `main` 67, Grappa
  v1.6.7 66, Cordiale v1.0.26 65, each with minimum 1. The session did not read the Grappa source. These values
  are not current. See "Version status" at the start of this document.
- **Non verificato:** le prove contro i server di prova 66 e 67 (`e2e_live_server.rs`) non sono state eseguite
  qui, perché non c'era un server raggiungibile. Il flusso è coperto da test puri in `invite_link.rs`.

## Protocol 68 (issue 965)

Protocol 68 adds one refusal. Before the network sends the IRC reply `001`, Grappa refuses an action that
writes an IRC line. The error is `not_registered`. Grappa sends nothing.

- **Checked source (2026-11-26, Grappa tag `v1.7.0`):** `session/server.ex`, `session/verb_policy.ex`,
  `channels/grappa_channel.ex`, `controllers/fallback_controller.ex`, `controllers/session_controller.ex`,
  `plugs/request_budget.ex`, `admission.ex`, `spawn_orchestrator.ex`, `networks.ex`, `visitors.ex`. Cicchetto:
  `channelJoin.ts`, `inviteLink.ts`, `networkSession.ts`, `friendlyApiError.ts`, `api.ts`.
- **Refused actions:** before `001`, Grappa refuses each action that needs a registered session. Examples are a
  message, an E2E send, a topic, a mode, a kick, a nick change and a directory refresh.
- **Not refused:** Grappa keeps a JOIN and writes it at `001` (policy `held`). It answers `202`. A PART runs its
  local part (policy `local_first`). The away state waits for `001` (policy `desired_state`).
- **REST:** the answer is `503 {"error": "not_registered"}`. `GrappaClientError::is_not_registered` needs this
  status and this code.
- **Phoenix:** the error reply is `{"error": "not_registered"}`. Cordiale reads `error` and `reason` on the user
  topic. A kickban sends no ban and no kick after this refusal.
- **Interface:** the message says that Grappa is still connecting. The action stays failed. The user can try
  again. A queued encrypted text that gets this refusal is a failed send.
- **Reconnect and JOIN:** only a `parked` or `failed` network has no session. A `failing` network keeps its
  session, so its JOIN goes out directly. Accept sends `PATCH /networks/:slug` with
  `connection_state: "connected"`, then one JOIN. No wait and no repeat are necessary. Cancel sends no request.
  A logout or a new sign-in stops a JOIN that did not go out.
- **Questions:** invite links, `/join`, featured channels, channel links and directory rows ask one question.
  Cicchetto asks only for invite links and channel links. Its other actions reconnect without a question.
  Cordiale asks each time, because issue 965 requires it for `/join` and the Home page. If the network parks
  after the JOIN question of an invite, Cordiale asks the reconnect question.

Refusals of `POST /session/networks` and the message of the invite and of the Home connect:

| Status and code | Cordiale message |
| --- | --- |
| `409 already_attached` | No message: Cordiale reads `/me` again |
| `503 too_many_sessions` | The session limit of this address is reached |
| `503 network_busy` | The network is full |
| `503 network_unreachable`, `502 upstream_unreachable` | The server cannot reach the network |
| `503 network_unconfigured`, `500 session_plan_resolve_failed` | The network is not fully set up |
| `422 validation_failed` | The server refused the account settings |
| `503 db_unavailable` | Grappa is busy |
| `429 rate_limited` | Too many requests |
| `403 network_not_visitor_enabled`, `404 not_found`, a `4xx` without a code | The network is not available |
| Any other failure, also an unknown code | Generic message |

- **Home (issue 970):** Home and the invite use the same mapper (`attach_next`). On Home, the generic message
  names the network. After `409 already_attached`, Home shows this message only if the new `/me` read still
  offers the network, or if the read fails.

- **Why Cordiale declares 68:** it handles the new refusal, and tests cover it. The minimum stays 1, because
  Cordiale needs no new field from the server.
- **Not verified:** no live Grappa 68 server was available. The tests use a simulated server.

## Command replies and deadline (issue 991)

- **Checked source (2026-11-29):** `channels/grappa_channel.ex` at Grappa tag `v1.7.0`. Grappa issue 2738 and the
  open Grappa pull request 2752, which is not merged.
- **Server contract:** each command of the user topic gets a reply, `ok` or `error`. Only `client_closing` gets
  no reply. An unknown event gets `error`.
- **Client contract:** Cicchetto waits 20 s for a reply (`REPLY_DEADLINE_MS`). This value can change before the
  merge of pull request 2752.
- **Fire-and-forget:** `banlist`, `client_closing`, `open_query_window` and `close_query_window`. Cordiale does
  not wait for their reply. The `visibility` report of the session also has no deadline.
- **Other commands:** `command_replies.rs` tracks each one for 20 s. The `watchlist` request and the
  `resolve_userhost` lookup keep their own deadlines.
- **Sent once:** `SessionHandle::send_request` fails without a joined user topic. The session does not send a
  command on a later connection.
- **Status:** an `ok` reply shows that the server accepted the command. A command with its own view, such as
  `whois` or `links`, adds no message. A reply after the deadline changes nothing.
- **Not verified:** no live Grappa server was available. The tests use a simulated server.

## WHOIS details in the query side column (issue 1003)

- **Checked source (2026-12-03, Grappa branch `main`):** `channels/grappa_channel.ex`, `session/server.ex` and
  `session/event_router.ex`.
- **Server contract:** `whois` with `source: "rail"` returns a `whois_bundle` with the same `source`. Each other
  value means `user`.
- **One request for each nick:** two requests for one nick share one reply. The reply has the source of the last
  request.
- **Client contract:** Cordiale sends no `rail` request while a manual request for the same nick waits. A manual
  reply also updates the side column.
- **Cache:** the key is the account, the network and the nick. Details stay current for 5 minutes. A request
  without details stops a new one for 30 seconds.
- **Errors:** a `rail` request shows no status message. The side column shows that no details are available.
- **Not verified:** no live Grappa server was available.

## Protocols 69 and 70 (issue 1099)

- **Checked source (2026-12-25, Grappa branch `main`):** `lib/grappa/protocol.ex` and `docs/CLIENT_PROTOCOL.md`,
  sections 4b, 4o, 4p and 8a.
- **Protocol 69:** `display_prefs.language` stores the account language. See section 1.
- **Connection status (70):** network rows carry `connection_state_code` and `connection_state_detail`. Cordiale
  translates the codes that it knows. For an unknown code, Cordiale shows the reason of the server.
- **DCC results (70):** a result row carries `meta.event`. Cordiale translates the codes that it knows. For an
  unknown code or shape, Cordiale shows the body of the row.
- **Link failures (70, issue 1135):** a `$server` row carries `meta.link_failure` with `code` and `reason`.
  Cordiale translates the seven `link_*` codes and keeps the reason. For an unknown code or shape, Cordiale shows
  the body of the row.
- **Not used:** `event` and `args` of a Web Push payload. Cordiale does not receive Web Push.
- **Why Cordiale declares 70:** it reads the account language, the connection status, the DCC results and the
  link failures. The minimum stays 1, because an older server only omits these fields.
- **Not verified:** no live Grappa 70 server was available.
