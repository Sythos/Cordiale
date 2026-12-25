# Riproduzione audio e video: misure, tarature e prove a mano

Il percorso software del lettore (`crates/cordiale-ui/src/media_player.rs`)
decodifica in Rust puro. La decodifica hardware del video è opzionale e usa
FFmpeg (`media_hw.rs`, feature `hw-decode`): non tutti i pacchetti la
includono (sezione «Pacchetti di rilascio»).

## Come è fatta la riproduzione

- **Audio:** un thread di lavoro (`audio_worker`) legge e decodifica i pacchetti e
  li passa all'uscita audio con una coda limitata (`AUDIO_QUEUE_CHUNKS`, 32
  blocchi). L'uscita non decodifica mai: prende solo campioni già pronti.
- **Audio degli MP4:** symphonia 0.6 legge il contenitore e decodifica l'AAC-LC
  (al massimo 2 canali). Se la 0.6 rifiuta la traccia, per esempio un HE-AAC
  con SBR dichiarato nella configurazione, il lettore riprova con symphonia
  0.5 (`media_audio_v05.rs`): la 0.5 legge l'AAC come AAC-LC e suona lo strato
  di base, con meno banda ma con suono. Restano muti i file con più di 2
  canali, con AC-3, E-AC-3 o ALAC e con più di una voce `stsd`, ma solo se
  nessuna delle loro tracce audio si apre (vedi sotto). Un errore
  dell'apertura è tipizzato (`media_audio_error.rs`: fase, codec, profilo,
  canali, frequenza e messaggio della libreria) e il registro riporta la
  chiave del motivo: `no_track`, `unsupported_codec`, `too_many_channels`,
  `unsupported_profile`, `probe_failed` o `decode_failed`. Quando suona il
  lettore di riserva, il registro lo dice con «audio opened by the fallback
  reader».
- **Scelta della traccia audio:** un file può avere più tracce audio. Il
  lettore le prova in ordine (`first_playable_track`, al massimo 8): prima
  tutte con symphonia 0.6, poi, solo se nessuna si apre, tutte con la 0.5.
  Una traccia conta come aperta quando si crea il decodificatore e il primo
  pacchetto si decodifica. Una traccia che non si apre (per esempio AC-3
  prima di un AAC, o un AAC 5.1 prima di uno stereo) non ferma la ricerca. Se
  suona una traccia dopo la prima, il registro scrive una riga `audio track
  <n> of <m> opened: the first audio track could not be opened (<chiave>)`,
  con `n` contato da 1 e la chiave del motivo della prima traccia. Se nessuna
  traccia si apre, l'errore è quello della prima traccia, e quando le tracce
  provate sono più di una il motivo riporta `<n> audio tracks tried`. Un file
  con una sola traccia audio si comporta come prima e non scrive righe nuove.
  Le prove usano i file `two_audio_*` in `crates/cordiale-ui/test-data/`.
- **Volume:** il cursore del visualizzatore passa da `media_gain` e il volume
  della radio, salvato come percentuale, da `radio_gain` (`audio_output.rs`):
  un valore del cursore che non è un numero finito vale 1.0, gli altri
  restano tra 0.0 e 1.0. Il lettore non ha un comando di silenzio (mute):
  il volume 0 è il silenzio, e una prova senza dispositivo audio controlla
  che il lettore di rodio produca campioni a zero.
- **Video:** il thread del controller decodifica, converte in RGBA e consegna i
  fotogrammi alla finestra. Con una traccia audio, l'audio è l'orologio del
  video; senza audio si usa l'orologio di sistema.
- **Coda dei fotogrammi:** `queue_frames()` la dimensiona sul formato
  dell'immagine, tra 4 e 12 fotogrammi e al massimo 96 MiB di immagini
  decodificate (`QUEUE_BYTES`). Un 4K ne tiene 8, un 1080p 12.
- **Tempo di decodifica per ogni giro:** un giro del controller decodifica
  campioni finché la coda è piena o finché sono passati 8 ms
  (`DECODE_SLICE`), con almeno un campione e al massimo 8
  (`DECODE_MAX_SAMPLES`). Così un fotogramma lento non blocca i comandi di
  pausa e di posizione.
- **Attesa del controller:** da 1 ms (la coda ha posto: si decodifica subito) a
  15 ms (la coda è piena: si aspetta il prossimo fotogramma).

## Misure

Alla chiusura di ogni file il lettore scrive una riga nel registro
dell'applicazione:

```
media playback: audio=playing decoder=software shown=120 late=3 dropped=1 starved=0 decode_avg=2.1ms decode_max=9.0ms convert_max=4.0ms audio_underruns=0 audio_path=main audio_peak=0.412 audio_samples=1411200
```

Quando suona una traccia audio dopo la prima, il campo `audio_track=<n>` segue
`audio_path=`; con la prima traccia il campo non c'è.

| Campo | Significato |
|---|---|
| `decoder` | `software` o il nome del percorso hardware (`VA-API`, `VDPAU`, `D3D11VA`, `DXVA2`, `VideoToolbox`); `(fallback)` se l'hardware si è fermato |
| `shown` | fotogrammi inviati alla finestra |
| `late` | fotogrammi mostrati con più di un tempo di fotogramma di ritardo |
| `dropped` | fotogrammi dovuti ma saltati perché ne era dovuto uno più nuovo |
| `starved` | volte in cui la coda si è svuotata durante la riproduzione |
| `decode_avg`, `decode_max` | tempo di decodifica di un campione |
| `convert_max` | tempo massimo della conversione colore di un'immagine |
| `audio` | stato del suono all'apertura: `playing` (suono su un'uscita aperta), `no_output` (il file ha un suono ma nessuna uscita è aperta: parte muto), `no_track` (nessuna traccia audio, o traccia che non si apre) |
| `audio_underruns` | volte in cui l'uscita audio ha trovato la coda vuota (un vuoto nel suono); l'attesa all'inizio e dopo uno spostamento non conta |
| `audio_path` | il lettore che decodifica il suono: `main` (symphonia 0.6, Opus) o `fallback` (symphonia 0.5, solo per gli MP4 che la 0.6 rifiuta) |
| `audio_track` | presente solo se suona una traccia audio dopo la prima: il suo numero, da 2 in su |
| `audio_peak` | il campione più alto in valore assoluto che il decodificatore ha prodotto, prima del volume, da 0 a 1. `0.000` con `audio_samples` maggiore di zero vuol dire che il file decodifica in silenzio |
| `audio_samples` | quanti campioni ha prodotto il decodificatore (tutti i canali) |
| `audio_end` | presente solo se il suono è finito prima della fine del file per un errore: `read error: ...` (il lettore del contenitore), `decode error: ...` (il decodificatore) o `the decode worker stopped` (il thread di decodifica si è fermato). La stessa causa è nella riga `audio ended early` |

Le righe del registro sul suono, in ordine di apertura:

| Riga | Quando |
|---|---|
| `default audio output failed: <errore>; trying the other outputs` | l'uscita predefinita non si è aperta: rodio prova le altre uscite |
| `audio output: the default device failed, another device is open` | una delle altre uscite si è aperta (rodio non dice quale) |
| `audio output opened: <nome (host)>; stream: <canali> ch, <frequenza> Hz, <formato>, buffer <frame>` | un'uscita si è aperta, per la radio o per un file; il nome è quello dell'uscita predefinita del sistema, il resto è la configurazione reale del flusso |
| `no audio output: <errore>` | nessuna uscita si è aperta |
| `audio stream error: <errore>` | il flusso ha segnalato un errore. Un errore nuovo si scrive subito, uno ripetuto solo alla 2ª, 4ª, 8ª... volta con `(xN)` |
| `video audio track could not be opened: <motivo>` | il video ha una traccia audio che non si apre; il motivo porta la chiave `[unsupported_codec]`, `[too_many_channels]`... |
| `audio file could not be opened: <motivo>` | lo stesso per un file audio |
| `audio opened by the fallback reader: <motivo>` | la 0.6 ha rifiutato la traccia e la 0.5 la suona |
| `audio track <n> of <m> opened: the first audio track could not be opened (<chiave>)` | il file ha più tracce audio e suona una traccia dopo la prima; compare per il lettore che la apre |
| `audio ended early: <motivo>` | il suono è finito per un errore, una volta per file |
| `media playback: audio=...` | il riepilogo alla chiusura del file (sopra) |

Il visualizzatore dice a voce quando un suono non si riproduce, sotto i
controlli del video (e al posto del testo generico per un file audio che non
si apre), con una frase tradotta scelta dalla chiave del motivo:
`unsupported_codec`, `unsupported_profile`, `too_many_channels`,
`probe_failed`, `decode_failed` o `no_output` (nessuna uscita audio aperta).
Un video senza traccia audio (`no_track`) resta muto senza alcun avviso. La
frase non contiene mai il nome del file; il motivo tecnico completo è solo nel
registro.

Come leggerle: `starved` alto con `decode_max` oltre il tempo di fotogramma
significa che il decodificatore è troppo lento (provare l'hardware).
`convert_max` alto indica la conversione colore. `audio_underruns` maggiore di
zero indica un vuoto nel suono.

## Decodifica hardware (opzionale)

- La feature `hw-decode` di `cordiale-ui` usa FFmpeg: VA-API e VDPAU su Linux,
  D3D11VA e DXVA2 su Windows, VideoToolbox su macOS. Funziona per H.264, HEVC,
  VP9 e AV1; VP8 resta in software.
- È spenta di default, come `video-shrink`: una build che la vuole deve avere
  le librerie di sviluppo di FFmpeg. I job CI `hw-decode` la compilano e la
  provano su Linux, su Windows x64 (FFmpeg statico da vcpkg, come nel
  pacchetto di rilascio) e su macOS (FFmpeg di Homebrew). Tra i pacchetti di
  rilascio la includono Windows (x64 e ARM64) e macOS; i pacchetti Linux no
  (sezione «Pacchetti di rilascio»).
- Senza la feature, senza un decodificatore adatto nel sistema, o con
  `CORDIALE_VIDEO_DECODE=software`, il file si riproduce con i
  decodificatori software, senza errori.
- Il formato dei fotogrammi hardware è quello che il codec dichiara per il
  tipo di dispositivo aperto (`avcodec_get_hw_config`), non il primo formato
  hardware offerto. L'intervallo di colore (pieno o limitato) passa dal
  fotogramma decodificato alla copia in memoria.
- Se l'hardware si ferma durante la riproduzione, anche per un errore di
  decodifica (non solo per un campione rifiutato), il lettore passa al software
  dal fotogramma chiave precedente e la riga di registro riporta
  `(fallback)`.

## Prove a mano per ogni piattaforma

La CI non ha audio, schermo né scheda video: le prove sul suono e sul
video reali si fanno a mano. Usare file piccoli e condivisibili: un file
audio (MP3 o FLAC), un video H.264 con audio e un video ad alto carico (1080p
a 60 fps o 4K, H.264 o HEVC). Per ogni prova annotare sistema operativo,
sistema grafico, contenitore e codec, dimensione e frequenza del video,
frequenza e canali dell'audio, e la riga `media playback:` del registro.

1. **Windows**, build con `--features hw-decode`: riprodurre i tre file;
   `decoder` deve essere `D3D11VA` o `DXVA2` con una scheda adatta.
   Ripetere con `CORDIALE_VIDEO_DECODE=software`.
2. **macOS** (ARM64 e x64), build con `--features hw-decode`: `decoder` deve
   essere `VideoToolbox`. Ripetere in software.
3. **Linux/X11** e **Linux/Wayland**, build con `--features hw-decode` e un
   driver VA-API: `decoder` deve essere `VA-API`. Senza driver il file deve
   comunque partire in software.
4. Su ogni sistema controllare: nessun vuoto ricorrente nel suono
   (`audio_underruns` vicino a zero), nessuno scatto ricorrente nel video
   (`late` e `starved` bassi), audio e video allineati dopo play, pausa,
   ripresa e spostamento, e l'interfaccia reattiva durante l'apertura e la
   riproduzione di un file grande.
5. Con una macchina senza hardware adatto, controllare che la riproduzione
   continui in software e senza errori.

Esito (2026-11-15): il responsabile del progetto ha riferito che le prove a
mano sono passate. Non ha mandato le righe `media playback:`: la tabella in
fondo non contiene misure, e le tarature restano ai valori attuali.

## Prova del video senza suono (issue 825)

Prova a mano per trovare la causa di un video senza suono. Ripetere su
Windows, macOS e Linux, con un'uscita audio reale.

1. Aprire Impostazioni > Debug e copiare il rapporto. La riga `Audio output`
   riporta il dispositivo predefinito e il sistema audio. `Not available`
   significa che il sistema non indica un dispositivo.
2. Riprodurre un file audio, un video con audio e un video senza traccia
   audio. Annotare il contenitore, il codec video e il codec audio.
3. Leggere il registro. Il video con audio deve avere la riga
   `audio output opened: <dispositivo>`. Queste righe indicano la causa:
   - `no audio output: <errore>`: l'uscita non si apre;
   - `video has a sound, but no audio output is open`: il video parte senza
     suono perché manca l'uscita;
   - `webm audio track could not be opened` o una riga sulla traccia audio
     di un MP4: il decodificatore non legge la traccia.
4. Il video senza traccia audio non deve scrivere errori audio.
5. Riprodurre lo stesso video due volte, con la decodifica hardware accesa e
   con `CORDIALE_VIDEO_DECODE=software`. Confrontare il suono e la riga
   `media playback:` (`audio`, `decoder`, `audio_underruns`). `audio=no_output`
   con un video che ha un suono indica l'uscita come causa; `audio=no_track`
   con una traccia presente indica il decodificatore. Se il suono è uguale e
   `audio_underruns` è uguale, la decodifica hardware non è la causa.
6. Controllare audio e video allineati dopo play, pausa, ripresa e
   spostamento.

Esito: queste prove richiedono un dispositivo audio reale e non girano in CI.
Nessun risultato è stato consegnato finora: la causa resta non confermata.

Tabella dei risultati. Aggiungere una riga per ogni prova fatta su un
computer reale, con i valori letti dalla riga `media playback:` (stesso file,
una volta con la decodifica hardware e una con `CORDIALE_VIDEO_DECODE=software`).
Non inserire righe senza una prova reale.

| Sistema | Uscita audio | File (contenitore, video, audio) | Decodifica | `audio=` | `decoder=` | `audio_underruns` | Suono udito |
| --- | --- | --- | --- | --- | --- | --- | --- |
| _nessuna prova ancora_ | | | | | | | |

## Prova della scelta dell'uscita audio (issue 830)

Prova a mano da ripetere su Windows, macOS e Linux, meglio con un computer che
ha più uscite audio. Radio, file audio e audio dei video usano la stessa
uscita.

1. Aprire Impostazioni > Generale. La sezione `Uscita audio` sta prima di
   `Upload`. L'elenco ha solo uscite, nessun microfono; la prima voce è
   l'uscita predefinita del sistema.
2. Avviare una radio e scegliere un'altra uscita senza premere `Applica`: il
   suono resta sull'uscita di prima.
3. Premere `Applica`: la radio passa alla nuova uscita con la stessa stazione e
   lo stesso volume.
4. Aprire un file audio e un video con audio, scegliere un'altra uscita e
   premere `Applica`: posizione, pausa e volume restano.
5. Riavviare Cordiale: la scelta resta selezionata.
6. Scollegare l'uscita scelta e riaprire la scheda: compare l'avviso che
   l'uscita non c'è e il suono va sull'uscita predefinita.
7. Se l'uscita nuova non si apre, il suono in corso resta sulla vecchia uscita
   e sotto l'elenco compare l'avviso che non ha potuto passare alla nuova.

Esito: queste prove richiedono dispositivi audio reali e non girano in CI.
Nessun risultato è stato consegnato finora.

## Build per i tester

- **Linux x64:** il workflow manuale `Dev Build` (job `linux-x64-hw-dev`)
  compila con `--features hw-decode` e carica un tarball. Il binario usa le
  librerie condivise di FFmpeg del sistema: il tester ha bisogno delle
  librerie di FFmpeg della stessa versione di quelle del runner
  (`ubuntu-26.04`), cioè di una distribuzione recente.
- **Windows x64:** il job `windows-x64-hw-dev` compila con `--features
  hw-decode` e carica uno zip con il solo `cordiale-ui.exe`. FFmpeg viene da
  vcpkg con il triplet `x64-windows-static-md` (libreria statica, runtime C
  dinamico): nessuna DLL di FFmpeg accanto all'eseguibile. Non è un
  installer.
- **macOS ARM64 e x64:** il job `macos-hw-dev` (un lavoro per architettura)
  compila con `--features hw-decode` e FFmpeg di Homebrew, e carica un
  tarball. Il tester installa lo stesso FFmpeg con `brew install ffmpeg`.
- Windows resta anche il job `windows-x64-dev` (senza `hw-decode`): serve per
  la prova in software.
- Ogni job del workflow `Dev Build` si avvia a mano. Il tester scarica
  l'artefatto, esegue le prove qui sotto e aggiunge le righe al registro.

## Pacchetti di rilascio

La feature si accende in una piattaforma solo se esiste una scelta di
collegamento che non dipende dalle librerie del sistema dell'utente. Dove FFmpeg
è collegato in modo statico, l'eseguibile non ha bisogno di FFmpeg nel sistema.

| Piattaforma | Hardware | Collegamento |
|---|---|---|
| Windows x64 | D3D11VA, DXVA2 | FFmpeg da vcpkg, triplet `x64-windows-static-md`, feature `hw-decode` |
| Windows ARM64 | D3D11VA, DXVA2 | FFmpeg da vcpkg, triplet `arm64-windows-static-md` (build incrociata sul runner x64), feature `hw-decode` |
| macOS ARM64 | VideoToolbox | FFmpeg da vcpkg, triplet `arm64-osx`, statico con pkg-config, feature `hw-decode-static` |
| macOS x64 | VideoToolbox | FFmpeg da vcpkg, triplet `x64-osx` (build incrociata sul runner ARM64), feature `hw-decode-static` |
| Linux | nessuno | software |

Regole del workflow `packages.yml`:

- Windows (x64 e ARM64) e macOS hanno un ripiego: se l'installazione di
  FFmpeg o la build con hardware fallisce, il job compila senza `hw-decode`,
  scrive un avviso (`::warning::`) e una riga nel riepilogo del job con il
  nome del pacchetto, e il pacchetto usa il software. Il job resta verde: il
  riepilogo è l'unico segnale.
- Su Windows `avcodec.lib` ha bisogno delle librerie di sistema `mfuuid` e
  `strmiids` (GUID di Media Foundation: `IID_IMFTransform`,
  `IID_IMFMediaEventGenerator`, `IID_ICodecAPI`). Il percorso vcpkg di
  `ffmpeg-sys-next` non le collega: lo fa `crates/cordiale-ui/build.rs` con la
  feature `hw-decode`, per x64 e ARM64. Senza, il collegamento fallisce con
  simboli esterni non risolti (la release v1.0.20 si è fermata così).
- Ogni job di Windows controlla che l'eseguibile non importi una DLL di FFmpeg.
  Ogni job di macOS controlla con `otool -L` che non colleghi `libav*`,
  `libsw*` né un percorso di Homebrew. Il controllo fa fallire il pacchetto
  che non partirebbe senza FFmpeg.
- La CI (job `hw-decode (windows-latest)` e `hw-decode (macos-latest)`)
  compila e prova `hw-decode` su Windows x64 e su macOS prima di una release,
  ma non sono controlli obbligatori. Windows ARM64 condivide le stesse
  librerie di collegamento e le build con vcpkg su ARM64 e su macOS (statico)
  sono provate solo dalla release o dall'avvio manuale di `Packages`. Se il
  ripiego scatta, l'avviso appare nel riepilogo del job.

Perché Linux resta in software, decisione presa: un collegamento statico di
FFmpeg non ha un percorso hardware senza le librerie condivise di VA-API, e
queste cambiano tra le distribuzioni. Un collegamento dinamico non parte su
tutte le distribuzioni:

- il nome della libreria cambia (per esempio `libavcodec.so.60` su Ubuntu 24.04
  e `.so.61` su Debian 13): il binario compilato su `ubuntu-24.04` non partirebbe
  su Debian 13;
- `packaging/check-linux-deps.sh` rifiuta le librerie che la sua tabella non
  conosce, e per AlmaLinux e Arch i pacchetti di FFmpeg hanno altri nomi;
- sul bersaglio `aarch64-unknown-linux-gnu` la build con `cross` non ha le
  librerie di FFmpeg.

Su Linux la decodifica hardware resta disponibile con la build di prova
`linux-x64-hw-dev` del workflow `Dev Build`.

## Cosa resta da fare

Il codice della issue #787 è completo. Resta solo l'esito della prossima
release (o di un avvio manuale di `Packages`):

- il pacchetto Windows x64 con `hw-decode` parte su un sistema senza FFmpeg
  (il job lo controlla sull'eseguibile: nessuna DLL di FFmpeg);
- le build con hardware di Windows (x64 e ARM64) e macOS riescono, o il
  ripiego compila il pacchetto in software con un avviso.

## Registro dei risultati

Per ogni prova a mano, aggiungere una riga. Le tarature (`QUEUE_MIN_FRAMES`,
`QUEUE_MAX_FRAMES`, `QUEUE_BYTES`, `DECODE_SLICE`, `DECODE_MAX_SAMPLES`,
`AUDIO_QUEUE_CHUNKS`) si cambiano solo se i risultati lo chiedono:

- `starved` alto con `decode_max` sotto il tempo di fotogramma: alzare
  `QUEUE_MIN_FRAMES` o `QUEUE_BYTES`;
- `starved` alto con `decode_max` sopra il tempo di fotogramma: il
  decodificatore è lento, non la coda (provare l'hardware);
- `audio_underruns` maggiore di zero: alzare `AUDIO_QUEUE_CHUNKS`;
- l'interfaccia lenta durante la decodifica: abbassare `DECODE_SLICE`.

| Sistema e grafica | File (contenitore, codec, formato) | `decoder` | `late` | `starved` | `audio_underruns` | Note |
|---|---|---|---|---|---|---|
| Tutte le piattaforme | Prove a mano riferite come passate dal responsabile (2026-11-15) | n/d | n/d | n/d | n/d | Nessuna riga di registro consegnata: nessuna misura qui |
