// MIT License
//
// Copyright (c) 2026 Sythos (https://www.sythos.net/)
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

//! The integrated radio player: an MP3 or Ogg Vorbis HTTP stream decoded
//! with rodio, the same on every platform.
//!
//! Three threads per tuned station: the network thread reads the stream
//! (splitting off ICY titles), the decoder thread turns bytes into samples,
//! and rodio's output pulls those samples, playing silence rather than
//! blocking when the network falls behind. Tuning another station or
//! stopping drops the channels, which winds the threads down.

use std::io::{Read, Seek, SeekFrom};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError};
use std::sync::{Arc, Mutex};
use std::thread;

use cordiale_core::radio::{IcyChunk, RadioStream};
use rodio::{ChannelCount, Sample, SampleRate, Source};

/// What the player reports; `generation` names the tune it belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlayerEvent {
    Playing,
    /// A track title carried by the stream itself (ICY metadata).
    Title(String),
    /// The stream couldn't be opened, decoded or played.
    Failed(String),
    /// The server ended the stream, and its buffered audio has played.
    Ended,
    /// The new output did not open: the station goes on the old output.
    OutputNotMoved(String),
}

enum Command {
    Play {
        url: String,
        allow_local: bool,
        hint: &'static str,
        generation: u64,
    },
    Stop,
    Volume(f32),
    /// The selected output changed: open it, and tune the station again.
    Reopen,
}

/// Handle to the audio thread, which owns the output device.
pub struct RadioPlayer {
    commands: mpsc::Sender<Command>,
}

impl RadioPlayer {
    /// Starts the audio thread; `on_event` runs on the player's threads.
    pub fn spawn(on_event: impl Fn(u64, PlayerEvent) + Send + Sync + 'static) -> Self {
        let (commands, rx) = mpsc::channel();
        let on_event: Arc<dyn Fn(u64, PlayerEvent) + Send + Sync> = Arc::new(on_event);
        thread::spawn(move || audio_thread(rx, on_event));
        Self { commands }
    }

    /// Tunes `url`; `hint` is the decoder's format hint (`mp3` or `ogg`).
    /// `allow_local` lets the first request go to a local address; only an
    /// upload on the user's own Grappa server sets it.
    pub fn play(&self, url: &str, allow_local: bool, hint: &'static str, generation: u64) {
        let _ = self.commands.send(Command::Play {
            url: url.to_string(),
            allow_local,
            hint,
            generation,
        });
    }

    pub fn stop(&self) {
        let _ = self.commands.send(Command::Stop);
    }

    /// `volume` from 0.0 (silent) to 1.0.
    pub fn set_volume(&self, volume: f32) {
        let _ = self.commands.send(Command::Volume(volume.clamp(0.0, 1.0)));
    }

    /// Moves the sound to the selected output (see `audio_output`). A
    /// station that plays is tuned again on the new device.
    pub fn reopen_output(&self) {
        let _ = self.commands.send(Command::Reopen);
    }
}

type EventSink = Arc<dyn Fn(u64, PlayerEvent) + Send + Sync>;

fn audio_thread(commands: Receiver<Command>, on_event: EventSink) {
    let mut device: Option<rodio::MixerDeviceSink> = None;
    let mut current: Option<(Arc<rodio::Player>, Arc<AtomicBool>)> = None;
    let mut volume = 1.0;
    // The open output is not the selected one: the move to it failed.
    let mut stale = false;
    // The station that plays now, to tune it again on another output.
    let mut tuned: Option<(String, bool, &'static str, u64)> = None;
    let gate = Arc::new(Mutex::new(()));
    // The playback of `tuned` is over (it failed, or all of an ended stream
    // has played): a new output doesn't restart it.
    let mut over = Arc::new(AtomicBool::new(false));
    for command in commands {
        let command = match command {
            Command::Reopen => {
                let active = current.is_some();
                match crate::audio_output::open_selected_sink() {
                    Ok((sink, output)) => {
                        stop_current(&mut current, &gate);
                        crate::audio_output::log_opened(&sink, &output);
                        device = Some(sink);
                        stale = false;
                    }
                    Err(err) => {
                        // The old output keeps the station; a later tune
                        // opens the selected output again.
                        match tuned.as_ref().filter(|_| active) {
                            Some((_, _, _, generation)) => {
                                on_event(*generation, PlayerEvent::OutputNotMoved(err));
                                stale = true;
                            }
                            None => device = None,
                        }
                        continue;
                    }
                }
                match tuned.clone() {
                    Some((url, allow_local, hint, generation))
                        if active && !over.load(Ordering::Relaxed) =>
                    {
                        Command::Play {
                            url,
                            allow_local,
                            hint,
                            generation,
                        }
                    }
                    _ => continue,
                }
            }
            other => other,
        };
        match command {
            Command::Reopen => {}
            Command::Play {
                url,
                allow_local,
                hint,
                generation,
            } => {
                stop_current(&mut current, &gate);
                tuned = Some((url.clone(), allow_local, hint, generation));
                over = Arc::new(AtomicBool::new(false));
                if device.is_none() || stale {
                    match crate::audio_output::open_selected_sink() {
                        Ok((sink, output)) => {
                            crate::audio_output::log_opened(&sink, &output);
                            device = Some(sink);
                            stale = false;
                        }
                        Err(err) => {
                            on_event(generation, PlayerEvent::Failed(err));
                            continue;
                        }
                    }
                }
                let Some(sink) = device.as_ref() else {
                    continue;
                };
                let player = Arc::new(rodio::Player::connect_new(sink.mixer()));
                player.set_volume(volume);
                let cancelled = Arc::new(AtomicBool::new(false));
                // The stream reports only through this sink, which drops
                // the events of a cancelled stream.
                let events = guarded_sink(
                    Arc::clone(&gate),
                    Arc::clone(&cancelled),
                    marking_sink(Arc::clone(&over), Arc::clone(&on_event)),
                );
                start_stream(
                    url,
                    allow_local,
                    hint,
                    generation,
                    Arc::clone(&player),
                    Arc::clone(&cancelled),
                    events,
                );
                current = Some((player, cancelled));
            }
            Command::Stop => {
                tuned = None;
                stop_current(&mut current, &gate);
            }
            Command::Volume(value) => {
                volume = value;
                if let Some((player, _)) = &current {
                    player.set_volume(volume);
                }
            }
        }
    }
}

fn stop_current(current: &mut Option<(Arc<rodio::Player>, Arc<AtomicBool>)>, gate: &Mutex<()>) {
    if let Some((player, cancelled)) = current.take() {
        // The gate makes the cancel and the sending of an event exclusive:
        // a stream never reports after the cancel, so the stream that
        // replaces it (same generation after a new output) is not confused.
        let _held = gate.lock();
        cancelled.store(true, Ordering::Relaxed);
        drop(_held);
        player.stop();
    }
}

/// Wraps `on_event` for one stream: an event goes through only while the
/// stream is not cancelled. The check and the send run under `gate`.
fn guarded_sink(
    gate: Arc<Mutex<()>>,
    cancelled: Arc<AtomicBool>,
    on_event: EventSink,
) -> EventSink {
    Arc::new(move |generation, event| {
        let _held = gate.lock();
        if !cancelled.load(Ordering::Relaxed) {
            on_event(generation, event);
        }
    })
}

/// Wraps `on_event` to set `over` when the stream fails or ends.
fn marking_sink(over: Arc<AtomicBool>, on_event: EventSink) -> EventSink {
    Arc::new(move |generation, event| {
        if matches!(event, PlayerEvent::Failed(_) | PlayerEvent::Ended) {
            over.store(true, Ordering::Relaxed);
        }
        on_event(generation, event);
    })
}

/// Stream bytes buffered between the network and the decoder (chunks as
/// the server sends them), and decoded sample blocks between the decoder
/// and the output: a few seconds each, so a slow network or a busy decoder
/// holds the other back instead of growing memory.
const BYTE_CHUNKS: usize = 256;
const SAMPLE_BLOCKS: usize = 64;
/// Frames per decoded block handed to the output.
const BLOCK_FRAMES: usize = 1024;

fn start_stream(
    url: String,
    allow_local: bool,
    hint: &'static str,
    generation: u64,
    player: Arc<rodio::Player>,
    cancelled: Arc<AtomicBool>,
    on_event: EventSink,
) {
    let (bytes_tx, bytes_rx) = mpsc::sync_channel::<Vec<u8>>(BYTE_CHUNKS);
    // How the network side ended. The decoder reports it, because the audio
    // it still holds plays after the network is done.
    let (end_tx, end_rx) = mpsc::channel();
    let network_cancelled = Arc::clone(&cancelled);
    let network_events = Arc::clone(&on_event);
    thread::spawn(move || {
        network_thread(
            url,
            allow_local,
            generation,
            bytes_tx,
            end_tx,
            network_cancelled,
            network_events,
        )
    });
    thread::spawn(move || {
        decoder_thread(
            hint, generation, bytes_rx, end_rx, player, cancelled, on_event,
        );
    });
}

/// How often a blocked read looks at the cancel flag.
const CANCEL_POLL: std::time::Duration = std::time::Duration::from_millis(100);
/// A stream that sends no byte for this long has failed.
const BODY_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Hands `audio` to the decoder. Waits while the decoder is behind, but
/// gives up on a cancel or when the decoder is gone. `false` means stop.
fn send_audio(bytes: &SyncSender<Vec<u8>>, mut audio: Vec<u8>, cancelled: &AtomicBool) -> bool {
    loop {
        match bytes.try_send(audio) {
            Ok(()) => return true,
            Err(mpsc::TrySendError::Disconnected(_)) => return false,
            Err(mpsc::TrySendError::Full(back)) => {
                if cancelled.load(Ordering::Relaxed) {
                    return false;
                }
                audio = back;
                // This runtime runs nothing else.
                thread::sleep(std::time::Duration::from_millis(10));
            }
        }
    }
}

fn network_thread(
    url: String,
    allow_local: bool,
    generation: u64,
    bytes: SyncSender<Vec<u8>>,
    end: mpsc::Sender<PlayerEvent>,
    cancelled: Arc<AtomicBool>,
    on_event: EventSink,
) {
    // `end` is sent before `bytes` drops, so the decoder finds it there.
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            let _ = end.send(PlayerEvent::Failed(err.to_string()));
            return;
        }
    };
    runtime.block_on(async {
        // Open and read in short steps, so a cancel is seen within
        // `CANCEL_POLL` even when the server sends nothing.
        let mut open = Box::pin(RadioStream::open(&url, allow_local));
        let opened = loop {
            match tokio::time::timeout(CANCEL_POLL, &mut open).await {
                Ok(result) => break result,
                Err(_) => {
                    if cancelled.load(Ordering::Relaxed) {
                        return;
                    }
                }
            }
        };
        let mut stream = match opened {
            Ok(stream) => stream,
            Err(err) => {
                let _ = end.send(PlayerEvent::Failed(err.to_string()));
                return;
            }
        };
        let mut idle = std::time::Duration::ZERO;
        loop {
            if cancelled.load(Ordering::Relaxed) {
                return;
            }
            // Reading a body chunk is cancel safe: a dropped read loses
            // no data.
            let next = match tokio::time::timeout(CANCEL_POLL, stream.next()).await {
                Ok(next) => {
                    idle = std::time::Duration::ZERO;
                    next
                }
                Err(_) => {
                    idle += CANCEL_POLL;
                    if idle >= BODY_IDLE_TIMEOUT {
                        let _ = end.send(PlayerEvent::Failed(
                            "the stream stopped sending data".to_string(),
                        ));
                        return;
                    }
                    continue;
                }
            };
            match next {
                Ok(Some(chunks)) => {
                    for chunk in chunks {
                        match chunk {
                            IcyChunk::Audio(audio) => {
                                if !send_audio(&bytes, audio, &cancelled) {
                                    return;
                                }
                            }
                            IcyChunk::Title(title) => {
                                on_event(generation, PlayerEvent::Title(title));
                            }
                        }
                    }
                }
                Ok(None) => {
                    let _ = end.send(PlayerEvent::Ended);
                    return;
                }
                Err(err) => {
                    let _ = end.send(PlayerEvent::Failed(err.to_string()));
                    return;
                }
            }
        }
    });
}

fn decoder_thread(
    hint: &'static str,
    generation: u64,
    bytes: Receiver<Vec<u8>>,
    end: Receiver<PlayerEvent>,
    player: Arc<rodio::Player>,
    cancelled: Arc<AtomicBool>,
    on_event: EventSink,
) {
    let reader = StreamReader::new(bytes, Arc::clone(&cancelled));
    let decoder = match rodio::decoder::DecoderBuilder::new()
        .with_data(reader)
        .with_hint(hint)
        .with_seekable(false)
        .build()
    {
        Ok(decoder) => decoder,
        Err(err) => {
            if !cancelled.load(Ordering::Relaxed) {
                // A stream that didn't open also fails to decode: show the
                // reason of the network, when it has one.
                let failed = match end.try_recv() {
                    Ok(failed @ PlayerEvent::Failed(_)) => failed,
                    _ => PlayerEvent::Failed(err.to_string()),
                };
                on_event(generation, failed);
            }
            return;
        }
    };
    let channels = decoder.channels();
    let sample_rate = decoder.sample_rate();
    let block_len = BLOCK_FRAMES * usize::from(channels.get());
    let (samples_tx, samples_rx) = mpsc::sync_channel::<Vec<Sample>>(SAMPLE_BLOCKS);
    player.append(LiveSource::new(samples_rx, channels, sample_rate));
    on_event(generation, PlayerEvent::Playing);

    let mut block = Vec::with_capacity(block_len);
    for sample in decoder {
        block.push(sample);
        if block.len() < block_len {
            continue;
        }
        let full = std::mem::replace(&mut block, Vec::with_capacity(block_len));
        if cancelled.load(Ordering::Relaxed) || samples_tx.send(full).is_err() {
            return;
        }
    }
    let _ = samples_tx.send(block);
    // The playback is over only when the buffered audio has played.
    drop(samples_tx);
    player.sleep_until_end();
    // Nothing comes when the network side stops because the decoder did.
    if let Ok(end) = end.recv() {
        on_event(generation, end);
    }
}

/// The stream's bytes as a `Read` for the decoder. It can't seek; the
/// decoder is told so, and only asks where it is.
struct StreamReader {
    chunks: Mutex<Receiver<Vec<u8>>>,
    current: Vec<u8>,
    offset: usize,
    position: u64,
    cancelled: Arc<AtomicBool>,
}

impl StreamReader {
    fn new(chunks: Receiver<Vec<u8>>, cancelled: Arc<AtomicBool>) -> Self {
        Self {
            cancelled,
            chunks: Mutex::new(chunks),
            current: Vec::new(),
            offset: 0,
            position: 0,
        }
    }
}

impl Read for StreamReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        while self.offset >= self.current.len() {
            if self.cancelled.load(Ordering::Relaxed) {
                return Ok(0);
            }
            let next = match self.chunks.lock() {
                Ok(chunks) => chunks.recv_timeout(CANCEL_POLL),
                Err(_) => return Ok(0),
            };
            match next {
                Ok(chunk) => {
                    self.current = chunk;
                    self.offset = 0;
                }
                // Nothing yet: look at the cancel flag again.
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                // The network side is gone: end of stream.
                Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(0),
            }
        }
        let count = buf.len().min(self.current.len() - self.offset);
        buf[..count].copy_from_slice(&self.current[self.offset..self.offset + count]);
        self.offset += count;
        self.position += count as u64;
        Ok(count)
    }
}

impl Seek for StreamReader {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        match pos {
            SeekFrom::Current(0) => Ok(self.position),
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "a live stream can't seek",
            )),
        }
    }
}

/// Decoded blocks as a rodio source. When the decoder falls behind it
/// plays a frame of silence instead of waiting, so the output never
/// stalls; blocks are whole frames, so channels stay aligned.
struct LiveSource {
    blocks: Receiver<Vec<Sample>>,
    block: Vec<Sample>,
    offset: usize,
    silence_left: usize,
    channels: ChannelCount,
    sample_rate: SampleRate,
}

impl LiveSource {
    fn new(blocks: Receiver<Vec<Sample>>, channels: ChannelCount, sample_rate: SampleRate) -> Self {
        Self {
            blocks,
            block: Vec::new(),
            offset: 0,
            silence_left: 0,
            channels,
            sample_rate,
        }
    }
}

impl Iterator for LiveSource {
    type Item = Sample;

    fn next(&mut self) -> Option<Sample> {
        loop {
            if self.silence_left > 0 {
                self.silence_left -= 1;
                return Some(0.0);
            }
            if let Some(sample) = self.block.get(self.offset) {
                self.offset += 1;
                return Some(*sample);
            }
            match self.blocks.try_recv() {
                Ok(block) => {
                    self.block = block;
                    self.offset = 0;
                }
                Err(TryRecvError::Empty) => {
                    self.silence_left = usize::from(self.channels.get());
                }
                Err(TryRecvError::Disconnected) => return None,
            }
        }
    }
}

impl Source for LiveSource {
    fn current_span_len(&self) -> Option<usize> {
        None
    }

    fn channels(&self) -> ChannelCount {
        self.channels
    }

    fn sample_rate(&self) -> SampleRate {
        self.sample_rate
    }

    fn total_duration(&self) -> Option<std::time::Duration> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cancelled_stream_sends_no_event() {
        let gate = Arc::new(Mutex::new(()));
        let cancelled = Arc::new(AtomicBool::new(false));
        let seen = Arc::new(Mutex::new(0usize));
        let counter = Arc::clone(&seen);
        let sink = guarded_sink(
            Arc::clone(&gate),
            Arc::clone(&cancelled),
            Arc::new(move |_, _| *counter.lock().unwrap() += 1),
        );
        sink(1, PlayerEvent::Playing);
        assert_eq!(*seen.lock().unwrap(), 1);
        {
            let _held = gate.lock().unwrap();
            cancelled.store(true, Ordering::Relaxed);
        }
        sink(1, PlayerEvent::Failed("late".to_string()));
        sink(1, PlayerEvent::Ended);
        sink(1, PlayerEvent::Title("late".to_string()));
        sink(1, PlayerEvent::Playing);
        assert_eq!(*seen.lock().unwrap(), 1);
    }

    #[test]
    fn only_a_failed_or_ended_stream_is_marked_as_over() {
        for (event, expected) in [
            (PlayerEvent::Playing, false),
            (PlayerEvent::Title("song".to_string()), false),
            (PlayerEvent::Failed("gone".to_string()), true),
            (PlayerEvent::Ended, true),
        ] {
            let over = Arc::new(AtomicBool::new(false));
            let (events, seen) = network_events();
            marking_sink(Arc::clone(&over), events)(1, event.clone());
            assert_eq!(over.load(Ordering::Relaxed), expected, "{event:?}");
            assert_eq!(*seen.lock().unwrap(), vec![event]);
        }
    }

    #[test]
    fn stream_reader_reads_chunks_in_order_and_ends() {
        let (tx, rx) = mpsc::sync_channel(4);
        tx.send(b"Og".to_vec()).unwrap();
        tx.send(b"gS".to_vec()).unwrap();
        drop(tx);
        let mut reader = StreamReader::new(rx, Arc::new(AtomicBool::new(false)));
        let mut all = Vec::new();
        reader.read_to_end(&mut all).unwrap();
        assert_eq!(all, b"OggS");
        assert_eq!(reader.stream_position().unwrap(), 4);
        assert!(reader.seek(SeekFrom::Start(0)).is_err());
    }

    #[test]
    fn stream_reader_stops_on_cancel_while_the_sender_lives() {
        let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(4);
        let cancelled = Arc::new(AtomicBool::new(false));
        let mut reader = StreamReader::new(rx, Arc::clone(&cancelled));
        let (done_tx, done_rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            let mut buf = [0u8; 8];
            let count = reader.read(&mut buf).unwrap();
            let _ = done_tx.send(count);
        });
        thread::sleep(std::time::Duration::from_millis(250));
        cancelled.store(true, Ordering::Relaxed);
        let count = done_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("the reader must stop after the cancel");
        assert_eq!(count, 0);
        worker.join().unwrap();
        drop(tx);
    }

    /// Reads the request head, so the client sees a started response.
    fn read_request(socket: &mut std::net::TcpStream) {
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if socket.read(&mut byte).unwrap_or(0) == 0 {
                break;
            }
            head.push(byte[0]);
        }
    }

    fn network_events() -> (EventSink, Arc<Mutex<Vec<PlayerEvent>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        (
            Arc::new(move |_, event| sink.lock().unwrap().push(event)),
            seen,
        )
    }

    #[test]
    fn a_stalled_body_read_stops_on_cancel_and_closes_the_connection() {
        use std::io::Write;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (closed_tx, closed_rx) = mpsc::channel();
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            read_request(&mut socket);
            socket
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: audio/mpeg\r\nContent-Length: 1000000\r\n\r\n",
                )
                .unwrap();
            socket.flush().unwrap();
            // The body never comes: wait until the client closes.
            socket
                .set_read_timeout(Some(std::time::Duration::from_secs(10)))
                .unwrap();
            let mut byte = [0u8; 1];
            let closed = matches!(socket.read(&mut byte), Ok(0) | Err(_));
            let _ = closed_tx.send(closed);
        });
        let (bytes_tx, bytes_rx) = mpsc::sync_channel::<Vec<u8>>(BYTE_CHUNKS);
        let (end_tx, _end_rx) = mpsc::channel();
        let cancelled = Arc::new(AtomicBool::new(false));
        let (events, _seen) = network_events();
        let network_cancelled = Arc::clone(&cancelled);
        let network = thread::spawn(move || {
            network_thread(
                format!("http://127.0.0.1:{port}/live"),
                true,
                1,
                bytes_tx,
                end_tx,
                network_cancelled,
                events,
            );
        });
        let mut reader = StreamReader::new(bytes_rx, Arc::clone(&cancelled));
        let decoder = thread::spawn(move || {
            let mut buf = [0u8; 8];
            reader.read(&mut buf).unwrap()
        });
        thread::sleep(std::time::Duration::from_millis(500));
        assert!(!network.is_finished());
        assert!(!decoder.is_finished());
        cancelled.store(true, Ordering::Relaxed);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !(network.is_finished() && decoder.is_finished()) {
            assert!(
                std::time::Instant::now() < deadline,
                "the workers must exit after the cancel"
            );
            thread::sleep(std::time::Duration::from_millis(20));
        }
        network.join().unwrap();
        assert_eq!(decoder.join().unwrap(), 0);
        assert!(closed_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("the server must see the connection close"));
        server.join().unwrap();
    }

    #[test]
    fn a_stream_with_data_ends_normally() {
        use std::io::Write;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            read_request(&mut socket);
            socket
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: audio/mpeg\r\nContent-Length: 4\r\nConnection: close\r\n\r\nabcd",
                )
                .unwrap();
        });
        let (bytes_tx, bytes_rx) = mpsc::sync_channel::<Vec<u8>>(BYTE_CHUNKS);
        let (end_tx, end_rx) = mpsc::channel();
        let (events, seen) = network_events();
        network_thread(
            format!("http://127.0.0.1:{port}/live"),
            true,
            7,
            bytes_tx,
            end_tx,
            Arc::new(AtomicBool::new(false)),
            events,
        );
        server.join().unwrap();
        let mut reader = StreamReader::new(bytes_rx, Arc::new(AtomicBool::new(false)));
        let mut all = Vec::new();
        reader.read_to_end(&mut all).unwrap();
        assert_eq!(all, b"abcd");
        // The end goes to the decoder: the audio has not played yet.
        assert_eq!(end_rx.try_recv(), Ok(PlayerEvent::Ended));
        assert!(seen.lock().unwrap().is_empty());
    }

    #[test]
    fn the_end_is_reported_only_after_the_buffered_audio_has_played() {
        let (bytes_tx, bytes_rx) = mpsc::sync_channel(1);
        bytes_tx
            .send(include_bytes!("../assets/sounds/dum.ogg").to_vec())
            .unwrap();
        drop(bytes_tx);
        let (end_tx, end_rx) = mpsc::channel();
        end_tx.send(PlayerEvent::Ended).unwrap();
        drop(end_tx);
        // A player without a device: it plays only when the test pulls.
        let (player, mut output) = rodio::Player::new();
        let player = Arc::new(player);
        let (events, seen) = network_events();
        let decoder = thread::spawn(move || {
            decoder_thread(
                "ogg",
                1,
                bytes_rx,
                end_rx,
                player,
                Arc::new(AtomicBool::new(false)),
                events,
            );
        });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while seen.lock().unwrap().is_empty() {
            assert!(
                std::time::Instant::now() < deadline,
                "the stream must start"
            );
            thread::sleep(std::time::Duration::from_millis(10));
        }
        // The whole stream is here, but none of it has played.
        thread::sleep(std::time::Duration::from_millis(500));
        assert_eq!(*seen.lock().unwrap(), vec![PlayerEvent::Playing]);
        while !decoder.is_finished() {
            assert!(
                std::time::Instant::now() < deadline,
                "the decoder must end after the audio has played"
            );
            output.by_ref().take(4096).for_each(drop);
        }
        decoder.join().unwrap();
        assert_eq!(
            *seen.lock().unwrap(),
            vec![PlayerEvent::Playing, PlayerEvent::Ended]
        );
    }

    #[test]
    fn a_stream_that_does_not_decode_fails_with_the_first_reason() {
        let open_error = PlayerEvent::Failed("HTTP 404".to_string());
        for (end, network_reason) in [(open_error, true), (PlayerEvent::Ended, false)] {
            let (bytes_tx, bytes_rx) = mpsc::sync_channel::<Vec<u8>>(1);
            drop(bytes_tx);
            let (end_tx, end_rx) = mpsc::channel();
            end_tx.send(end.clone()).unwrap();
            let (player, _output) = rodio::Player::new();
            let (events, seen) = network_events();
            decoder_thread(
                "mp3",
                1,
                bytes_rx,
                end_rx,
                Arc::new(player),
                Arc::new(AtomicBool::new(false)),
                events,
            );
            let seen = seen.lock().unwrap();
            assert!(matches!(seen.as_slice(), [PlayerEvent::Failed(_)]));
            assert_eq!(seen[0] == end, network_reason, "{seen:?}");
        }
    }

    #[test]
    fn live_source_fills_gaps_with_whole_silent_frames() {
        let (tx, rx) = mpsc::sync_channel(4);
        let two = ChannelCount::new(2).unwrap();
        let rate = SampleRate::new(44_100).unwrap();
        let mut source = LiveSource::new(rx, two, rate);
        // Nothing decoded yet: one silent stereo frame.
        assert_eq!(source.next(), Some(0.0));
        assert_eq!(source.next(), Some(0.0));
        tx.send(vec![0.5, -0.5]).unwrap();
        assert_eq!(source.next(), Some(0.5));
        assert_eq!(source.next(), Some(-0.5));
        drop(tx);
        assert_eq!(source.next(), None);
    }
}
