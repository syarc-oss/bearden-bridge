//! MediaMesh clip plumbing: reassembles Open TAK media sessions from
//! `BRIDGE {"evt":"media"}` serial events (0x5643 channel-data packets
//! relayed base64 by the room server firmware), stores completed clips,
//! and chunks outbound clips into paced `room.media <b64>` CLI sends.
//!
//! Wire format (Open TAK voice_wire.dart):
//!   packet: [0x56|0x57|0x58][sid:4 BE][index:1][payload...]
//!     0x57/0x58 drop one trailing byte; for 0x58 its low 6 bits are the
//!     packets-left counter, 0 = final packet of the session.
//! We always TX 0x56 packets plus a 0x58 terminator, so receivers can
//! complete with or without a VE3/VI1 text announce.

use crate::store::Store;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// Media payload bytes per 0x56 packet. The firmware `room.media` handler
/// rejects a decoded packet larger than MAX_GROUP_DATA_LENGTH (165), and the
/// packet is 0x57 + sid(4) + idx + CHUNK + salt(1), so CHUNK must stay <= 158.
/// 156 matches Open TAK's own packetization.
pub const CHUNK: usize = 156;
/// Pause between RF sends (airtime + duty friendliness).
/// Gap between media packets handed to the radio (ms). `BEARDEN_SEND_PACE_MS`
/// overrides it; the default is faster than the original 1200 ms because
/// Open TAK listeners time out on long clips when each repair stream is slow.
pub fn send_pace_ms() -> u64 {
    static PACE: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *PACE.get_or_init(|| {
        std::env::var("BEARDEN_SEND_PACE_MS")
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .filter(|v| *v >= 100)
            .unwrap_or(400)
    })
}
/// Hard cap per clip: 255 packets (1-byte index) x CHUNK. Same as the mesh
/// limit; clips up to this size travel the tunnel too.
pub const MAX_CLIP_BYTES: usize = 255 * CHUNK;

#[derive(Debug, Clone)]
struct Session {
    kind: String,
    mode: u32,
    total: u32,
    chan: String,
    /// Second channel the sid was also heard on (forwarder re-flood echo).
    chan2: String,
    /// Every distinct copy received per packet index. Open TAK senders may
    /// emit the SAME clip with two chunk sizes (e.g. 92B initial burst and
    /// 156B fetch answers) — mixing lengths per index garbles the stream, so
    /// reassembly must pick one consistent length class (see `assemble`).
    parts: HashMap<u32, Vec<Vec<u8>>>,
    done: bool,
    /// Assembled byte length at the last finalize. Late packets that would
    /// grow the assembled clip reopen a done session (console c091e15).
    stored_len: usize,
    /// Highest index covered by the last stored assembly (run length).
    /// A later packet at index >= this reopens the session even when the
    /// assembled byte length did not grow (mixed length classes can hide
    /// growth from assemble()).
    stored_max: u32,
    last_seen: std::time::Instant,
    fetch_at: Option<std::time::Instant>,
    fetches: u32,
    first_seen: std::time::Instant,
    /// Last time held parts were pushed to the peer den over the tunnel.
    push_at: Option<std::time::Instant>,
    /// Distinct parts held when the last tunnel parts push was built; a new
    /// push is only worth its budget when more parts have arrived.
    pushed_parts: usize,
}

fn new_session(chan: &str) -> Session {
    let now = std::time::Instant::now();
    Session {
        kind: "voice".into(),
        mode: 0,
        total: 0,
        chan: chan.to_string(),
        chan2: String::new(),
        parts: HashMap::new(),
        done: false,
        stored_len: 0,
        stored_max: 0,
        last_seen: now,
        fetch_at: None,
        fetches: 0,
        first_seen: now,
        push_at: None,
        pushed_parts: 0,
    }
}

/// Parts of a clip this den holds, queued for the peer den over the tunnel.
#[derive(Debug, Clone)]
pub struct PartsPush {
    pub sid: u32,
    pub chan: String,
    pub total: u32,
    pub mode: u32,
    pub kind: String,
    pub parts: Vec<(u8, String)>,
}

/// Twin rule: a small session that started within this window of a much
/// larger session on the same channel is Open TAK's junk companion clip.
const TWIN_RATIO: usize = 4;
const TWIN_MIN_LARGE: usize = 16;
const TWIN_MAX_SMALL: usize = 5;
const TWIN_WINDOW_SECS: u64 = 180;
/// Cadence for tunnel parts pushes, and the budgets before falling back to
/// RF 0x72 fetches.
const PARTS_PUSH_SECS: u64 = 20;
const MAX_PARTS_PUSHES: u32 = 6;
const MAX_PARTS_PUSH_FAILS: u32 = 2;

/// Done sessions stay in the map (so late packets can reopen them) and are
/// pruned after this long idle.
const DONE_EXPIRY_SECS: u64 = 600;

// Open TAK voice/photo clips carry no total-count in the binary packets (it
// lives in the VE3/VM1/VI1 text announce, which room servers do not relay),
// and the 0x58 left==0 terminator only appears for fetch answers. Complete a
// session when its parts form a contiguous run from 0 and it has been idle
// this long.
const IDLE_COMPLETE_SECS: u64 = 4;

/// Reassemble a stream from per-index packet copies. Open TAK senders may
/// packetize the same clip twice with different chunk sizes (92B burst vs
/// 156B fetch answers); mixing lengths garbles codec2, so pick the length
/// class (exact byte length) with the longest contiguous run from index 0,
/// allowing one shorter tail packet from another class at the run boundary.
/// Returns (run length, assembled buffer) or None when nothing is usable.
fn assemble(parts: &HashMap<u32, Vec<Vec<u8>>>) -> Option<(u32, Vec<u8>)> {
    // Group copies by exact byte length: len -> (index -> copy)
    let mut classes: HashMap<usize, HashMap<u32, Vec<u8>>> = HashMap::new();
    for (idx, copies) in parts {
        for c in copies {
            if c.is_empty() {
                continue;
            }
            classes.entry(c.len()).or_default().insert(*idx, c.clone());
        }
    }
    let mut best: Option<(u32, Vec<u8>)> = None;
    for (len, group) in &classes {
        let mut run: u32 = 0;
        while group.contains_key(&run) {
            run += 1;
        }
        if run == 0 {
            continue;
        }
        // Allow one shorter tail (last packet) from another length class.
        let (run, buf) = if !group.contains_key(&run) {
            // find a tail copy at index run from another class
            let tail = parts
                .get(&run)
                .and_then(|copies| copies.iter().find(|c| c.len() < *len))
                .cloned();
            match tail {
                Some(t) => (run + 1, {
                    let mut b: Vec<u8> = Vec::with_capacity((run as usize) * len + t.len());
                    for i in 0..run {
                        b.extend_from_slice(&group[&i]);
                    }
                    b.extend_from_slice(&t);
                    b
                }),
                None => (run, {
                    let mut b: Vec<u8> = Vec::with_capacity(run as usize * len);
                    for i in 0..run {
                        b.extend_from_slice(&group[&i]);
                    }
                    b
                }),
            }
        } else {
            (
                run,
                (0..run)
                    .flat_map(|i| group[&i].iter().copied())
                    .collect::<Vec<u8>>(),
            )
        };
        let better = match &best {
            None => true,
            Some((brun, bbuf)) => run > *brun || (run == *brun && buf.len() > bbuf.len()),
        };
        if better {
            best = Some((run, buf));
        }
    }
    best
}

pub struct MediaManager {
    store: Arc<Store>,
    dir: String,
    sessions: Mutex<HashMap<u32, Session>>,
    /// Recently transmitted wire packets per sid, kept to answer 0x72
    /// binary-fetch requests from Open TAK listeners that lost a part.
    outbound: Mutex<HashMap<u32, (std::time::Instant, Vec<Vec<u8>>)>>,
    /// Per-sid throttle so a repeated fetch is answered at most every 3s.
    fetch_gate: Mutex<HashMap<u32, std::time::Instant>>,
    /// sids with a fetch answer still being transmitted: one answer at a time.
    fetch_active: Mutex<HashSet<u32>>,
    /// Sink for outgoing 0x72 fetch requests (set to the serial link after
    /// construction; Open TAK senders are pull-based — they send the
    /// announce plus a few packets and serve the rest only on fetch).
    fetch_sink: Mutex<Option<Box<dyn Fn(&[u8], &str) + Send + Sync>>>,
    /// (console URL, bearer token): completed clips are pushed to the local
    /// console's /platforms/meshcore/media/intake so its UI shows the full
    /// clip (the console cannot 0x72-fetch missing parts itself).
    console: Option<(String, String)>,
    /// Fired on every NEW completed clip (not duplicate re-completions),
    /// so the channel forwarder can forward complete clips only instead of
    /// re-flooding partial packet streams (mid-clip link loss = corruption
    /// at the far end otherwise). Set after construction (forwarder holds
    /// an Arc to this manager, so a plain Arc cycle is fine for a process
    /// that lives forever).
    complete_hooks:
        Mutex<Vec<Box<dyn Fn(&str, &str, u32, &[u8], &str) + Send + Sync>>>,
    /// Ring buffer of recently ingested raw packets (post salt-strip) for
    /// live debugging via GET /media/debug — no env or disk perms needed.
    ring: std::sync::Mutex<std::collections::VecDeque<(u32, u32, u8, usize, String, std::time::SystemTime)>>,
    /// True while a tunnel peer is configured (set by the tunnel backend).
    pub tunnel_ok: Arc<std::sync::atomic::AtomicBool>,
    /// True on the den that answers 0x72 fetches when both share one RF mesh.
    pub is_primary: std::sync::atomic::AtomicBool,
    parts_push_fails: std::sync::atomic::AtomicU32,
    /// sids this den originated (console/bridge sends): never RF-fetched,
    /// and re-flooded on the peer's mesh when they arrive by tunnel.
    den_origin: Mutex<std::collections::HashSet<u32>>,
    parts_queue: Mutex<Vec<PartsPush>>,
    /// Forwarder channel pair (in, out): a clip offered to the tunnel on the
    /// in-channel is also tagged with the out-channel, so the peer console
    /// shows it in both rooms without an RF re-flood.
    tunnel_pair: Mutex<Option<(String, String)>>,
    /// Tunnel rooms (peer room, local room): a clip the peer tunneled is
    /// filed in this den's own room whatever the peer calls it.
    tunnel_rooms: Mutex<Option<(String, String)>>,
}

impl MediaManager {
    pub fn new(store: Arc<Store>, dir: &str, console: Option<(String, String)>) -> Self {
        let _ = std::fs::create_dir_all(dir);
        MediaManager {
            store,
            dir: dir.to_string(),
            sessions: Mutex::new(HashMap::new()),
            outbound: Mutex::new(HashMap::new()),
            fetch_gate: Mutex::new(HashMap::new()),
            fetch_active: Mutex::new(HashSet::new()),
            fetch_sink: Mutex::new(None),
            console,
            complete_hooks: Mutex::new(Vec::new()),
            ring: std::sync::Mutex::new(std::collections::VecDeque::new()),
            tunnel_ok: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            is_primary: std::sync::atomic::AtomicBool::new(false),
            parts_push_fails: std::sync::atomic::AtomicU32::new(0),
            den_origin: Mutex::new(std::collections::HashSet::new()),
            parts_queue: Mutex::new(Vec::new()),
            tunnel_pair: Mutex::new(None),
            tunnel_rooms: Mutex::new(None),
        }
    }

    pub fn set_tunnel_pair(&self, pair: Option<(String, String)>) {
        *self.tunnel_pair.lock().unwrap() = pair;
    }

    /// The second channel a clip on `chan` should be shown in.
    pub fn set_tunnel_rooms(&self, rooms: Option<(String, String)>) {
        *self.tunnel_rooms.lock().unwrap() = rooms;
    }

    pub fn peer_chan(&self, chan: &str) -> Option<String> {
        if let Some(l) = self
            .tunnel_rooms
            .lock()
            .unwrap()
            .as_ref()
            .filter(|(p, _)| p == chan)
            .map(|(_, l)| l.clone())
        {
            return Some(l);
        }
        self.tunnel_pair
            .lock()
            .unwrap()
            .as_ref()
            .filter(|(i, _)| i == chan)
            .map(|(_, o)| o.clone())
    }

    /// True when `chan` is the PEER den's room on a shared mesh. A den takes
    /// no media from that channel over RF: the clip arrives whole via the
    /// tunnel and is filed in this den's own room instead.
    pub fn foreign_chan(&self, chan: &str) -> bool {
        self.tunnel_ok.load(std::sync::atomic::Ordering::Relaxed)
            && self
                .tunnel_pair
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|(_, o)| o == chan)
    }

    pub fn mark_den_origin(&self, sid: u32) {
        let mut set = self.den_origin.lock().unwrap();
        if set.len() > 4096 {
            set.clear();
        }
        set.insert(sid);
    }

    pub fn parts_push_result(&self, ok: bool) {
        use std::sync::atomic::Ordering;
        if ok {
            self.parts_push_fails.store(0, Ordering::Relaxed);
        } else {
            self.parts_push_fails.fetch_add(1, Ordering::Relaxed);
        }
        let fails = self.parts_push_fails.load(Ordering::Relaxed);
        if fails != 0 {
            eprintln!("bearden: tunnel parts push failed ({fails} in a row)");
        }
    }

    pub fn take_parts_pushes(&self) -> Vec<PartsPush> {
        std::mem::take(&mut *self.parts_queue.lock().unwrap())
    }

    /// Teach a session its announce metadata (from the peer den's tunnel
    /// parts push). Only fills blanks on a session that is not done yet.
    pub fn set_meta(&self, sid: u32, chan: &str, total: u32, mode: u32, kind: &str) {
        if mode > 40 || total > 600 {
            return;
        }
        let mut map = self.sessions.lock().unwrap();
        let entry = map.entry(sid).or_insert_with(|| new_session(chan));
        let s = &mut *entry;
        if s.done {
            return;
        }
        if kind == "photo" {
            s.kind = "photo".into();
        }
        if s.mode == 0 {
            s.mode = mode;
        }
        if s.total == 0 && total > 0 {
            s.total = total;
        }
        if s.chan.is_empty() {
            s.chan = chan.to_string();
        }
    }

    /// Store a complete clip received from the peer den over the tunnel, in
    /// this den's own room (`chan`). Never retransmitted and does not fire
    /// complete hooks: the clip is already on the far mesh.
    pub fn store_remote_clip(
        &self,
        sid_hex: &str,
        kind: &str,
        mode: u32,
        total: u32,
        buf: &[u8],
        chan: &str,
        announced: bool,
    ) {
        let fname = format!("{sid_hex}_{kind}.{}", mode_ext(mode));
        let path = std::path::Path::new(&self.dir).join(&fname);
        if let Err(e) = std::fs::write(&path, buf) {
            eprintln!("bearden: tunnel clip {sid_hex} write failed: {e}");
            return;
        }
        let size = buf.len() as i64;
        self.store
            .media_complete(sid_hex, kind, mode, total, &fname, size);
        self.store.log_event(
            "media",
            "mesh",
            &format!("received {kind} clip {sid_hex} ({size} bytes) via tunnel"),
        );
        eprintln!("bearden: tunnel clip {sid_hex} stored ({size} bytes)");
        self.push_console(sid_hex, kind, mode, total, &fname, buf, chan, "", announced);
        if let Ok(sid) = u32::from_str_radix(sid_hex, 16) {
            let mut map = self.sessions.lock().unwrap();
            if let Some(s) = map.get_mut(&sid) {
                s.done = true;
                s.stored_len = buf.len();
                s.stored_max = total.max(1);
            }
        }
    }

    /// Offer a completed clip to the peer den over the tunnel. Content-hash
    /// deduped per den. The payload names only the ORIGIN channel: the peer
    /// decides where the clip belongs (its own room) and never puts it on RF.
    pub fn tunnel_offer(
        &self,
        sid_hex: &str,
        kind: &str,
        mode: u32,
        total: u32,
        buf: &[u8],
        chan: &str,
    ) {
        use std::sync::atomic::Ordering;
        if !self.tunnel_ok.load(Ordering::Relaxed)
            || buf.is_empty()
            || buf.len() > MAX_CLIP_BYTES
        {
            return;
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        if !self.store.admit_forward_dedup(fnv1a(buf) | 4, now) {
            // Byte-identical to a clip the peer already holds: a resend of
            // the same photo never crosses the tunnel, so say so.
            self.store.log_event(
                "media",
                "tunnel",
                &format!("clip {sid_hex} not tunneled: identical bytes to an earlier clip"),
            );
            return;
        }
        let origin = u32::from_str_radix(sid_hex, 16)
            .ok()
            .filter(|sid| self.den_origin.lock().unwrap().contains(sid))
            .map(|_| "den")
            .unwrap_or("phone");
        let payload = serde_json::json!({
            "sid": sid_hex,
            "kind": kind,
            "mode": mode,
            "total": total,
            "chan": chan,
            "origin": origin,
            "dur": if kind == "photo" { 100 } else { clip_dur(mode, buf.len()) },
            "b64": b64_encode(buf),
        });
        self.store.tunnel_clip_enqueue(&payload.to_string());
        self.store.log_event(
            "media",
            "mesh",
            &format!("queued {kind} clip {sid_hex} for tunnel ({origin})"),
        );
    }

    /// Install a completion hook (see `complete_hooks`). Multiple hooks
    /// may be installed (forwarder, chat-media fanout).
    pub fn add_complete_hook(&self, hook: Box<dyn Fn(&str, &str, u32, &[u8], &str) + Send + Sync>) {
        self.complete_hooks.lock().unwrap().push(hook);
    }

    /// Install the sender used for outgoing 0x72 fetch requests.
    pub fn set_fetch_sink(&self, sink: Box<dyn Fn(&[u8], &str) + Send + Sync>) {
        *self.fetch_sink.lock().unwrap() = Some(sink);
    }

    /// Live debug dump: active sessions (per-index copy lengths) and the
    /// raw-packet ring, served from GET /media/debug.
    pub fn debug_dump(&self) -> serde_json::Value {
        use serde_json::json;
        let sessions = self
            .sessions
            .lock()
            .unwrap()
            .iter()
            .map(|(sid, s)| {
                let parts: Vec<serde_json::Value> = {
                    let mut idxs: Vec<&u32> = s.parts.keys().collect();
                    idxs.sort();
                    idxs.iter()
                        .map(|i| {
                            json!({
                                "idx": i,
                                "copies": s.parts[i].iter().map(|c| c.len()).collect::<Vec<_>>(),
                            })
                        })
                        .collect()
                };
                json!({
                    "sid": format!("{sid:08x}"),
                    "total": s.total, "mode": s.mode, "done": s.done,
                    "chan": s.chan, "parts": parts,
                })
            })
            .collect::<Vec<_>>();
        let ring = self
            .ring
            .lock()
            .unwrap()
            .iter()
            .map(|(sid, idx, magic, len, chan, t)| {
                json!({
                    "sid": format!("{sid:08x}"), "idx": idx,
                    "magic": format!("{magic:02x}"), "len": len, "chan": chan,
                    "t": t.duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
                })
            })
            .collect::<Vec<_>>();
        json!({ "sessions": sessions, "ring": ring })
    }

    pub fn dir(&self) -> &str {
        &self.dir
    }

    /// Cache transmitted packets so later 0x72 fetches can be answered.
    /// Store the canonical (unsalted) wire packet; resalt at answer time so
    /// mesh dedup never eats the retransmit.
    pub fn record_outbound(&self, sid: u32, packets: &[Vec<u8>]) {
        let mut ob = self.outbound.lock().unwrap();
        if ob.len() >= 64 {
            if let Some(oldest) = ob.iter().min_by_key(|(_, (t, _))| *t).map(|(k, _)| *k) {
                ob.remove(&oldest);
            }
        }
        ob.insert(sid, (std::time::Instant::now(), packets.to_vec()));
    }

    /// Add packets to an existing outbound cache entry (forwarder sends
    /// parts one at a time as they arrive).
    pub fn merge_outbound(&self, sid: u32, packets: Vec<Vec<u8>>) {
        let mut ob = self.outbound.lock().unwrap();
        let entry = ob
            .entry(sid)
            .or_insert_with(|| (std::time::Instant::now(), Vec::new()));
        for p in packets {
            if !entry.1.iter().any(|q| q[5] == p[5]) {
                entry.1.push(p);
            }
        }
        entry.0 = std::time::Instant::now();
    }

    /// Resolve a 0x72 fetch: [0x72][sid:4][flags][key6][count][indices...].
    /// Returns the cached packets to retransmit (empty when throttled or
    /// unknown sid). `None` indices = "send everything" (flag bit 0 clear).
    pub fn fetch_answer(&self, sid: u32, indices: Option<&[u8]>) -> Vec<Vec<u8>> {
        {
            let mut gate = self.fetch_gate.lock().unwrap();
            if gate
                .get(&sid)
                .map(|t| t.elapsed().as_secs() < 3)
                .unwrap_or(false)
            {
                return Vec::new();
            }
            gate.insert(sid, std::time::Instant::now());
        }
        if !self.fetch_active.lock().unwrap().insert(sid) {
            return Vec::new(); // an answer for this sid is still going out
        }
        let cached = self
            .outbound
            .lock()
            .unwrap()
            .get(&sid)
            .map(|(_, pkts)| pkts.clone());
        // The outbound cache lives in memory: a restart, or 64 newer clips,
        // drops a clip the store still holds on disk. Fall back to it.
        let from_store = cached.is_none();
        let held = match cached {
            Some(pkts) => Some(pkts),
            None => self.stored_packets(sid),
        };
        let mut answer: Vec<Vec<u8>> = match held {
            Some(pkts) => pkts
                .iter()
                .filter(|p| {
                    indices
                        .map(|ix| ix.contains(&p[5]))
                        .unwrap_or(true)
                })
                .cloned()
                .collect(),
            None => Vec::new(),
        };
        if from_store && !answer.is_empty() {
            self.store.log_event(
                "media",
                "mesh",
                &format!("fetch answer {sid:08x}: served from stored clip"),
            );
        }
        // A "send everything" fetch comes from a listener that already lost
        // the head of the flood; transmit tail-first so the parts it is
        // least likely to have go out before the next stall timeout.
        if indices.is_none() {
            answer.reverse();
        }
        if answer.is_empty() {
            self.fetch_active.lock().unwrap().remove(&sid);
        }
        answer
    }

    /// Called when a fetch answer thread finishes (or gives up).
    pub fn fetch_done(&self, sid: u32) {
        self.fetch_active.lock().unwrap().remove(&sid);
    }

    /// Background finalizer: the last clip of a batch gets no further packet
    /// to trigger sweep_idle inside ingest(), so sweep on a timer.
    pub fn start_sweeper(self: &std::sync::Arc<Self>) {
        let mgr = self.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(std::time::Duration::from_secs(2));
            for (sid, sess) in mgr.sweep_idle() {
                mgr.write_out(sid, sess);
            }
        });
    }

    /// One decoded 0x5643 channel-data payload from the firmware.
    /// `chan` is the mesh channel word the packet arrived on, remembered so
    /// later 0x72 fetch requests go back out the same channel.
    pub fn ingest(&self, payload: &[u8], chan: &str) {
        if std::env::var("BEARDEN_MEDIA_DEBUG").is_ok() {
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(std::path::Path::new(&self.dir).join("media_debug.log"))
            {
                use std::io::Write;
                let _ = writeln!(
                    f,
                    "{}",
                    payload.iter().map(|b| format!("{b:02x}")).collect::<String>()
                );
            }
        }
        if payload.len() < 6 {
            return;
        }
        let sid = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);
        let index = payload[5] as u32;
        let b0 = payload[0];
        let (part, left): (Vec<u8>, Option<u32>) = match b0 {
            0x56 => (payload[6..].to_vec(), None),
            0x57 | 0x58 => {
                if payload.len() < 7 {
                    return;
                }
                let n = payload.len() - 1;
                let left = if b0 == 0x58 {
                    Some((payload[n] & 0x3f) as u32)
                } else {
                    None
                };
                (payload[6..n].to_vec(), left)
            }
            _ => return, // 0x72 fetch requests: ignore
        };
        if sid == 0 || index > 599 || part.len() > 220 {
            return;
        }
        {
            let mut ring = self.ring.lock().unwrap();
            if ring.len() >= 4000 {
                ring.pop_front();
            }
            ring.push_back((sid, index, b0, part.len(), chan.to_string(), std::time::SystemTime::now()));
        }
        if self.foreign_chan(chan) {
            return; // the peer den's room: its copy comes via the tunnel
        }

        let finalize = {
            let mut map = self.sessions.lock().unwrap();
            let entry = map.entry(sid).or_insert_with(|| new_session(chan));
            if entry.done {
                // Late packets after a short finalize (ported from console
                // c091e15): accept them; reopen only when the assembled
                // clip would grow beyond what was already stored.
                entry.parts.entry(index).or_default().push(part.clone());
                if let Some(v) = entry.parts.get_mut(&index) {
                    let last = v.last().unwrap().clone();
                    if v[..v.len() - 1].contains(&last) {
                        v.pop();
                    }
                }
                entry.last_seen = std::time::Instant::now();
                let s = &mut *entry;
                let cur = assemble(&s.parts).map(|(_, b)| b.len()).unwrap_or(0);
                let max_idx = s.parts.keys().copied().max().unwrap_or(0);
                if cur > s.stored_len || max_idx >= s.stored_max {
                    s.done = false;
                    s.fetches = 0;
                    s.fetch_at = None;
                } else {
                    return;
                }
            }
            if entry.chan.is_empty() {
                entry.chan = chan.to_string();
            } else if entry.chan != chan && entry.chan2 != chan {
                entry.chan2 = chan.to_string();
            }
            entry.parts.entry(index).or_default().push(part);
            if entry.parts[&index].len() > 1 {
                let v = &mut entry.parts.get_mut(&index).unwrap();
                // dedup identical copies (echoes/retransmits)
                let last = v.last().unwrap().clone();
                if v[..v.len() - 1].contains(&last) {
                    v.pop();
                }
            }
            entry.last_seen = std::time::Instant::now();
            let s = &mut *entry;
            let run = assemble(&s.parts).map(|(n, _)| n).unwrap_or(0);
            let all = s.total > 0 && run >= s.total;
            let left_done = left == Some(0) && run > 0 && {
                if s.total == 0 {
                    s.total = run;
                }
                run >= s.total && s.total > 0
            };
            if all || left_done {
                entry.done = true;
                if let Some((n, b)) = assemble(&entry.parts) {
                    entry.stored_len = b.len();
                    entry.stored_max = n;
                }
                Some(entry.clone())
            } else {
                None
            }
        };

        let mut finals = Vec::new();
        if let Some(sess) = finalize {
            finals.push((sid, sess));
        }
        finals.extend(self.sweep_idle());
        // Sessions stay in the map (marked done) so late packets can reopen
        // them; sweep_idle prunes done sessions after DONE_EXPIRY_SECS.
        for (sid, sess) in finals {
            self.write_out(sid, sess);
        }
    }

    /// Finalize or fetch for idle sessions. Open TAK senders are PULL-BASED:
    /// they emit the announce plus only the first few packets and serve the
    /// rest only when a receiver sends a 0x72 fetch. So:
    ///  - total known (from a VE3/VM1/VI1 announce): finalize ONLY when every
    ///    index 0..total is present; otherwise send a 0x72 fetch (at most 24,
    ///    spaced >= 130s: two bridges fetch the same clip, combined stays under senders' 1/min answer limit)
    ///  - total unknown: fall back to the old contiguous-run heuristic, but
    ///    never finalize a session that carries parts above the run.
    fn sweep_idle(&self) -> Vec<(u32, Session)> {
        // Senders rate-limit fetch answers to ~1/minute (Open TAK desktop:
        // "answering it at most once a minute"), so asking faster is wasted
        // airtime and burns their rate limit. 65s spacing, 10 rounds (~11 min
        // of retry window for marginal RF links).
        const FETCH_IDLE_SECS: u64 = 130;
        const MAX_FETCHES: u32 = 24;
        const MAX_FETCH_INDICES: usize = 48;
        let mut out = Vec::new();
        let mut fetches: Vec<(u32, Vec<u8>, String)> = Vec::new();
        let mut map = self.sessions.lock().unwrap();
        // Prune done sessions that stayed quiet long after their last reopen.
        let expired: Vec<u32> = map
            .iter()
            .filter(|(_, s)| {
                s.done && s.last_seen.elapsed().as_secs() > DONE_EXPIRY_SECS
            })
            .map(|(sid, _)| *sid)
            .collect();
        for sid in &expired {
            map.remove(sid);
        }
        let idle: Vec<u32> = map
            .iter()
            .filter(|(_, s)| {
                !s.done && s.last_seen.elapsed().as_secs() >= IDLE_COMPLETE_SECS
            })
            .map(|(sid, _)| *sid)
            .collect();
        let twins = junk_twins(&map);
        let mut pushes: Vec<PartsPush> = Vec::new();
        for sid in idle {
            let Some(s) = map.get_mut(&sid) else {
                continue;
            };
            // Our own transmitted clip echoed back (announce and/or packets
            // repeated by a repeater node): we already hold every packet in
            // the outbound cache, so 0x72-fetching "missing" parts would just
            // spam the air with requests only we can answer. Mark done and
            // let the expiry prune reap it.
            if self.outbound.lock().unwrap().contains_key(&sid) {
                s.done = true;
                continue;
            }
            // Twin rule: Open TAK phones emit a tiny junk "companion" session
            // next to each real clip. Computed from a snapshot of the map so
            // the borrow on `s` stays valid.
            if twins.contains(&sid) {
                s.done = true;
                s.stored_max = s.total.max(1);
                self.store.log_event(
                    "media",
                    "mesh",
                    &format!("dropping junk twin session {sid:08x}"),
                );
                continue;
            }
            let run = assemble(&s.parts).map(|(n, _)| n).unwrap_or(0);
            // Already stored complete with at least this many packets
            // (e.g. by a tunnel push): nothing to fetch.
            if self
                .store
                .media_complete_size(&format!("{sid:08x}"))
                .map(|sz| run as i64 * CHUNK as i64 <= sz)
                .unwrap_or(false)
            {
                s.done = true;
                continue;
            }
            // Who asks for missing parts? The PRIMARY den sends 0x72 fetches
            // over RF; the other den pushes the parts it holds to the primary
            // over the tunnel instead of fetching in lockstep.
            let idle_secs = s.last_seen.elapsed().as_secs();
            let by_peer = self.tunnel_ok.load(std::sync::atomic::Ordering::Relaxed)
                && !self.is_primary.load(std::sync::atomic::Ordering::Relaxed)
                && !self.den_origin.lock().unwrap().contains(&sid)
                && self.parts_push_fails.load(std::sync::atomic::Ordering::Relaxed)
                    < MAX_PARTS_PUSH_FAILS;
            let rf_ok = !by_peer;
            let can_push = by_peer
                && s.fetches < MAX_PARTS_PUSHES
                && s.parts.len() > s.pushed_parts;
            let push_ok = can_push;
            if s.total > 0 {
                if run >= s.total {
                    s.done = true;
                    if let Some((n, b)) = assemble(&s.parts) {
                        s.stored_len = b.len();
                        s.stored_max = n;
                    }
                    out.push((sid, s.clone()));
                    continue;
                }
                // Incomplete but the announce told us the total: fetch the
                // missing packets from the sender instead of finalizing short.
                let missing: Vec<u8> = (0..s.total)
                    .filter(|i| !s.parts.contains_key(i))
                    .map(|i| i as u8)
                    .take(MAX_FETCH_INDICES)
                    .collect();
                // missing below: a non-primary den asks the primary for them
                // over the tunnel (parts push), or falls back to RF when its
                // push budget is spent or nothing new is held.
                if by_peer && !can_push {
                    if s.fetches >= MAX_PARTS_PUSHES && idle_secs > 600 {
                        s.done = true;
                        self.store.log_event(
                            "media",
                            "tunnel",
                            &format!("gave up pushing {sid:08x} to peer (run {run} of {})", s.total),
                        );
                    }
                    continue;
                }
                if !missing.is_empty()
                    && s.fetches < MAX_FETCHES
                    && gap_due(s, push_ok)
                    && (can_push || rf_ok)
                {
                    s.fetch_at = Some(std::time::Instant::now());
                    s.push_at = s.fetch_at;
                    s.fetches += 1;
                    if can_push {
                        s.pushed_parts = s.parts.len();
                        pushes.push(build_push(sid, s));
                    } else {
                        fetches.push((sid, fetch_wire(sid, &missing), s.chan.clone()));
                    }
                }
                // Gave up: keep the session marked done (late parts can still
                // reopen it); the expiry prune reaps it.
                if s.fetches >= MAX_FETCHES && s.last_seen.elapsed().as_secs() > 300 {
                    s.done = true;
                }
                continue;
            }
            // No announce ever seen: the total is unknown, but the sender
            // is pull-based, so any gap below the highest observed index is
            // likely recoverable via a salted missing-only 0x72 fetch.
            // Finalize when the observed window is contiguous, or after a
            // long stall (best contiguous run, reopen still possible).
            let max_idx = s.parts.keys().copied().max().unwrap_or(0);
            let missing: Vec<u8> = (0..=max_idx)
                .filter(|i| !s.parts.contains_key(i))
                .map(|i| i as u8)
                .take(MAX_FETCH_INDICES)
                .collect();
            if by_peer && !can_push {
                continue;
            }
            if !missing.is_empty()
                && s.fetches < MAX_FETCHES
                && gap_due(s, push_ok)
                && (can_push || rf_ok)
            {
                s.fetch_at = Some(std::time::Instant::now());
                s.push_at = s.fetch_at;
                s.fetches += 1;
                if can_push {
                    s.pushed_parts = s.parts.len();
                    pushes.push(build_push(sid, s));
                } else {
                    fetches.push((sid, fetch_wire(sid, &missing), s.chan.clone()));
                }
            }
            if !missing.is_empty() {
            // Budget spent with gaps still below the highest observed
            // index: the clip is INCOMPLETE and assembling it would
            // produce a garbled partial (055a8ed9 class: finalized a
            // 0-8 run while idx 17 existed). Drop it — late parts can
            // still reopen the session while it survives in the map.
            if s.fetches >= MAX_FETCHES {
                s.done = true;
                s.stored_max = max_idx + 1;
                self.store.log_event(
                    "media",
                    "mesh",
                    &format!(
                        "dropping incomplete clip {sid:08x} (run {} of {}+ observed, fetch budget spent)",
                        run, max_idx + 1
                    ),
                );
                eprintln!(
                    "bearden: media {sid:08x} incomplete (run {run}, max idx {max_idx}) — dropped, not forwarded"
                );
            }
            continue;
            }
            // Contiguous observed window: finalize the full run.
            s.total = if run > 0 {
                run
            } else {
                max_idx + 1
            };
            s.done = true;
            if let Some((n, b)) = assemble(&s.parts) {
                s.stored_len = b.len();
                s.stored_max = n;
            } else {
                s.stored_max = max_idx + 1;
            }
            out.push((sid, s.clone()));
        }
        drop(map);
        if !pushes.is_empty() {
            for p in &pushes {
                self.store.log_event(
                    "media",
                    "tunnel",
                    &format!("parts push {:08x} ({} parts)", p.sid, p.parts.len()),
                );
            }
            self.parts_queue.lock().unwrap().extend(pushes);
        }
        for (sid, wire, chan) in fetches {
            eprintln!("bearden: media fetch request {sid:08x}");
            self.store
                .log_event("media", "mesh", &format!("fetch request {sid:08x}"));
            let sink = self.fetch_sink.lock().unwrap();
            if let Some(f) = sink.as_ref() {
                if !chan.is_empty() && chan != "?" {
                    f(&wire, &chan);
                }
            }
        }
        out
    }

    fn write_out(&self, sid: u32, sess: Session) {
        let sid_hex = format!("{sid:08x}");
        let Some((run, buf)) = assemble(&sess.parts) else {
            eprintln!("bearden: media {sid_hex} finalize with no parts?");
            return;
        };
        let total = if sess.total > 0 { sess.total } else { run };
        let mode = if sess.mode == 0 { guess_mode(&buf) } else { sess.mode };
        let kind = if mode == 40 { "photo" } else { &sess.kind };
        // A late duplicate session for the same sid can finalize a short
        // stub (retry subset) AFTER the full clip was already stored — never
        // let a smaller re-completion clobber the larger stored clip.
        if let Some(existing) = self.store.media_complete_size(&sid_hex) {
            if existing >= buf.len() as i64 {
                self.store.log_event(
                    "media",
                    "mesh",
                    &format!(
                        "ignoring duplicate completion {sid_hex} ({} bytes; already stored {})",
                        buf.len(),
                        existing
                    ),
                );
                return;
            }
        }
        let fname = format!("{sid_hex}_{kind}.{}", mode_ext(mode));
        let path = std::path::Path::new(&self.dir).join(&fname);
        match std::fs::write(&path, &buf) {
            Ok(()) => {
                let size = buf.len() as i64;
                self.store.media_complete(&sid_hex, kind, mode, total, &fname, size);
                self.store.log_event(
                    "media",
                    "mesh",
                    &format!("received {kind} clip {sid_hex} ({size} bytes)"),
                );
                eprintln!("bearden: media session {sid_hex} complete ({size} bytes)");
                self.push_console(&sid_hex, kind, mode, total, &fname, &buf, &sess.chan, "", sess.total > 0);
                self.tunnel_offer(&sid_hex, kind, mode, total, &buf, &sess.chan);
                for hook in self.complete_hooks.lock().unwrap().iter() {
                    hook(&sid_hex, kind, mode, &buf, &sess.chan);
                }
            }
            Err(e) => {
                self.store.media_error(&sid_hex);
                eprintln!("bearden: media {sid_hex} write failed: {e}");
            }
        }
    }

    /// Fire-and-forget push of a completed clip to the local console.
    fn push_console(
        &self,
        sid_hex: &str,
        kind: &str,
        mode: u32,
        total: u32,
        fname: &str,
        buf: &[u8],
        chan: &str,
        chan2: &str,
        announced: bool,
    ) {
        let Some((base, token)) = self.console.clone() else {
            return;
        };
        let mut body = serde_json::json!({
            "sid": sid_hex,
            "kind": kind,
            "mode": mode,
            "total": total,
            "filename": fname,
            "chan": chan,
            "b64": b64_encode(buf),
            "env": announced,
        });
        if !chan2.is_empty() {
            body["chan2"] = serde_json::json!(chan2);
        }
        let url = format!("{base}/platforms/meshcore/media/intake");
        std::thread::spawn(move || {
            let client = match reqwest::blocking::Client::builder()
                .timeout(std::time::Duration::from_secs(15))
                .build()
            {
                Ok(c) => c,
                Err(_) => return,
            };
            match client
                .post(&url)
                .bearer_auth(&token)
                .json(&body)
                .send()
            {
                Ok(r) if r.status().is_success() => {}
                Ok(r) => eprintln!("bearden: console media push {url} -> {}", r.status()),
                Err(e) => eprintln!("bearden: console media push {url} failed: {e}"),
            }
        });
    }

    /// Split a clip into wire packets. Returns (sid, packets) where each
    /// packet is a full 0x56/0x58 channel-data payload, ready to base64.
    pub fn chunk_outbound(data: &[u8], _mode: u32) -> Option<(u32, Vec<Vec<u8>>)> {
        if data.is_empty() || data.len() > MAX_CLIP_BYTES {
            return None;
        }
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .subsec_nanos() as u64;
        let mut sid = nanos.wrapping_mul(2654435761) ^ std::process::id() as u64;
        sid = (sid >> 13) ^ (SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0));
        let sid = (sid as u32) & 0x7fff_ffff | 1;
        Some((sid, Self::chunk_with_sid(sid, data)))
    }

    pub(crate) fn chunk_with_sid(sid: u32, data: &[u8]) -> Vec<Vec<u8>> {
        let mut packets = Vec::new();
        let chunks: Vec<&[u8]> = data.chunks(CHUNK).collect();
        for (i, c) in chunks.iter().enumerate() {
            let mut p = Vec::with_capacity(8 + c.len());
            // All data packets are salted 0x57: the trailing salt byte makes
            // each transmission unique (MeshCore drops byte-identical floods)
            // while receivers ignore it. NEVER send the 0x58 "left==0"
            // terminator in a normal clip: Open TAK treats it as "session
            // complete" and will try to decode immediately, mid-gap, when a
            // middle packet was lost — that was the "could not be decoded"
            // bug. Completeness comes from the announce total (+ 0x72 fetch
            // for gaps). 0x58 stays reserved for fetch answers.
            p.push(0x57);
            p.extend_from_slice(&sid.to_be_bytes());
            p.push(i as u8);
            p.extend_from_slice(c);
            p.push(salt_byte());
            packets.push(p);
        }
        packets
    }

    /// The wire packets of a COMPLETE clip in the store, or None.
    fn stored_packets(&self, sid: u32) -> Option<Vec<Vec<u8>>> {
        let fname: String = self.store.media_filename(&format!("{sid:08x}"))?;
        let path = std::path::Path::new(&self.dir).join(&fname);
        let data = std::fs::read(&path).ok()?;
        if data.is_empty() || data.len() > MAX_CLIP_BYTES {
            return None;
        }
        Some(Self::chunk_with_sid(sid, &data))
    }

    /// Hold a clip received from the tunnel for 0x72 fetch only: packets are
    /// cached under the ORIGIN sid and never transmitted. A phone on this
    /// mesh gets a part only when it asks for that sid.
    pub fn serve_for_fetch(&self, sid: u32, data: &[u8]) {
        if data.is_empty() || data.len() > MAX_CLIP_BYTES {
            return;
        }
        self.record_outbound(sid, &Self::chunk_with_sid(sid, data));
    }

    /// Parse a VE3:/VM1:/VI1: announce (`VE3:{sid b36}:{mode b36}:{total b36}:
    /// {dur b36}`) and teach the session its mode/total. Tolerates mesh-hop
    /// name prefixes ("Bear Den2: VE3:...") — jade-on-mesh's own parser does
    /// not, so we cannot rely on anyone else having parsed it.
    pub fn register_envelope(&self, text: &str, chan: &str) {
        let Some(at) = ["VE3:", "VM1:", "VI1:"]
            .iter()
            .find_map(|v| text.find(v))
        else {
            return;
        };
        if self.foreign_chan(chan) {
            return; // the peer den's room
        }
        let verb = &text[at..at + 3];
        let fields: Vec<&str> = text[at..]
            .split_whitespace()
            .next()
            .unwrap_or("")
            .split(':')
            .collect();
        // ["VE3", sid, mode, total, dur]
        if fields.len() != 5 {
            return;
        }
        let b36 = |s: &str| -> Option<u32> {
            if s.is_empty() || s.len() > 7 {
                return None;
            }
            u32::from_str_radix(s, 36).ok()
        };
        let (Some(sid), Some(mode), Some(total)) = (b36(fields[1]), b36(fields[2]), b36(fields[3]))
        else {
            return;
        };
        if mode > 40 || total == 0 || total > 600 {
            return;
        }
        let mut map = self.sessions.lock().unwrap();
        let entry = map.entry(sid).or_insert_with(|| new_session(chan));
        let s = &mut *entry;
        if !s.done && verb == "VI1" {
            s.kind = "photo".into();
        }
        if !s.done && s.mode == 0 {
            s.mode = mode;
        }
        if !s.done && s.total == 0 {
            s.total = total;
        }
        if !s.done && s.chan.is_empty() {
            s.chan = chan.to_string();
        }
    }
}

/// Fresh random-ish byte for salting retransmissions (VoxSaltCounter-style).
pub fn salt_byte() -> u8 {
    use std::sync::atomic::{AtomicU8, Ordering};
    static CTR: AtomicU8 = AtomicU8::new(0);
    let n = CTR.fetch_add(37, Ordering::Relaxed).wrapping_mul(197);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos() as u8;
    n ^ nanos ^ (std::process::id() as u8)
}

/// Six fresh bytes for a 0x72 fetch request's key field, so every retry is
/// byte-unique and survives the mesh seen-table's duplicate drop.
fn fetch_nonce() -> [u8; 6] {
    [salt_byte(), salt_byte(), salt_byte(), salt_byte(), salt_byte(), salt_byte()]
}

/// Refresh the salt of a wire packet so a retransmit differs byte-wise from
/// the original while parsing to the identical (sid, index, part).
pub fn resalt(pkt: &[u8]) -> Vec<u8> {
    let mut p = pkt.to_vec();
    match p.first().copied() {
        Some(0x56) => {
            p[0] = 0x57;
            p.push(salt_byte());
        }
        Some(0x57) => {
            if let Some(last) = p.last_mut() {
                *last = salt_byte();
            }
        }
        Some(0x58) => {
            if let Some(last) = p.last_mut() {
                *last = (salt_byte() & 0x3f) << 6 | (*last & 0x3f);
            }
        }
        _ => {}
    }
    p
}

fn mode_ext(mode: u32) -> &'static str {
    match mode {
        40 => "av1",
        32 => "mimi",
        _ => "c2",
    }
}

/// Without an announce we don't know the codec; AV1 photos start with a
/// OBIF/ISOBMFF-style box header (size then 'ftyp'/'moov'/...) or a bare
/// av1C config box.
pub(crate) fn guess_mode(buf: &[u8]) -> u32 {
    if buf.len() > 12 && (&buf[4..8] == b"ftyp" || buf[8..].starts_with(b"av1C")) {
        return 40;
    }
    // Open TAK wire photos: v1 = [1][AV1 OBUs], v2 = [2][thumb_len][thumb
    // OBUs][photo OBUs]. Sequence header (0x0a) or temporal delimiter (0x12).
    if buf.len() > 3 {
        if buf[0] == 1 && matches!(buf[1], 0x0a | 0x12) {
            return 40;
        }
        if buf[0] == 2 {
            let thumb_len = buf[1] as usize;
            if 2 + thumb_len < buf.len() && matches!(buf[2 + thumb_len], 0x0a | 0x12) {
                return 40;
            }
        }
    }
    // Open TAK wire id 1 = codec2 1200 (6-byte frames), the mode every
    // console sender uses. Id 4 is 1400, NOT 1200.
    1
}

const B64A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn b64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for c in data.chunks(3) {
        let b = [c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(B64A[(n >> 18) as usize & 63] as char);
        out.push(B64A[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 { B64A[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if c.len() > 2 { B64A[n as usize & 63] as char } else { '=' });
    }
    out
}

/// Cheap FNV-1a hash for duplicate-clip detection.
pub fn fnv1a(data: &[u8]) -> u64 {
    data.iter().fold(0xcbf29ce484222325u64, |h, b| (h ^ *b as u64).wrapping_mul(0x100000001b3))
}

pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    let mut buf: u32 = 0;
    let mut bits = 0;
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' | b'\n' | b'\r' | b' ' => continue,
            _ => return None,
        };
        buf = (buf << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn b64_roundtrip() {
        for n in 0..200 {
            let data: Vec<u8> = (0..n).map(|i| (i * 37 + 11) as u8).collect();
            assert_eq!(b64_decode(&b64_encode(&data)).unwrap(), data);
        }
    }

    #[test]
    fn guess_mode_detects_opentak_wire_photos() {
        let mut v2 = vec![2u8, 3, 0x12, 0x00, 0x0a, 0x12, 0x00, 0x33, 0x44];
        assert_eq!(guess_mode(&v2), 40);
        assert_eq!(guess_mode(&[1, 0x0a, 0x12, 0x00, 0x33]), 40);
        v2[0] = 0x56;
        assert_eq!(guess_mode(&v2), 1);
        assert_eq!(guess_mode(&[1]), 1);
    }

    #[test]
    fn chunk_reassemble_roundtrip() {
        let mgr = MediaManager::new(
            Arc::new(Store::open(std::path::Path::new(":memory:")).unwrap()),
            "/tmp/bearden-media-test",
            None,
        );
        let data: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
        let (sid, packets) = MediaManager::chunk_outbound(&data, 4).unwrap();
        // Announce teaches the session its total (senders emit VE3 + packets;
        // completeness comes from the total, not a terminator).
        let total = packets.len() as u32;
        let mut b36 = String::new();
        let mut v = sid;
        loop {
            b36.insert(0, std::char::from_digit(v % 36, 36).unwrap());
            v /= 36;
            if v == 0 {
                break;
            }
        }
        mgr.register_envelope(&format!("VE3:{b36}:1:{}:0", match total { 0..=9 => (b"0"[0] + total as u8) as char, _ => (b"a"[0] + (total - 10) as u8) as char }), "bears");
        // feed packets through a different manager (the receiving peer)
        for p in &packets {
            mgr.ingest(p, "bears");
        }
        let sess = mgr.sessions.lock().unwrap();
        assert!(
            sess.iter().all(|(_, s)| s.done),
            "session should finalize (kept done for reopen, not removed)"
        );
        drop(sess);
        let sid_hex = format!("{sid:08x}");
        let path = std::path::Path::new("/tmp/bearden-media-test").join(format!("{sid_hex}_voice.c2"));
        assert_eq!(std::fs::read(&path).unwrap(), data);
    }

    #[test]
    fn assemble_picks_consistent_length_class() {
        // Same stream packetized twice: 92B initial burst + 156B fetch answers.
        let stream: Vec<u8> = (0..600u32).map(|i| (i % 251) as u8).collect();
        let mut parts: HashMap<u32, Vec<Vec<u8>>> = HashMap::new();
        for (i, chunk) in stream.chunks(92).enumerate() {
            parts.entry(i as u32).or_default().push(chunk.to_vec());
        }
        for (i, chunk) in stream.chunks(156).enumerate() {
            parts.entry(i as u32).or_default().push(chunk.to_vec());
        }
        let (run, buf) = assemble(&parts).unwrap();
        // 92-class run is 6 full packets + a 48B tail (index 6, its own
        // shorter class) recovered by the tail extension: 6*92+48 = 600.
        assert_eq!(run, 7);
        assert_eq!(buf, stream);
    }

    #[test]
    fn assemble_allows_short_tail_from_other_class() {
        // 156-class covers indices 0..3; a shorter final packet at index 4
        // only exists in the 92-class — tail extension should recover it.
        let stream: Vec<u8> = (0..500u32).map(|i| (i % 251) as u8).collect();
        let mut parts: HashMap<u32, Vec<Vec<u8>>> = HashMap::new();
        for (i, chunk) in stream.chunks(156).enumerate() {
            parts.entry(i as u32).or_default().push(chunk.to_vec());
        }
        // Simulate truncated 92-class: only last chunk present (92-class
        // chunk 4 covers bytes 368..460, shorter than 156).
        let tail: Vec<u8> = stream[368..460].to_vec();
        parts.entry(4).or_default().push(tail.clone());
        let (run, buf) = assemble(&parts).unwrap();
        // 156-class run is 3 (indices 0..2 full? ceil(500/156)=4 -> indices
        // 0,1,2 are 156B, index 3 is 32B). Tail candidate at run=3 is the
        // 32B leftover in the same class, so run=4 either way.
        assert!(run >= 3);
        // With same-class short tail the full stream is recovered.
        let expect: Vec<u8> = stream.clone();
        assert_eq!(buf, expect);
    }
    #[test]
    fn resalt_changes_only_the_trailing_byte() {
        let mut p: Vec<u8> = vec![0x57, 1, 2, 3, 4, 5, 0x00];
        p.push(0x00);
        for _ in 0..40 {
            let r = resalt(&p);
            assert_eq!(&r[..r.len() - 1], &p[..p.len() - 1]);
            if r.last() != Some(&0x00) {
                return;
            }
        }
        panic!("salt byte never changed");
    }

    #[test]
    fn resalt_58_keeps_low_six_bits() {
        let p: Vec<u8> = vec![0x58, 1, 2, 3, 0x05];
        for _ in 0..20 {
            let r = resalt(&p);
            assert_eq!(r.last().copied().unwrap_or(0) & 0x3f, 5);
        }
    }
}

// ---- chat-bridge media helpers (voice <-> XMPP/Matrix) ----

/// Open TAK wire id -> ffmpeg codec2raw mode name (for decoding clips).
pub fn c2_mode_name(mode: u32) -> Option<&'static str> {
    match mode {
        0 => Some("700C"),
        1 => Some("1200"),
        2 => Some("2400"),
        3 => Some("1300"),
        4 => Some("1400"),
        5 => Some("1600"),
        6 => Some("3200"),
        _ => None,
    }
}

/// Decode a raw codec2 clip to a self-contained WAV (what chat clients
/// play natively). Runs ffmpeg on stdio; returns None on any failure so
/// callers can fall back to a text notice.
pub fn decode_c2_wav(buf: &[u8], mode: u32) -> Option<Vec<u8>> {
    let name = c2_mode_name(mode)?;
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut child = Command::new("ffmpeg")
        .arg("-hide_banner").arg("-loglevel").arg("error")
        .arg("-f").arg("codec2raw")
        .arg("-mode").arg(name)
        .arg("-i").arg("pipe:0")
        .arg("-f").arg("wav")
        .arg("pipe:1")
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null())
        .spawn().ok()?;
    child.stdin.as_mut()?.write_all(buf).ok()?;
    let out = child.wait_with_output().ok()?;
    if !out.status.success() || out.stdout.is_empty() {
        return None;
    }
    Some(out.stdout)
}

/// Transcode arbitrary audio (ogg/opus/m4a/wav/...) from a chat message to
/// raw codec2-1200 for the mesh. Capped at MAX_VOICE_SECS; longer input is
/// truncated, not rejected (senders get the first 20s over RF).
pub const MAX_VOICE_SECS: f64 = 20.0;

pub fn transcode_to_c2(input: &[u8]) -> Option<Vec<u8>> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut child = Command::new("ffmpeg")
        .arg("-hide_banner").arg("-loglevel").arg("error")
        .arg("-i").arg("pipe:0")
        .arg("-t").arg(format!("{MAX_VOICE_SECS}"))
        .arg("-ar").arg("8000").arg("-ac").arg("1")
        .arg("-c:a").arg("libcodec2").arg("-b:a").arg("1200")
        .arg("-f").arg("codec2raw")
        .arg("pipe:1")
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null())
        .spawn().ok()?;
    child.stdin.as_mut()?.write_all(input).ok()?;
    let out = child.wait_with_output().ok()?;
    if !out.status.success() || out.stdout.is_empty() {
        return None;
    }
    Some(out.stdout)
}

/// Base36 encoder (Open TAK announce fields are base36, not hex).
pub fn b36(v: u32) -> String {
    let mut s = String::new();
    let mut v = v;
    if v == 0 { return "0".into(); }
    while v > 0 {
        s.insert(0, char::from_digit(v % 36, 36).unwrap());
        v /= 36;
    }
    s
}

/// Announce duration field: seconds of audio for voice modes, aspect x100
/// (default square) for photos.
pub fn clip_dur(mode: u32, len: usize) -> u32 {
    let bitrate = match mode {
        1 => 1200,
        2 => 2400,
        3 => 1300,
        4 => 1400,
        5 => 1600,
        6 => 3200,
        _ => 700,
    };
    if mode == 40 {
        100
    } else {
        (len as u64 * 8 / bitrate as u64).max(1) as u32
    }
}

pub fn announce_for(mode: u32, sid: u32, n: usize, dur_or_aspect: u32) -> String {
    let verb = match mode { 40 => "VI1", 32 => "VM1", _ => "VE3" };
    format!("{}:{}:{}:{}:{}", verb, b36(sid), b36(mode), b36(n as u32), b36(dur_or_aspect))
}

/// Flood a finished clip over radio2: announce -> settle -> packet 0 ->
/// paced two salted passes. Shared by the admin API (/media/send), the
/// chat backends (voice in from XMPP/Matrix), and the forwarder drain.
/// Returns (sid, packet count, eta seconds); the flood itself runs in the
/// calling task — callers usually spawn it.
pub async fn flood_clip(
    serial: Arc<crate::serial::SerialLink>,
    store: Arc<Store>,
    data: &[u8],
    mode: u32,
    chan: &str,
    aspect: u32,
) -> Option<(u32, usize, u64)> {
    let (sid, packets) = MediaManager::chunk_outbound(data, mode)?;
    flood_prepared(serial, store, sid, &packets, data.len(), mode, chan, aspect).await
}

/// Same flood, but with caller-prepared packets (the sid was already fed to
/// record_outbound/register_envelope - chunking again would mint a new sid).
pub async fn flood_prepared(
    serial: Arc<crate::serial::SerialLink>,
    store: Arc<Store>,
    sid: u32,
    packets: &[Vec<u8>],
    data_len: usize,
    mode: u32,
    chan: &str,
    aspect: u32,
) -> Option<(u32, usize, u64)> {
    let n = packets.len();
    let eta = n as u64 * send_pace_ms() / 1000;
    let bitrate = match mode {
        1 => 1200, 2 => 2400, 3 => 1300, 4 => 1400, 5 => 1600, 6 => 3200, _ => 700,
    };
    let dur = if mode == 40 { aspect.clamp(1, 600) } else { (data_len as u64 * 8 / bitrate).max(1) as u32 };
    let announce = announce_for(mode, sid, n, dur);
    let sid_hex = format!("{sid:08x}");
    store.log_event("media_out", "mesh", &format!("clip {sid_hex} ({n} packets) flooding on {chan}"));
    if let Err(e) = serial.send_text(&announce, chan) {
        store.log_event("media_out", "mesh", &format!("announce failed: {e}"));
    } else {
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }
    for pass in 0..2 {
        if let Err(e) = serial.send_media(&resalt(&packets[0]), chan) {
            store.log_event("media_out", "mesh", &format!("packet 0 pre-send failed: {e}"));
            return Some((sid, n, eta));
        }
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        for (i, p) in packets.iter().enumerate() {
            let wire = resalt(p);
            if let Err(e) = serial.send_media(&wire, chan) {
                store.log_event("media_out", "mesh", &format!("packet {i} pass {pass} failed: {e}"));
                return Some((sid, n, eta));
            }
            tokio::time::sleep(std::time::Duration::from_millis(send_pace_ms())).await;
        }
        if pass == 0 {
            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        }
    }
    store.log_event("media_out", "mesh", &format!("clip {sid_hex} fully handed to radio"));
    Some((sid, n, eta))
}

/// True when a gap request is due: tunnel parts pushes every PARTS_PUSH_SECS,
/// RF 0x72 fetches at the slower sender-friendly spacing.
fn gap_due(s: &Session, push_ok: bool) -> bool {
    if push_ok {
        s.push_at
            .map(|t| t.elapsed().as_secs())
            .unwrap_or(u64::MAX)
            >= PARTS_PUSH_SECS
    } else {
        s.fetch_at
            .map(|t| t.elapsed().as_secs())
            .unwrap_or_else(|| s.last_seen.elapsed().as_secs())
            >= 130
    }
}

fn fetch_wire(sid: u32, missing: &[u8]) -> Vec<u8> {
    // Open TAK wire spec (voice_wire.dart): flags 0x01 = missing-only index
    // list, 0x02 = SaltOk (answers may be salted 0x57). The mesh seen-table
    // drops byte-identical retransmits, so each retry must be unique: the
    // 6-byte key field carries a fresh nonce per request.
    let mut wire = Vec::with_capacity(13 + missing.len());
    wire.push(0x72);
    wire.extend_from_slice(&sid.to_be_bytes());
    wire.push(0x01 | 0x02);
    wire.extend_from_slice(&fetch_nonce());
    wire.push(missing.len() as u8);
    wire.extend_from_slice(missing);
    wire
}

/// The parts this den holds for a session, queued for the peer den.
fn build_push(sid: u32, s: &Session) -> PartsPush {
    let mut idxs: Vec<u32> = s.parts.keys().copied().filter(|i| *i < 256).collect();
    idxs.sort();
    let parts = idxs
        .into_iter()
        .filter_map(|i| {
            s.parts
                .get(&i)
                .and_then(|c| c.first())
                .map(|c| (i as u8, b64_encode(c)))
        })
        .collect();
    PartsPush {
        sid,
        chan: s.chan.clone(),
        total: s.total,
        mode: s.mode,
        kind: if s.mode == 40 { "photo".into() } else { s.kind.clone() },
        parts,
    }
}

/// Sids that look like Open TAK's junk companion session: tiny, and started
/// close to a much larger session on the same channel.
fn junk_twins(map: &HashMap<u32, Session>) -> std::collections::HashSet<u32> {
    let extent = |s: &Session| {
        let max_idx = s.parts.keys().copied().max().unwrap_or(0);
        s.total.max(max_idx + 1) as usize
    };
    let large: Vec<(u32, &Session)> = map
        .iter()
        .filter(|(_, s)| !s.done && extent(s) >= TWIN_MIN_LARGE)
        .map(|(sid, s)| (*sid, s))
        .collect();
    map.iter()
        .filter(|(_, s)| {
            if s.done {
                return false;
            }
            let e = extent(s);
            e <= TWIN_MAX_SMALL
                && large.iter().any(|(_, l)| {
                    l.chan == s.chan
                        && extent(l) >= TWIN_RATIO * e
                        && l.first_seen.duration_since(s.first_seen).as_secs()
                            <= TWIN_WINDOW_SECS
                        && s.first_seen.duration_since(l.first_seen).as_secs()
                            <= TWIN_WINDOW_SECS
                })
        })
        .map(|(sid, _)| *sid)
        .collect()
}

#[cfg(test)]
mod tunnel_push_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn b36(mut v: u32) -> String {
        let mut s = String::new();
        loop {
            s.insert(0, std::char::from_digit(v % 36, 36).unwrap());
            v /= 36;
            if v == 0 {
                return s;
            }
        }
    }

    fn mgr() -> MediaManager {
        MediaManager::new(
            Arc::new(Store::open(std::path::Path::new(":memory:")).unwrap()),
            "/tmp/bearden-media-tunnel-test",
            None,
        )
    }

    #[test]
    fn peer_chan_maps_only_the_in_channel() {
        let m = mgr();
        assert_eq!(m.peer_chan("bears2"), None);
        m.set_tunnel_pair(Some(("bears2".into(), "bears".into())));
        assert_eq!(m.peer_chan("bears2").as_deref(), Some("bears"));
        assert_eq!(m.peer_chan("public"), None);
        m.set_tunnel_pair(None);
        assert_eq!(m.peer_chan("bears2"), None);
    }

    #[test]
    fn tunnel_rooms_win_over_the_forwarder_pair() {
        let m = mgr();
        m.set_tunnel_pair(Some(("public".into(), "other".into())));
        m.set_tunnel_rooms(Some(("bears2".into(), "tac".into())));
        assert_eq!(m.peer_chan("bears2").as_deref(), Some("tac"));
        assert_eq!(m.peer_chan("public").as_deref(), Some("other"));
        m.set_tunnel_rooms(None);
        assert_eq!(m.peer_chan("bears2"), None);
    }

    #[test]
    fn peer_room_is_ignored_on_rf() {
        let m = mgr();
        m.set_tunnel_pair(Some(("bears2".into(), "bears".into())));
        m.tunnel_ok.store(true, Ordering::Relaxed);
        let rf = Arc::new(AtomicUsize::new(0));
        let counter = rf.clone();
        m.set_fetch_sink(Box::new(move |_, _| {
            counter.fetch_add(1, Ordering::Relaxed);
        }));
        let data: Vec<u8> = (0..600u32).map(|i| (i % 251) as u8).collect();
        for chan in ["bears", "bears2"] {
            let (sid, packets) = MediaManager::chunk_outbound(&data, 1).unwrap();
            m.register_envelope(&format!("VE3:{}:1:{}:0", b36(sid), b36(packets.len() as u32)), chan);
            for p in packets.iter().take(1) {
                m.ingest(p, chan);
            }
            let held = m.sessions.lock().unwrap().contains_key(&sid);
            assert_eq!(held, chan == "bears2", "session for {chan}");
        }
        m.sweep_idle();
        assert_eq!(rf.load(Ordering::Relaxed), 0, "no RF fetch");
        assert!(m.take_parts_pushes().is_empty(), "nothing pushed");
    }

    #[test]
    fn tunnel_offer_names_only_the_origin_channel() {
        let m = mgr();
        m.tunnel_ok.store(true, Ordering::Relaxed);
        m.tunnel_offer("39a7da13", "voice", 1, 2, &[1, 2, 3, 4], "bears");
        let (_, payload) = m.store.tunnel_clip_pop().unwrap();
        let v: serde_json::Value = serde_json::from_str(&payload).unwrap();
        assert_eq!(v["chan"], "bears");
        assert!(v.get("chan2").is_none());
    }

    #[test]
    fn served_clip_answers_fetch_without_transmit() {
        let m = mgr();
        let data: Vec<u8> = (0..700u32).map(|i| (i % 251) as u8).collect();
        let (sid, packets) = MediaManager::chunk_outbound(&data, 1).unwrap();
        m.serve_for_fetch(sid, &data);
        let got = m.fetch_answer(sid, None);
        assert_eq!(got.len(), packets.len());
        for p in &got {
            assert_eq!(&p[1..5], &sid.to_be_bytes());
        }
        assert!(m.take_parts_pushes().is_empty());
        assert!(m.sessions.lock().unwrap().is_empty());
    }

    #[test]
    fn build_push_carries_every_held_part() {
        let mut s = new_session("bears2");
        for i in 0..60u32 {
            s.parts.insert(i, vec![vec![i as u8; 156]]);
        }
        let push = build_push(0x39a7da13, &s);
        assert_eq!(push.parts.len(), 60);
        assert_eq!(push.parts.first().unwrap().0, 0);
        assert_eq!(push.parts.last().unwrap().0, 59);
    }

    #[test]
    fn non_primary_pushes_parts_and_never_rf_fetches() {
        let m = mgr();
        m.tunnel_ok.store(true, Ordering::Relaxed);
        let rf = Arc::new(AtomicUsize::new(0));
        let counter = rf.clone();
        m.set_fetch_sink(Box::new(move |_, _| {
            counter.fetch_add(1, Ordering::Relaxed);
        }));
        let data: Vec<u8> = (0..2000u32).map(|i| (i % 251) as u8).collect();
        let (sid, packets) = MediaManager::chunk_outbound(&data, 1).unwrap();
        m.register_envelope(&format!("VE3:{}:1:{}:0", b36(sid), b36(packets.len() as u32)), "bears2");
        for p in packets.iter().take(2) {
            m.ingest(p, "bears2");
        }
        let age = |m: &MediaManager, secs: u64| {
            m.sessions.lock().unwrap().get_mut(&sid).unwrap().last_seen =
                std::time::Instant::now() - std::time::Duration::from_secs(secs);
        };
        age(&m, 5);
        m.sweep_idle();
        let pushes = m.take_parts_pushes();
        assert_eq!(pushes.len(), 1, "one parts push");
        assert_eq!(pushes[0].parts.len(), 2);
        assert_eq!(rf.load(Ordering::Relaxed), 0, "no RF fetch");
        // Nothing new held: no further push, still no RF fetch.
        age(&m, 5);
        m.sessions.lock().unwrap().get_mut(&sid).unwrap().push_at =
            Some(std::time::Instant::now() - std::time::Duration::from_secs(PARTS_PUSH_SECS + 5));
        m.sweep_idle();
        assert!(m.take_parts_pushes().is_empty(), "growth rule");
        assert_eq!(rf.load(Ordering::Relaxed), 0);
        // A new part arriving re-arms the push.
        m.ingest(&packets[2], "bears2");
        age(&m, 5);
        m.sweep_idle();
        let pushes = m.take_parts_pushes();
        assert_eq!(pushes.len(), 1);
        assert_eq!(pushes[0].parts.len(), 3);
    }
}
