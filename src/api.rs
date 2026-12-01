//! Admin API + built-in web UI: status, user approval, manual send,
//! kill switch. When BEARDEN_ADMIN_TOKEN is set, every route (UI and
//! JSON) requires the token via `Authorization: Bearer <t>` or
//! `?token=<t>`; unset means unauthenticated local-only mode.

use crate::events::BridgeCmd;
use crate::store::{Store, UserState};
use crate::tunnel_backend::{SharedTunnelCfg, TunnelConfig};
use axum::extract::{Path, Query, Request, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::SystemTime;
use tokio::sync::broadcast;

type ApiState = (
    Arc<Store>,
    crate::backends::Egress,
    broadcast::Sender<BridgeCmd>,
    SharedTunnelCfg,
    Arc<crate::media::MediaManager>,
    Option<Arc<crate::forward::Forwarder>>,
);

pub fn router(
    store: Arc<Store>,
    egress: crate::backends::Egress,
    token: Option<String>,
    cmd_tx: broadcast::Sender<BridgeCmd>,
    tunnel_cfg: SharedTunnelCfg,
    media: Arc<crate::media::MediaManager>,
    forward: Option<Arc<crate::forward::Forwarder>>,
) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/status", get(status))
        .route("/events", get(events))
        .route("/users", get(users))
        .route("/users/{backend}/{uid}/approve", post(approve))
        .route("/users/{backend}/{uid}/ban", post(ban))
        .route("/users/{backend}/{uid}/deny", post(deny))
        .route("/users/{backend}/{uid}/link", post(link))
        .route("/users/{backend}/{uid}/verify", post(verify))
        .route("/users/{backend}/{uid}/vouch", post(vouch))
        .route("/send", post(send))
        .route("/media", get(media_list))
        .route("/media/{id}/file", get(media_file))
        .route("/media/send", post(media_send))
        .route("/media/chans", get(media_chans))
        .route("/media/chan", post(media_chan_add))
        .route("/media/chan/del", post(media_chan_del))
        .route("/media/debug", get(media_debug))
        .route("/media/tx", get(media_tx))
        .route("/killswitch/{on}", post(killswitch))
        .route("/tunnel/flush", post(tunnel_flush))
        .route("/tunnel/config", get(tunnel_config_get).post(tunnel_config_set))
        .route("/forward/config", get(forward_config_get).post(forward_config_set))
        .route("/forward/queue", get(forward_queue))
        .route("/services", get(services_get).post(services_set))
        .route_layer(middleware::from_fn_with_state(
            token.clone(),
            auth,
        ))
        // Tunnel peer routes: outside the admin token; they carry their
        // own shared-secret auth (X-Tunnel-Token) and reject if unset.
        // Public clip serving is likewise outside the token, but gated on
        // BEARDEN_PUBLIC_CLIPS=1 (serves only mesh clip files, strict name).
        .route("/clip/{name}", get(public_clip))
        .route("/tunnel/ingest", post(tunnel_ingest))
        .route("/tunnel/clip", post(tunnel_clip))
        .route("/tunnel/parts", post(tunnel_parts))
        .route("/tunnel/peek", get(tunnel_peek))
        .route("/tunnel/status", get(tunnel_status))
        .with_state((store, egress, cmd_tx, tunnel_cfg, media, forward))
}

async fn auth(
    State(token): State<Option<String>>,
    req: Request,
    next: Next,
) -> Result<impl IntoResponse, StatusCode> {
    if let Some(want) = token {
        let given = req
            .headers()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(|s| s.to_string())
            .or_else(|| {
                req.uri().path_and_query()?.query()?.split('&').find_map(|p| {
                    let (k, v) = p.split_once('=')?;
                    (k == "token").then(|| urldecode(v))
                })
            });
        if given.as_deref() != Some(want.as_str()) {
            return Err(StatusCode::UNAUTHORIZED);
        }
    }
    Ok(next.run(req).await)
}

fn urldecode(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 3 <= b.len() => {
                if let Ok(v) = u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("zz"), 16) {
                    out.push(v);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn index() -> Html<&'static str> {
    Html(include_str!("ui.html"))
}

fn svc_off(store: &Store, name: &str) -> bool {
    store.get_config(&format!("svc_{name}")).as_deref() == Some("0")
}

fn active_backends(store: &Store) -> Vec<&'static str> {
    let mut v = Vec::new();
    if std::env::var("BEARDEN_MATRIX_HOMESERVER").is_ok() && !svc_off(store, "matrix") {
        v.push("matrix");
    }
    if std::env::var("BEARDEN_XMPP_JID").is_ok() && !svc_off(store, "xmpp") {
        v.push("xmpp");
    }
    v
}

async fn status(State((store, _, _, cfg, _, forward)): State<ApiState>) -> Json<Value> {
    Json(json!({
        "kill_switch": store.kill_switch(),
        "users": store.list_users().len(),
        "backends": active_backends(&store),
        "services": services_list(&store, &cfg, forward.as_ref()),
    }))
}

/// The services bundled in this bridge and whether each is configured and
/// switched on. Switches persist in the DB (svc_<name>), so they survive
/// restarts; chat backends apply at the next process start.
fn services_list(
    store: &Store,
    cfg: &SharedTunnelCfg,
    forward: Option<&Arc<crate::forward::Forwarder>>,
) -> Vec<Value> {
    let tcfg = cfg.read().unwrap().clone();
    vec![
        json!({"name": "xmpp", "configured": std::env::var("BEARDEN_XMPP_JID").is_ok(),
               "enabled": std::env::var("BEARDEN_XMPP_JID").is_ok() && !svc_off(store, "xmpp")}),
        json!({"name": "matrix", "configured": std::env::var("BEARDEN_MATRIX_HOMESERVER").is_ok(),
               "enabled": std::env::var("BEARDEN_MATRIX_HOMESERVER").is_ok() && !svc_off(store, "matrix")}),
        json!({"name": "tunnel", "configured": tcfg.is_some(),
               "enabled": tcfg.as_ref().map(|c| c.text_enabled).unwrap_or(false)}),
        json!({"name": "forwarder", "configured": true,
               "enabled": forward.map(|f| f.config().enabled).unwrap_or(false)}),
    ]
}

async fn services_get(
    State((store, _, _, cfg, _, forward)): State<ApiState>,
) -> Json<Value> {
    Json(json!(services_list(&store, &cfg, forward.as_ref())))
}

/// Body: {"name": "xmpp"|"matrix"|"tunnel"|"forwarder", "enabled": bool}.
/// Changing a switch restarts the process (systemd Restart=always) so
/// backends are rebuilt with the new state.
async fn services_set(
    State((store, _, _, cfg, _, forward)): State<ApiState>,
    Json(body): Json<Value>,
) -> Json<Value> {
    let Some(name) = body["name"].as_str().map(|s| s.trim().to_lowercase()) else {
        return Json(json!({"ok": false, "error": "name required"}));
    };
    let on = body["enabled"].as_bool().unwrap_or(true);
    match name.as_str() {
        "xmpp" | "matrix" => store.set_config(&format!("svc_{name}"), if on { "1" } else { "0" }),
        "tunnel" => {
            let mut guard = cfg.write().unwrap();
            match guard.as_mut() {
                Some(c) => {
                    c.text_enabled = on;
                    let j = c.to_json().to_string();
                    drop(guard);
                    store.set_config("tunnel", &j);
                }
                None => return Json(json!({"ok": false, "error": "tunnel not configured"})),
            }
        }
        "forwarder" => {
            let Some(f) = forward.as_ref() else {
                return Json(json!({"ok": false, "error": "forwarder not available"}));
            };
            let mut fc = f.config();
            fc.enabled = on;
            f.set_config(fc);
        }
        _ => return Json(json!({"ok": false, "error": format!("unknown service: {name}")})),
    }
    store.log_event("service", "admin", &format!("{name} {}", if on { "enabled" } else { "disabled" }));
    std::thread::spawn(|| {
        std::thread::sleep(std::time::Duration::from_millis(1500));
        std::process::exit(2);
    });
    Json(json!({"ok": true, "restart_required": true}))
}

/// Peer den pushes a COMPLETE clip. It is filed in THIS den's room (the
/// origin channel mapped through the forwarder pair) and held for 0x72
/// fetch only: of a tunneled clip only the announce goes on the local mesh.
async fn tunnel_clip(
    State((store, egress, _, cfg, media, _)): State<ApiState>,
    req_headers: axum::http::HeaderMap,
    Json(body): Json<Value>,
) -> Result<Json<Value>, StatusCode> {
    tunnel_auth(&cfg, req_headers.get("x-tunnel-token").and_then(|v| v.to_str().ok()))?;
    let sid_hex = body["sid"].as_str().unwrap_or_default().to_lowercase();
    let sid = match u32::from_str_radix(&sid_hex, 16) {
        Ok(s) if sid_hex.len() == 8 => s,
        _ => return Ok(Json(json!({"ok": false, "error": "sid must be 8 hex chars"}))),
    };
    let Some(buf) = body["b64"].as_str().and_then(crate::media::b64_decode) else {
        return Ok(Json(json!({"ok": false, "error": "b64 required"})));
    };
    if buf.is_empty() || buf.len() > crate::media::MAX_CLIP_BYTES {
        return Ok(Json(json!({"ok": false, "error": "clip size out of range"})));
    }
    let kind = if body["kind"].as_str() == Some("photo") { "photo" } else { "voice" };
    let mode = body["mode"].as_u64().unwrap_or(1) as u32;
    let total = body["total"].as_u64().unwrap_or(0) as u32;
    let origin = body["chan"].as_str().unwrap_or("").to_string();
    let local = media.peer_chan(&origin).unwrap_or_else(|| origin.clone());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    if !store.admit_forward_dedup(crate::media::fnv1a(&buf) | 4, now) {
        // Already filed here; only a bigger copy (late-fetched parts on the
        // sender) replaces the one we hold.
        let held = store.media_complete_size(&sid_hex).unwrap_or(0);
        if (buf.len() as i64) > held {
            media.store_remote_clip(&sid_hex, kind, mode, total, &buf, &local, true);
            media.serve_for_fetch(sid, &buf);
            store.log_event("media", "tunnel", &format!("clip {sid_hex} completed by peer ({} > {held} bytes)", buf.len()));
            announce_tunnel_clip(&egress, &media, sid, &sid_hex, mode, &buf, &local, body["dur"].as_u64());
        }
        return Ok(Json(json!({"ok": true, "dup": true})));
    }
    store.log_event("media", "tunnel", &format!("clip {sid_hex} from {origin} filed in {local} (fetch-only)"));
    media.store_remote_clip(&sid_hex, kind, mode, total, &buf, &local, true);
    media.serve_for_fetch(sid, &buf);
    announce_tunnel_clip(&egress, &media, sid, &sid_hex, mode, &buf, &local, body["dur"].as_u64());
    Ok(Json(json!({"ok": true})))
}

/// A tunneled clip is served by 0x72 fetch only, so only its announce goes
/// on the local mesh (fetch-only clips need the envelope to be playable).
fn announce_tunnel_clip(
    egress: &crate::backends::Egress,
    media: &Arc<crate::media::MediaManager>,
    sid: u32,
    sid_hex: &str,
    mode: u32,
    buf: &[u8],
    local: &str,
    dur: Option<u64>,
) {
    let n = crate::media::MediaManager::chunk_with_sid(sid, buf).len();
    let dur = dur
        .map(|d| d as u32)
        .unwrap_or_else(|| crate::media::clip_dur(mode, buf.len()));
    let announce = crate::media::announce_for(mode, sid, n, dur);
    media.register_envelope(&announce, local);
    let serial = egress.serial.clone();
    let text = announce.clone();
    let chan = local.to_string();
    let sid_log = sid_hex.to_string();
    let store = egress.store.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        if let Err(e) = serial.send_text(&text, &chan) {
            eprintln!("[tunnel] announce failed for {sid_log}: {e}");
        } else {
            store.log_event("tunnel_out", "tunnel", &format!("announce {announce} on {chan}"));
        }
    });
}

/// Peer den pushes clip parts it holds: {"sid", "chan", "total", "mode",
/// "kind", "parts": [{"idx", "b64"}]}. Fed into the normal ingest path so
/// the session completes locally without another RF 0x72 fetch.
async fn tunnel_parts(
    State((_, _, _, cfg, media, _)): State<ApiState>,
    req_headers: axum::http::HeaderMap,
    Json(body): Json<Value>,
) -> Result<Json<Value>, StatusCode> {
    tunnel_auth(&cfg, req_headers.get("x-tunnel-token").and_then(|v| v.to_str().ok()))?;
    let sid_hex = body["sid"].as_str().unwrap_or_default().to_lowercase();
    let Ok(sid) = u32::from_str_radix(&sid_hex, 16) else {
        return Ok(Json(json!({"ok": false, "error": "bad sid"})));
    };
    let chan = body["chan"].as_str().unwrap_or("").to_string();
    let mut n = 0usize;
    if let Some(parts) = body["parts"].as_array() {
        for p in parts.iter().take(256) {
            let (Some(idx), Some(part)) = (p["idx"].as_u64(), p["b64"].as_str().and_then(crate::media::b64_decode))
            else { continue };
            if idx > 255 || part.is_empty() || part.len() > 230 {
                continue;
            }
            let mut payload = vec![0x56u8];
            payload.extend_from_slice(&sid.to_be_bytes());
            payload.push(idx as u8);
            payload.extend_from_slice(&crate::media::resalt(&part)[..]);
            media.ingest(&payload, &chan);
            n += 1;
        }
    }
    let kind = if body["kind"].as_str() == Some("photo") { "photo" } else { "voice" };
    media.set_meta(sid, &chan, body["total"].as_u64().unwrap_or(0) as u32,
                   body["mode"].as_u64().unwrap_or(1) as u32, kind);
    Ok(Json(json!({"ok": true, "parts": n})))
}

async fn events(State((store, _, _, _, _, _)): State<ApiState>) -> Json<Value> {
    Json(json!(store
        .recent_events(100)
        .into_iter()
        .map(|(ts, kind, source, text)| json!({"ts": ts, "kind": kind, "source": source, "text": text}))
        .collect::<Vec<_>>()))
}

async fn users(State((store, _, _, _, _, _)): State<ApiState>) -> Json<Value> {
    Json(json!(store
        .list_users()
        .into_iter()
        .map(|(k, n, s, c)| json!({"key": k, "name": n, "state": s, "console_uid": c}))
        .collect::<Vec<_>>()))
}

/// Console-initiated identity linking: stores a 6-digit challenge and asks
/// the backend to DM it to the user (for XMPP, a room private message to
/// the nick). Ownership is proven by calling /verify with the code.
async fn link(
    State((store, _, cmd_tx, _, _, _)): State<ApiState>,
    Path((backend, uid)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> Json<Value> {
    let console_uid = body["console_uid"].as_str().unwrap_or_default().to_string();
    let display_name = body["display_name"].as_str().unwrap_or(&uid).to_string();
    if console_uid.is_empty() {
        return Json(json!({"ok": false, "error": "console_uid required"}));
    }
    // Coarse randomness from the clock: codes are 6 digits, 15-min TTL,
    // rate-limited by being console-triggered.
    let nanos = SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos() as u64;
    let code = format!("{:06}", (nanos.wrapping_mul(2654435761)) % 1_000_000);
    if let Err(reason) = store.begin_link(&backend, &uid, &display_name, &console_uid, &code) {
        return Json(json!({"ok": false, "error": reason}));
    }
    store.log_event("link_challenge", &uid, "verification code sent");
    let _ = cmd_tx.send(BridgeCmd {
        backend: backend.clone(),
        backend_uid: uid.clone(),
        text: format!("Bear Den bridge verification code: {code} (valid 15 minutes)"),
    });
    Json(json!({"ok": true, "expires_in": 900}))
}

/// Token-authenticated vouch: the console provisioned this account itself,
/// so ownership is known and approval is direct (no challenge round trip).
async fn vouch(
    State((store, _, _, _, _, _)): State<ApiState>,
    Path((backend, uid)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> Json<Value> {
    let console_uid = body["console_uid"].as_str().unwrap_or_default().to_string();
    let display_name = body["display_name"].as_str().unwrap_or(&uid).to_string();
    if console_uid.is_empty() {
        return Json(json!({"ok": false, "error": "console_uid required"}));
    }
    store.upsert_user(&backend, &uid, &display_name);
    store.set_console_uid(&backend, &uid, &console_uid);
    store.set_state(&backend, &uid, UserState::Approved);
    store.log_event("vouched", &uid, "provisioned by console");
    Json(json!({"ok": true}))
}

async fn verify(
    State((store, _, _, _, _, _)): State<ApiState>,
    Path((backend, uid)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> Json<Value> {
    let code = body["code"].as_str().unwrap_or_default();
    match store.verify_link(&backend, &uid, code) {
        Ok(()) => {
            store.log_event("link_verified", &uid, "identity verified via code");
            Json(json!({"ok": true}))
        }
        Err(reason) => Json(json!({"ok": false, "error": reason})),
    }
}

async fn approve(
    State((store, _, _, _, _, _)): State<ApiState>,
    Path((backend, uid)): Path<(String, String)>,
) -> Json<Value> {
    store.set_state(&backend, &uid, UserState::Approved);
    Json(json!({"ok": true}))
}

async fn ban(
    State((store, _, _, _, _, _)): State<ApiState>,
    Path((backend, uid)): Path<(String, String)>,
) -> Json<Value> {
    store.set_state(&backend, &uid, UserState::Banned);
    Json(json!({"ok": true}))
}

/// Deny a pending request: the user row (and any outstanding challenge)
/// is deleted, so the request disappears. If they show up again they
/// start fresh as pending.
async fn deny(
    State((store, _, _, _, _, _)): State<ApiState>,
    Path((backend, uid)): Path<(String, String)>,
) -> Json<Value> {
    store.remove_user(&backend, &uid);
    Json(json!({"ok": true}))
}

/// Admin test-send: posts to the room as the given name, bypassing
/// approval (admins are trusted) but still subject to the kill switch.
async fn send(
    State((store, egress, _, _, _, _)): State<ApiState>,
    Json(body): Json<Value>,
) -> Json<Value> {
    let name = body["name"].as_str().unwrap_or("bridge").to_string();
    let text = body["text"].as_str().unwrap_or_default().to_string();
    if store.kill_switch() {
        return Json(json!({"ok": false, "error": "kill switch engaged"}));
    }
    let staged: String = text
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(crate::store::MAX_RF_CHARS)
        .collect();
    let staged = format!("{name}: {staged}");
    // A named channel goes out with room.text on that channel (it must be
    // provisioned); the default room uses room.post.
    let chan = body["chan"].as_str().unwrap_or("").trim().to_lowercase();
    let sent = if chan.is_empty() {
        egress.serial.post(&staged).map(|_| String::new())
    } else if !chan_name_ok(&chan) {
        return Json(json!({"ok": false, "error": format!("invalid channel name: {chan}")}));
    } else if !store.media_chan_list().iter().any(|(n, _)| n == &chan) {
        return Json(json!({"ok": false, "error": format!("unknown channel: {chan} (provision it on the Media Channels page first)")}));
    } else {
        egress.serial.send_text(&staged, &chan).map(|_| chan.to_string())
    };
    match sent {
        Ok(chan) => {
            store.log_event("rf_out", "admin", &staged);
            store.remember_injected(&staged);
            Json(json!({"ok": true, "sent": staged, "chan": if chan.is_empty() { "default".to_string() } else { chan }}))
        }
        Err(e) => Json(json!({"ok": false, "error": e.to_string()})),
    }
}

async fn killswitch(
    State((store, _, _, _, _, _)): State<ApiState>,
    Path(on): Path<String>,
) -> Json<Value> {
    let on = on == "on" || on == "1" || on == "true";
    store.set_kill_switch(on);
    Json(json!({"ok": true, "kill_switch": on}))
}

// ---- inter-bridge tunnel (peer-facing + admin) ----

/// Check the tunnel shared secret. Returns Err(status) on failure.
fn tunnel_auth(
    cfg: &SharedTunnelCfg,
    req_token: Option<&str>,
) -> Result<(), StatusCode> {
    let guard = cfg.read().unwrap();
    match guard.as_ref() {
        Some(cfg) if !cfg.token.is_empty() && req_token == Some(cfg.token.as_str()) => Ok(()),
        _ => Err(StatusCode::UNAUTHORIZED),
    }
}

/// Peer pushes a batch of its mesh messages; they are queued locally for
/// the next RF digest flush (store-and-forward, never immediate).
async fn tunnel_ingest(
    State((store, _, _, cfg, _, _)): State<ApiState>,
    req_headers: axum::http::HeaderMap,
    Json(body): Json<Value>,
) -> Result<Json<Value>, StatusCode> {
    tunnel_auth(&cfg, req_headers.get("x-tunnel-token").and_then(|v| v.to_str().ok()))?;
    let Some(cfg) = cfg.read().unwrap().clone() else {
        return Err(StatusCode::NOT_FOUND);
    };
    let tag = body["tag"].as_str().unwrap_or("?").to_string();
    let Some(msgs) = body["msgs"].as_array() else {
        return Err(StatusCode::BAD_REQUEST);
    };
    let mut queued = 0usize;
    for m in msgs.iter().take(100) {
        let (key, text) = (
            {
                let mut k: String = m["key"].as_str().unwrap_or("?").chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == ':').take(64).collect();
                if k.is_empty() { k = "?".into(); }
                k
            },
            m["text"].as_str().unwrap_or(""),
        );
        let chan = {
            let c = m["ch"].as_str().unwrap_or("post").trim().to_lowercase();
            if c.is_empty() { "post".to_string() } else { c }
        };
        if text.is_empty() || cfg.is_digest(text) {
            continue; // never re-tunnel a digest (echo loop)
        }
        // Each den names the tunnel room after its OWN mesh room; the peer's
        // name is never sent on air here.
        let chan = if chan != "post" && !cfg.local_chan.is_empty() { cfg.local_chan.clone() } else { chan };
        store.tunnel_enqueue(&tag, &key, &text.split_whitespace().collect::<Vec<_>>().join(" "), &chan);
        queued += 1;
    }
    store.log_event("tunnel_in", &tag, &format!("{queued} msgs queued"));
    Ok(Json(json!({"ok": true, "queued": queued})))
}

/// Peer pulls our mesh events since a cursor (poll mode counterpart).
async fn tunnel_peek(
    State((store, _, _, cfg, _, _)): State<ApiState>,
    req_headers: axum::http::HeaderMap,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> Result<Json<Value>, StatusCode> {
    tunnel_auth(&cfg, req_headers.get("x-tunnel-token").and_then(|v| v.to_str().ok()))?;
    let since: i64 = params.get("since").and_then(|s| s.parse().ok()).unwrap_or(0);
    let limit: usize = params
        .get("limit")
        .and_then(|s| s.parse().ok())
        .unwrap_or(50)
        .min(100);
    let msgs: Vec<_> = store
        .tunnel_peek(since, limit)
        .into_iter()
        .map(|(id, ts, key, text)| json!({"id": id, "ts": ts, "key": key, "text": text}))
        .collect();
    Ok(Json(json!({"ok": true, "msgs": msgs})))
}

async fn tunnel_status(State((store, _, _, cfg, _, _)): State<ApiState>) -> Json<Value> {
    let cfg = cfg.read().unwrap().clone();
    let (pending, sent) = store.tunnel_queue_depth();
    Json(json!({
        "configured": cfg.is_some(),
        "enabled": cfg.as_ref().map(|c| c.text_enabled).unwrap_or(false),
        "clips_pending": store.tunnel_clip_depth(),
        "peer": cfg.as_ref().map(|c| c.peer.clone()),
        "tag": cfg.as_ref().map(|c| c.tag.clone()),
        "flush_interval_secs": cfg.as_ref().map(|c| c.flush_interval.as_secs()),
        "queue_pending": pending,
        "queue_sent": sent,
        "last_tick_age_secs": crate::tunnel_backend::now_secs()
            - crate::tunnel_backend::LAST_TICK.load(std::sync::atomic::Ordering::Relaxed),
    }))
}

/// Admin: force an immediate digest flush (still rate-limited per post).
async fn tunnel_flush(
    State((store, egress, _, cfg, _, _)): State<ApiState>,
) -> Json<Value> {
    let Some(cfg) = cfg.read().unwrap().clone() else {
        return Json(json!({"ok": false, "error": "tunnel not configured"}));
    };
    if store.kill_switch() {
        return Json(json!({"ok": false, "error": "kill switch engaged"}));
    }
    let sent = crate::tunnel_backend::run_flush(&store, &egress.serial, &cfg).await;
    Json(json!({"ok": true, "sent": sent}))
}

/// Admin: current tunnel configuration (includes the shared secret).
async fn tunnel_config_get(State((_, _, _, cfg, _, _)): State<ApiState>) -> Json<Value> {
    let cfg = cfg.read().unwrap().clone();
    Json(json!({
        "ok": true,
        "configured": cfg.is_some(),
        "enabled": cfg.as_ref().map(|c| c.text_enabled).unwrap_or(false),
        "config": cfg.as_ref().map(|c| c.to_json()),
    }))
}

/// Admin: enable/reconfigure/disable the tunnel at runtime. Body:
/// {"enabled": bool, "peer", "token", "tag", "peer_tag",
///  "flush_interval_secs", "mode", ...}. Persisted in the DB so it
/// survives restarts; env vars act only as the initial default.
async fn tunnel_config_set(
    State((store, _, _, cfg, _, _)): State<ApiState>,
    Json(body): Json<Value>,
) -> Json<Value> {
    let enabled = body["enabled"].as_bool().unwrap_or(true);
    if !enabled {
        let cur = cfg.read().unwrap().clone();
        if let Some(c) = cur {
            // Keep the full config so clip transfer stays possible; only
            // the text digest is switched off.
            let mut c = c;
            c.text_enabled = false;
            store.set_config("tunnel", &c.to_json().to_string());
            *cfg.write().unwrap() = Some(c);
        } else {
            // Persist a disabled sentinel (NOT a delete): deleting the row
            // would let startup fall back to BEARDEN_TUNNEL_* env and silently
            // re-enable the tunnel after a restart.
            *cfg.write().unwrap() = None;
            store.set_config("tunnel", "{\"disabled\":true}");
        }
        store.log_event("tunnel_cfg", "admin", "tunnel disabled");
        return Json(json!({"ok": true, "enabled": false, "configured": cfg.read().unwrap().is_some()}));
    }
    let merged = {
        // Fields omitted from the request keep their current/env values.
        let current = cfg.read().unwrap().clone().map(|c| c.to_json());
        let mut m = body.clone();
        if let Some(cur) = current {
            for k in ["peer", "token", "tag", "peer_tag", "flush_interval_secs",
                      "max_msgs", "max_posts", "rf_gap_secs", "mode", "enabled",
                      "chan", "local_chan", "peer_chan"] {
                if m.get(k).map(|v| v.is_null()).unwrap_or(true) {
                    if let Some(v) = cur.get(k) {
                        m[k] = v.clone();
                    }
                }
            }
        }
        m
    };
    match TunnelConfig::from_json(&merged) {
        Ok(new_cfg) => {
            store.set_config("tunnel", &new_cfg.to_json().to_string());
            *cfg.write().unwrap() = Some(new_cfg.clone());
            store.log_event(
                "tunnel_cfg",
                "admin",
                &format!("tunnel configured toward {} (tag {})", new_cfg.peer, new_cfg.tag),
            );
            Json(json!({"ok": true, "enabled": true, "config": new_cfg.to_json()}))
        }
        Err(e) => Json(json!({"ok": false, "error": e})),
    }
}

// ---- channel forwarding (Bears <-> Bears2 den-to-den routing) ----

async fn forward_config_get(
    State((store, _, _, _, _, forward)): State<ApiState>,
) -> Json<Value> {
    match forward {
        Some(f) => {
            let cfg = f.cfg.read().unwrap().clone();
            Json(json!({
                "ok": true,
                "enabled": cfg.enabled,
                "in": cfg.in_ch,
                "out": cfg.out_ch,
                "pace_ms": cfg.pace_ms,
                "queue_pending": store.forward_depth(),
            }))
        }
        None => Json(json!({"ok": false, "error": "forwarding not configured"})),
    }
}

/// Admin: configure forwarding at runtime. Body: {"enabled", "in", "out",
/// "pace_ms"} where in/out are provisioned channel names.
/// Persisted in the DB config table.
async fn forward_config_set(
    State((store, _, _, _, _, forward)): State<ApiState>,
    Json(body): Json<Value>,
) -> Json<Value> {
    let Some(f) = forward else {
        return Json(json!({"ok": false, "error": "forwarding not configured"}));
    };
    let cur = f.cfg.read().unwrap().clone();
    let in_ch = match body["in"].as_str() {
        Some(w) => {
            let w = w.trim().to_lowercase();
            if !crate::forward::chan_name_ok(&w) {
                return Json(json!({"ok": false, "error": format!("invalid channel name {w}")}));
            }
            w
        }
        None => cur.in_ch,
    };
    let out_ch = match body["out"].as_str() {
        Some(w) => {
            let w = w.trim().to_lowercase();
            if !crate::forward::chan_name_ok(&w) {
                return Json(json!({"ok": false, "error": format!("invalid channel name {w}")}));
            }
            w
        }
        None => cur.out_ch,
    };
    if in_ch == out_ch {
        return Json(json!({"ok": false, "error": "in and out must differ"}));
    }
    let enabled = body["enabled"].as_bool().unwrap_or(cur.enabled);
    let pace_ms = body["pace_ms"].as_u64().unwrap_or(cur.pace_ms).clamp(200, 60000);
    let new_cfg = crate::forward::ForwardConfig { enabled, in_ch: in_ch.clone(), out_ch: out_ch.clone(), pace_ms };
    f.set_config(new_cfg.clone());
    *f.cfg.write().unwrap() = new_cfg;
    store.log_event(
        "forward_cfg",
        "admin",
        &format!("forward enabled={} in={} out={} pace_ms={}", enabled, in_ch, out_ch, pace_ms),
    );
    Json(json!({"ok": true, "enabled": enabled}))
}

async fn forward_queue(State((store, _, _, _, _, _)): State<ApiState>) -> Json<Value> {
    Json(json!({"ok": true, "pending": store.forward_depth()}))
}

// ---- media (voice/photo clips over the mesh) ----

async fn media_list(State((store, _, _, _, _, _)): State<ApiState>) -> Json<Value> {
    Json(json!(store
        .media_list()
        .into_iter()
        .map(|(id, sid, kind, mode, status, filename, size, ts)| json!({
            "id": id, "sid": sid, "kind": kind, "mode": mode,
            "status": status, "filename": filename, "size_bytes": size, "ts": ts
        }))
        .collect::<Vec<_>>()))
}

async fn media_debug(State((_, _, _, _, media, _)): State<ApiState>) -> Json<Value> {
    Json(media.debug_dump())
}

/// Outbound serial writes (media packets, fetch requests/answers, text
/// announces) — newest last, cap 2000. Complements /media/debug (RX only).
async fn media_tx(State(_): State<ApiState>) -> Json<Value> {
    let ring = crate::serial::TX_RING.lock().unwrap();
    let recs: Vec<Value> = ring
        .iter()
        .map(|r| {
            let ts = r
                .ts
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            json!({
                "ts": ts,
                "kind": r.kind,
                "chan": r.chan,
                "sid": r.sid.map(|s| format!("{s:08x}")),
                "idx": r.idx,
                "len": r.len,
                "text": r.text,
            })
        })
        .collect();
    Json(json!({ "tx": recs }))
}

async fn media_file(
    State((store, _, _, _, media, _)): State<ApiState>,
    Path(id): Path<i64>,
) -> Result<Vec<u8>, (StatusCode, &'static str)> {
    let Some((filename, _)) = store.media_file(id) else {
        return Err((StatusCode::NOT_FOUND, "no such completed clip"));
    };
    let path = std::path::Path::new(media.dir()).join(&filename);
    std::fs::read(&path).map_err(|_| (StatusCode::NOT_FOUND, "file missing on disk"))
}

/// Channel-name validation shared by send + provisioning: lowercase
/// [a-z0-9_-], 1..24 chars (mirrors firmware bridgeChanNameOk).
fn chan_name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 24
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

/// PSK validation mirroring firmware bridgeDecodePsk: base64 decoding to
/// 16 or 32 bytes, or 32/64 hex chars. Returns the canonical base64 form.
fn psk_to_b64(psk: &str) -> Option<String> {
    let p = psk.trim();
    if p.len() == 32 || p.len() == 64 {
        if let Some(bytes) = hex_decode(p) {
            return Some(crate::media::b64_encode(&bytes));
        }
    }
    let bytes = crate::media::b64_decode(p)?;
    if bytes.len() == 16 || bytes.len() == 32 {
        Some(crate::media::b64_encode(&bytes))
    } else {
        None
    }
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 || !s.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok())
        .collect()
}

/// List routable media channels: this bridge's provisioned channels (which
/// the firmware persists in /bridge_chans.cfg and accepts by name in
/// room.media/room.text). There are no firmware builtins — a fresh deploy
/// has zero channels until the operator provisions them.
async fn media_chans(State((store, _, _, _, _, _)): State<ApiState>) -> Json<Value> {
    let chans: Vec<Value> = store
        .media_chan_list()
        .into_iter()
        .map(|(name, psk)| json!({"name": name, "psk_b64": psk}))
        .collect();
    Json(json!({"ok": true, "channels": chans}))
}

/// Provision a media channel: validate + persist locally, then push
/// `room.chan.add <name> <psk>` to the room-server firmware, which stores
/// it in LittleFS and starts routing media by name. Fire-and-forget CLI:
/// we pre-validate so the silent failure mode is only "den offline".
async fn media_chan_add(
    State((store, egress, _, _, _, _)): State<ApiState>,
    Json(body): Json<Value>,
) -> Json<Value> {
    let Some(name) = body["name"].as_str().map(|s| s.trim().to_lowercase()) else {
        return Json(json!({"ok": false, "error": "name required"}));
    };
    if !chan_name_ok(&name) {
        return Json(json!({"ok": false, "error": "name must be lowercase [a-z0-9_-], 1-24 chars"}));
    }
    let Some(psk) = body["psk"].as_str().and_then(psk_to_b64) else {
        return Json(json!({"ok": false, "error": "psk must be base64 of 16/32 bytes or 32/64 hex chars"}));
    };
    store.media_chan_add(&name, &psk);
    if let Err(e) = egress.serial.write_cmd(&format!("room.chan.add {name} {psk}")) {
        store.log_event("media_chan", "admin", &format!("chan {name} saved locally but firmware write failed: {e}"));
        return Json(json!({"ok": true, "warn": format!("saved locally; firmware not updated (den offline?): {e}")}));
    }
    store.log_event("media_chan", "admin", &format!("channel {name} provisioned"));
    Json(json!({"ok": true, "name": name}))
}

/// Remove a provisioned media channel (local + firmware).
async fn media_chan_del(
    State((store, egress, _, _, _, _)): State<ApiState>,
    Json(body): Json<Value>,
) -> Json<Value> {
    let Some(name) = body["name"].as_str().map(|s| s.trim().to_lowercase()) else {
        return Json(json!({"ok": false, "error": "name required"}));
    };
    store.media_chan_del(&name);
    if let Err(e) = egress.serial.write_cmd(&format!("room.chan.del {name}")) {
        return Json(json!({"ok": true, "warn": format!("removed locally; firmware write failed: {e}")}));
    }
    store.log_event("media_chan", "admin", &format!("channel {name} removed"));
    Json(json!({"ok": true, "name": name}))
}

/// Chunk a base64 clip into paced radio2 media packets. Returns
/// immediately; completion is observable via GET /media on the peers.
async fn media_send(
    State((store, egress, _, _, media, forward)): State<ApiState>,
    Json(body): Json<Value>,
) -> Json<Value> {
    if store.kill_switch() {
        return Json(json!({"ok": false, "error": "kill switch engaged"}));
    }
    let Some(data) = body["b64"].as_str().and_then(crate::media::b64_decode) else {
        return Json(json!({"ok": false, "error": "b64 required"}));
    };
    // Duplicate-send guard: a double click (or console retry) of the same
    // clip bytes within this window would flood two interleaved copies of
    // every packet — heavy airtime and lost tails at the receivers.
    let h: u64 = crate::media::fnv1a(&data);
    let now: u64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    {
        use std::sync::Mutex;
        static RECENT: Mutex<Vec<(u64, u64)>> = Mutex::new(Vec::new());
        const WINDOW_SECS: u64 = 120;
        let mut r = RECENT.lock().unwrap();
        r.retain(|(_, t)| now.saturating_sub(*t) < WINDOW_SECS);
        if r.iter().any(|(eh, _)| *eh == h) {
            return Json(json!({"ok": false, "error": "duplicate clip already flooding (within 2 min)"}));
        }
    }
    let kind = body["kind"].as_str().unwrap_or("voice").to_string();
    let raw = body["chan"].as_str().unwrap_or("").trim().to_lowercase();
    if !chan_name_ok(&raw) {
        return Json(json!({"ok": false, "error": format!("invalid channel name: {raw}")}));
    }
    if !store.media_chan_list().iter().any(|(n, _)| n == &raw) {
        return Json(json!({"ok": false, "error": format!("unknown channel: {raw} (provision it first via POST /media/chan)")}));
    }
    let chan_owned = raw.clone();
    let chan: &str = &raw;
    let mode = match kind.as_str() {
        "photo" => 40,
        _ => body["mode"].as_u64().unwrap_or(1) as u32,
    };
    if mode == 40 && crate::media::guess_mode(&data) != 40 {
        return Json(json!({"ok": false, "error":
            "photo must be AV1 (Open TAK wire/OBU or ISOBMFF), not a raw JPEG/PNG"}));
    }
    let Some((sid, packets)) = crate::media::MediaManager::chunk_outbound(&data, mode) else {
        return Json(json!({"ok": false, "error":
            format!("clip must be 1..{} bytes", crate::media::MAX_CLIP_BYTES)}));
    };
    // Only record the fingerprint once the send is known to proceed: a
    // request rejected below (bad channel, bad mode, oversize) must not
    // block a corrected retry inside the dedup window.
    {
        use std::sync::Mutex;
        static RECENT: Mutex<Vec<(u64, u64)>> = Mutex::new(Vec::new());
        RECENT.lock().unwrap().push((h, now));
    }
    let n = packets.len();
    let eta = n as u64 * crate::media::send_pace_ms() / 1000;
    // VE3/VM1/VI1 announce (base36 fields) so Open TAK clients render the
    // clip in the channel feed; the data packets alone are not displayed.
    fn b36(v: u32) -> String {
        let mut s = String::new();
        let mut v = v;
        if v == 0 { return "0".into(); }
        while v > 0 { s.insert(0, char::from_digit(v % 36, 36).unwrap()); v /= 36; }
        s
    }
    let dur = if mode == 40 {
        body["aspect"].as_u64().unwrap_or(100).clamp(1, 600) as u32
    } else {
        crate::media::clip_dur(mode, data.len())
    };
    // Open TAK vox-voice spec: VE3 = Codec2, VM1 = Mimi (mode 32), VI1 = photo
    // (mode 40; dur field = aspect ratio x100). Fields are lowercase base36,
    // NO caption suffix.
    let verb = match mode { 40 => "VI1", 32 => "VM1", _ => "VE3" };
    let announce = format!("{}:{}:{}:{}:{}", verb, b36(sid), b36(mode), b36(n as u32), b36(dur));
    store.log_event("media_out", "admin", &format!("{kind} clip {sid:08x} ({n} packets)"));
    let serial = egress.serial.clone();
    let store2 = store.clone();
    media.record_outbound(sid, &packets); // enables 0x72 fetch answers
    media.mark_den_origin(sid); // this den's clip: the peer serves it via the tunnel
    // Our own announce never comes back to us as chtext, but our packets DO
    // (echoed/forwarded back by the peer den) — self-register the total so
    // that echo session completes at full size instead of early-finalizing.
    media.register_envelope(&announce, chan);
    // Self-originated floods are never echoed back as serial receive events,
    // so the complete-hook would never fire. Only enqueue a forward row when
    // the clip was sent on the forwarder's IN channel (i.e. cross-channel
    // relay is actually needed); enqueueing unconditionally re-flooded every
    // send a second time under a fresh sid on the out channel — even when
    // that was the SAME channel, doubling airtime and producing duplicate
    // clip postings on Open TAK clients.
    let needs_forward = forward
        .as_ref()
        .map(|f| {
            let cfg = f.config();
            cfg.enabled && cfg.in_ch == chan && !media.tunnel_ok.load(std::sync::atomic::Ordering::Relaxed)
        })
        .unwrap_or(false);
    if needs_forward {
        store.forward_enqueue(
        "clip",
        &serde_json::json!({
            "b64": crate::media::b64_encode(&data),
            "kind": kind,
            "mode": mode,
        })
        .to_string(),
        );
    }
    media.tunnel_offer(&format!("{sid:08x}"), &kind, mode, n as u32, &data, &raw);
    let chan = chan_owned;
    tokio::spawn(async move {
        if let Err(e) = serial.send_text(&announce, &chan) {
            store2.log_event("media_out", "admin", &format!("announce failed: {e}"));
        } else {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await; // let the announce land first
        }
        // Two salted passes: RF delivery of individual flood packets is lossy
        // and MeshCore dedups byte-identical floods, so every transmission is
        // resalted (receivers dedup media parts by sid+index).
        for pass in 0..2 {
            // The first radio2 datagram right after the text announce is
            // frequently dropped (timeslice switch) — send packet 0 alone,
            // let the radio settle, then run the full pass.
            if let Err(e) = serial.send_media(&crate::media::resalt(&packets[0]), &chan) {
                store2.log_event("media_out", "admin", &format!("packet 0 pre-send failed: {e}"));
                return;
            }
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            for (i, p) in packets.iter().enumerate() {
                let wire = crate::media::resalt(p);
                if let Err(e) = serial.send_media(&wire, &chan) {
                    store2.log_event("media_out", "admin", &format!("packet {i} pass {pass} failed: {e}"));
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(crate::media::send_pace_ms())).await;
            }
            if pass == 0 {
                tokio::time::sleep(std::time::Duration::from_secs(3)).await;
            }
        }
        store2.log_event("media_out", "admin", &format!("clip {sid:08x} fully handed to radio"));
        // Opt-in 0x58 left=0 terminator (A/B test for Open TAK clients that
        // keyed session completion on it before we stopped sending it).
        if body["terminator"].as_bool().unwrap_or(false) {
            let mut last = packets[n - 1].clone();
            last[0] = 0x58;
            if let Some(t) = last.last_mut() {
                *t = 0; // packets-left = 0 => complete
            }
            let _ = serial.send_media(&last, &chan);
            store2.log_event("media_out", "admin", &format!("clip {sid:08x} 0x58 terminator sent"));
        }
    });
    Json(json!({"ok": true, "sid": format!("{sid:08x}"), "kind": kind, "mode": mode, "chan": raw,
                "packets": n, "eta_secs": eta}))
}

/// Serve a completed clip file from the media dir WITHOUT the admin token,
/// gated on BEARDEN_PUBLIC_CLIPS=1 (off by default — the API binds 0.0.0.0).
/// Filename is strictly validated: 8 hex chars, kind word, short extension.
async fn public_clip(
    State(state): State<ApiState>,
    Path(name): Path<String>,
) -> Result<axum::response::Response, StatusCode> {
    if std::env::var("BEARDEN_PUBLIC_CLIPS").ok().as_deref() != Some("1") {
        return Err(StatusCode::NOT_FOUND);
    }
    // Strict shape: ^[0-9a-f]{8}_(voice|photo|mimi)\.[a-z0-9]{2,4}$
    let valid = (|| {
        let (stem, ext) = name.split_once('.')?;
        let (sid, kind) = stem.split_once('_')?;
        if sid.len() != 8 || !sid.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            return None;
        }
        if !matches!(kind, "voice" | "photo" | "mimi") {
            return None;
        }
        if ext.is_empty() || ext.len() > 4 || !ext.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return None;
        }
        Some(())
    })()
    .is_some();
    if !valid {
        return Err(StatusCode::NOT_FOUND);
    }
    let media = state.4.clone();
    let path = std::path::Path::new(media.dir()).join(&name);
    match tokio::fs::read(&path).await {
        Ok(bytes) => {
            let mime = if name.ends_with(".wav") {
                "audio/wav"
            } else if name.ends_with(".c2") {
                "application/octet-stream"
            } else {
                "image/avif"
            };
            Ok((
                [(axum::http::header::CONTENT_TYPE, mime.to_string())],
                bytes,
            )
                .into_response())
        }
        Err(_) => Err(StatusCode::NOT_FOUND),
    }
}
