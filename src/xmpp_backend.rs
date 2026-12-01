//! XMPP MUC backend: bridges the mesh room to a Prosody chat room.
//!
//! Mesh events are sent to the room as the bridge nick; messages typed
//! in the room by other participants go through the policy engine and
//! out over RF. Config (all required to enable this backend):
//!   BEARDEN_XMPP_JID, BEARDEN_XMPP_PASSWORD, BEARDEN_XMPP_ROOM (bare JID,
//!   e.g. mesh@conference.localhost), BEARDEN_XMPP_NICK (default "bridge").

use std::str::FromStr;

use crate::backends::{Backend, BackendCtx};
use async_trait::async_trait;
use xmpp::RoomNick;
use xmpp::jid::{BareJid, ResourcePart};
use xmpp::muc::private_message::RoomPrivateMessageSettings;
use xmpp::muc::room::{JoinRoomSettings, RoomMessageSettings};
use xmpp::{Agent, ClientBuilder, Event};

pub struct XmppBackend {
    pub jid: String,
    pub password: String,
    pub room: String,
    pub nick: String,
}

impl XmppBackend {
    pub fn from_env() -> Option<Self> {
        let jid = std::env::var("BEARDEN_XMPP_JID").ok()?;
        let password = std::env::var("BEARDEN_XMPP_PASSWORD").ok()?;
        let room = std::env::var("BEARDEN_XMPP_ROOM").ok()?;
        let nick = std::env::var("BEARDEN_XMPP_NICK").unwrap_or_else(|_| "bridge".into());
        Some(XmppBackend {
            jid,
            password,
            room,
            nick,
        })
    }
}

#[async_trait]
impl Backend for XmppBackend {

    async fn run(self: Box<Self>, mut ctx: BackendCtx) -> anyhow::Result<()> {
        let jid: BareJid = self.jid.parse()?;
        let room: BareJid = self.room.parse()?;
        let resource = ResourcePart::try_from(self.nick.as_str())?;
        let my_nick = self.nick.clone();

        let mut agent: Agent = ClientBuilder::new(jid, &self.password)
            .set_resource(&self.nick)
            .build();

        // The agent auto-reconnects on connection loss but does NOT rejoin
        // rooms, so re-issue the join on every Online event.
        agent
            .join_room(JoinRoomSettings::new(room.clone()).with_nick(&resource))
            .await;
        println!("[xmpp backend] joining {room} as {my_nick}");

        loop {
            // Set on (re)join: the MUC server replays recent history right
            // after we join, which would otherwise be re-transmitted to RF as
            // fresh messages (the pakled 30-minute repeat loop). Suppress
            // room messages during that burst window.
            let mut suppress_room_msgs_until: Option<std::time::Instant> = Some(
                std::time::Instant::now() + std::time::Duration::from_secs(8),
            );
            tokio::select! {
                ev = ctx.inbound.recv() => {
                    let Ok(ev) = ev else { continue };
                    match ev.kind {
                        crate::events::RoomEventKind::Join => {
                            let line = format!("[mesh] {} joined the room", ev.key);
                            agent.send_room_message(RoomMessageSettings::new(room.clone(), &line)).await;
                        }
                        crate::events::RoomEventKind::Message => {
                            let line = format!("[mesh] {}: {}", ev.key, ev.text);
                            agent.send_room_message(RoomMessageSettings::new(room.clone(), &line)).await;
                        }
                        crate::events::RoomEventKind::ChanText => {}
                        crate::events::RoomEventKind::Clip => {
                            // Completed mesh voice clip -> room notice (+ URL
                            // when BEARDEN_PUBLIC_CLIPS=1 enables /clip/{name}).
                            let Ok(v) = serde_json::from_str::<serde_json::Value>(&ev.text) else { continue };
                            let Some(dur) = v["dur_secs"].as_u64() else { continue };
                            let mut line = format!("[mesh] voice clip ({dur}s)");
                            if std::env::var("BEARDEN_PUBLIC_CLIPS").ok().as_deref() == Some("1") {
                                if let Some(sid) = v["sid"].as_str() {
                                    let base = std::env::var("BEARDEN_PUBLIC_URL")
                                        .unwrap_or_else(|_| "http://127.0.0.1:8095".into());
                                    line.push_str(&format!(" {base}/clip/{sid}_voice.wav"));
                                }
                            }
                            agent.send_room_message(RoomMessageSettings::new(room.clone(), &line)).await;
                        }
                    }
                }
                cmd = ctx.cmd_rx.recv() => {
                    let Ok(cmd) = cmd else { continue };
                    if cmd.backend != "xmpp" { continue; }
                    // Verification DM: private message to the occupant nick.
                    match RoomNick::from_str(&cmd.backend_uid) {
                        Ok(nick) => {
                            agent.send_room_private_message(
                                RoomPrivateMessageSettings::new(room.clone(), nick, &cmd.text),
                            ).await;
                            println!("[xmpp backend] verification DM sent to {}", cmd.backend_uid);
                        }
                        Err(e) => eprintln!("[xmpp backend] bad nick {}: {e}", cmd.backend_uid),
                    }
                }
                batch = tokio::time::timeout(
                    std::time::Duration::from_secs(1800),
                    agent.wait_for_events(),
                ) => {
                    // Watchdog: a wedged event stream (stalled reconnect) must
                    // not hang the backend forever — bail so main rebuilds us.
                    // No client-side keepalive exists, so this also fires on
                    // legitimately idle-but-quiet connections; reconnect +
                    // rejoin is cheap and correct either way.
                    let batch = match batch {
                        Ok(b) => b,
                        Err(_) => anyhow::bail!("xmpp event stream idle >10min (watchdog)"),
                    };
                    for event in batch {
                        match event {
                            Event::Online => {
                                println!("[xmpp backend] online");
                                agent
                                    .join_room(JoinRoomSettings::new(room.clone()).with_nick(&resource))
                                    .await;
                                suppress_room_msgs_until =
                                    Some(std::time::Instant::now() + std::time::Duration::from_secs(8));
                                println!("[xmpp backend] rejoined {room} after reconnect");
                            }
                            Event::RoomJoined(joined) => {
                                if suppress_room_msgs_until.is_none() {
                                    suppress_room_msgs_until =
                                        Some(std::time::Instant::now() + std::time::Duration::from_secs(8));
                                }
                                println!("[xmpp backend] joined {joined}");
                            }
                            Event::RoomMessage(_, from, nick, body, _) => {
                                if from == room && nick.as_ref().as_ref() != my_nick {
                                    if let Some(t) = suppress_room_msgs_until {
                                        if std::time::Instant::now() < t {
                                            let head: String = body.chars().take(60).collect();
                                            println!("[xmpp backend] suppressing history replay from {nick}: {head}");
                                            continue;
                                        }
                                    }
                                    let name = nick.to_string();
                                    // Bare http(s) URL as the whole body ->
                                    // fetch; if audio, transcode + flood as a
                                    // voice clip instead of posting the URL text.
                                    let trimmed = body.trim();
                                    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
                                        if !trimmed.contains(' ') {
                                            if handle_voice_url(&ctx, room.clone(), &name, trimmed, &mut agent).await {
                                                continue;
                                            }
                                        }
                                    }
                                    if let Err(reason) = ctx.egress.submit(crate::events::OutboundMessage {
                                        backend: "xmpp".into(),
                                        backend_uid: name.clone(),
                                        display_name: name.clone(),
                                        text: body.clone(),
                                    }).await {
                                        // policy rejection goes back to the room
                                        agent.send_room_message(RoomMessageSettings::new(
                                            room.clone(),
                                            &format!("{name}: not sent ({reason})"),
                                        )).await;
                                    }
                                }
                            }
                            Event::Disconnected(e) => anyhow::bail!("xmpp disconnected: {e}"),
                            _ => {}
                        }
                    }
                }
            }
        }
    }
}

/// Fetch a bare URL; if it is audio, transcode to codec2 and flood it.
/// Returns true when the message was handled as a voice clip.
async fn handle_voice_url(
    ctx: &crate::backends::BackendCtx,
    room: BareJid,
    name: &str,
    url: &str,
    agent: &mut Agent,
) -> bool {
    let chan = std::env::var("BEARDEN_VOICE_CHAN").unwrap_or_default();
    let http = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(60))
        .build()
    {
        Ok(c) => c,
        Err(_) => return false,
    };
    let resp = match http.get(url).send().await {
        Ok(r) => r,
        Err(_) => return false,
    };
    let mime = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    if !mime.starts_with("audio/") {
        return false; // let the normal text path post the URL
    }
    let bytes = match resp.bytes().await {
        Ok(b) => b.to_vec(),
        Err(_) => return false,
    };
    let Some(c2) = crate::media::transcode_to_c2(&bytes) else {
        agent
            .send_room_message(RoomMessageSettings::new(
                room,
                &format!("{name}: voice clip not sent (transcode failed)"),
            ))
            .await;
        return true;
    };
    match ctx
        .egress
        .submit_voice(
            crate::events::OutboundMessage {
                backend: "xmpp".into(),
                backend_uid: name.to_string(),
                display_name: name.to_string(),
                text: String::new(),
            },
            &c2,
            &chan,
        )
        .await
    {
        Ok((sid, n, eta)) => {
            agent
                .send_room_message(RoomMessageSettings::new(
                    room,
                    &format!("{name}: voice clip sent to mesh (sid {sid:08x}, {n} packets, ~{eta}s airtime)"),
                ))
                .await;
        }
        Err(reason) => {
            agent
                .send_room_message(RoomMessageSettings::new(
                    room,
                    &format!("{name}: voice clip not sent ({reason})"),
                ))
                .await;
        }
    }
    true
}
