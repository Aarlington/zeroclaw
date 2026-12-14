//! One ordered inbox per channel. A reconnect drops the in-flight future,
//! but the event remains at the front until delivery or a permanent skip.
use super::{ChannelMessage, DiscordChannel};
use futures_util::future::BoxFuture;
use std::sync::Arc;
use tokio::sync::mpsc::Sender;

// Include the active event. Only that event can hold downloaded media.
const MAX_PENDING: usize = 32;

#[derive(Clone)]
pub(super) struct Dispatch {
    event: Arc<serde_json::Value>,
    through: Option<i64>,
}

pub(super) struct Inbox<'a> {
    channel: &'a DiscordChannel,
    tx: &'a Sender<ChannelMessage>,
    bot: &'a str,
    active: Option<BoxFuture<'a, anyhow::Result<()>>>,
}

impl<'a> Inbox<'a> {
    pub(super) fn new(
        channel: &'a DiscordChannel,
        tx: &'a Sender<ChannelMessage>,
        bot: &'a str,
    ) -> Self {
        Self {
            channel,
            tx,
            bot,
            active: None,
        }
    }

    pub(super) fn can_read(&self) -> bool {
        self.channel.gateway_session.lock().pending.len() < MAX_PENDING
    }

    pub(super) fn push(&self, event: serde_json::Value, seq: Option<i64>) {
        let mut session = self.channel.gateway_session.lock();
        debug_assert!(session.pending.len() < MAX_PENDING);
        session.pending.push_back(Dispatch {
            event: Arc::new(event),
            through: seq,
        });
    }

    // A later dispatch with no queued work can advance the resume cursor
    // only after every preceding message has reached a terminal outcome.
    pub(super) fn observe(&self, seq: i64) {
        let mut session = self.channel.gateway_session.lock();
        if let Some(last) = session.pending.back_mut() {
            last.through = Some(seq);
        } else {
            session.sequence = Some(seq);
        }
    }

    pub(super) async fn drain(&mut self) -> anyhow::Result<()> {
        while !self.channel.gateway_session.lock().pending.is_empty() {
            self.deliver_one().await?;
        }
        Ok(())
    }

    pub(super) async fn deliver_one(&mut self) -> anyhow::Result<()> {
        let event = self
            .channel
            .gateway_session
            .lock()
            .pending
            .front()
            .map(|d| d.event.clone());
        let Some(event) = event else {
            return std::future::pending().await;
        };
        // Keep polling the same future when a heartbeat or a frame wins
        // select. Never hold the session lock across network or channel I/O.
        let result = self
            .active
            .get_or_insert_with(|| {
                Box::pin(self.channel.deliver_message_event(self.tx, self.bot, event))
            })
            .await;
        self.active = None;
        result?;
        let mut session = self.channel.gateway_session.lock();
        if let Some(through) = session.pending.pop_front().and_then(|d| d.through) {
            session.sequence = Some(through);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::Channel;
    use super::super::{MESSAGE_ATTACHMENT_BYTES, download_attachment_bytes};
    use super::*;
    use futures_util::{SinkExt, StreamExt};
    use serde_json::json;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::mpsc;
    use tokio::time::{Duration, timeout};
    use tokio_tungstenite::tungstenite::Message;
    use wiremock::{Mock, MockServer, ResponseTemplate, matchers::method};

    fn channel() -> DiscordChannel {
        DiscordChannel::new(
            String::new(),
            vec![],
            "test",
            Arc::new(|| vec!["42".into()]),
            false,
            false,
        )
    }

    fn message(id: u64, body: &str, attachments: serde_json::Value) -> serde_json::Value {
        json!({"op":0,"s":id,"t":"MESSAGE_CREATE","d":{
            "id":id.to_string(),"author":{"id":"42"},"content":body,"attachments":attachments
        }})
    }

    #[tokio::test]
    async fn blocked_download_survives_polling_and_preserves_delivery_order() {
        timeout(Duration::from_secs(5), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/file", listener.local_addr().unwrap());
            let channel = channel();
            let session = &channel.gateway_session;
            let (tx, mut rx) = mpsc::channel(2);
            let mut queue = Inbox::new(&channel, &tx, "bot");
            queue.observe(8);
            queue.push(
                message(
                    9,
                    "a",
                    json!([
                        {"url":url,"filename":"test.txt","content_type":"text/plain"}
                    ]),
                ),
                Some(9),
            );
            queue.observe(10);
            queue.push(message(11, "b", json!([])), Some(11));
            // A socket event wins the select while the first future is pending.
            let (mut peer, _) = tokio::select! {
                r=listener.accept()=>r.unwrap(),
                result=queue.deliver_one()=>panic!("premature delivery: {result:?}"),
            };
            let mut buf = [0; 512];
            tokio::select! {
                r=peer.read(&mut buf)=>assert!(r.unwrap()>0),
                result=queue.deliver_one()=>panic!("premature delivery: {result:?}"),
            }
            assert!(rx.is_empty());
            assert_eq!(session.lock().sequence, Some(8));
            peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\none")
                .await
                .unwrap();
            queue.deliver_one().await.unwrap();
            assert_eq!(session.lock().sequence, Some(10));
            assert_eq!(
                rx.recv().await.unwrap().content,
                "a\n\n[Attachments]\n[test.txt]\none"
            );
            queue.deliver_one().await.unwrap();
            assert_eq!(rx.recv().await.unwrap().content, "b");
            assert_eq!(session.lock().sequence, Some(11));
        })
        .await
        .expect("blocked download did not resume");
    }

    #[tokio::test]
    async fn backpressure_limits_pending_work_and_does_not_ack_a_closed_receiver() {
        let channel = channel();
        let (tx, mut rx) = mpsc::channel(1);
        let mut queue = Inbox::new(&channel, &tx, "bot");
        let session = &channel.gateway_session;
        queue.observe(1);
        tx.send(ChannelMessage::default()).await.unwrap();
        for i in 0..MAX_PENDING {
            assert!(queue.can_read());
            let seq = i as i64 + 2;
            queue.push(message(seq as u64, "pending", json!([])), Some(seq));
        }
        assert!(!queue.can_read());
        tokio::select! {
            biased;
            result = queue.deliver_one() => panic!("sent to a full channel: {result:?}"),
            () = std::future::ready(()) => {}
        }
        assert_eq!(session.lock().sequence, Some(1));
        rx.recv().await.unwrap();
        queue.deliver_one().await.unwrap();
        assert!(queue.can_read());
        assert_eq!(session.lock().sequence, Some(2));
        drop(rx);
        assert!(queue.deliver_one().await.is_err());
        assert_eq!(session.lock().sequence, Some(2));
    }

    #[tokio::test]
    async fn peer_revocation_while_waiting_for_capacity_prevents_delivery() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let allowed = Arc::new(AtomicBool::new(true));
        let live = Arc::clone(&allowed);
        let channel = DiscordChannel::new(
            String::new(),
            vec![],
            "test",
            Arc::new(move || {
                if live.load(Ordering::SeqCst) {
                    vec!["42".into()]
                } else {
                    vec![]
                }
            }),
            false,
            false,
        );
        let (tx, mut rx) = mpsc::channel(1);
        let mut queue = Inbox::new(&channel, &tx, "bot");
        tx.send(ChannelMessage::default()).await.unwrap();
        queue.push(message(7, "pending", json!([])), Some(7));
        tokio::select! {
            biased;
            result = queue.deliver_one() => panic!("sent to a full channel: {result:?}"),
            () = std::future::ready(()) => {}
        }
        allowed.store(false, Ordering::SeqCst);
        rx.recv().await.unwrap();
        queue.deliver_one().await.unwrap();
        assert!(rx.is_empty());
        assert_eq!(channel.gateway_session.lock().sequence, Some(7));
    }

    #[tokio::test]
    async fn transient_failure_preserves_resume_and_permanent_skip_can_advance() {
        let server = MockServer::start().await;
        let channel = channel();
        let (tx, mut rx) = mpsc::channel(2);
        let session = &channel.gateway_session;
        session.lock().sequence = Some(7);
        for status in [503, 429, 200] {
            server.reset().await;
            Mock::given(method("GET"))
                .respond_with(ResponseTemplate::new(status).set_body_bytes(b"ok".to_vec()))
                .expect(1)
                .mount(&server)
                .await;
            let mut queue = Inbox::new(&channel, &tx, "bot");
            if status == 503 {
                queue.push(
                    message(8, "with file", json!([{"url":server.uri()}])),
                    Some(8),
                );
            }
            queue.observe(9);
            let result = queue.deliver_one().await;
            if status == 200 {
                result.unwrap();
                assert_eq!(rx.recv().await.unwrap().attachments[0].data, b"ok");
                assert_eq!(session.lock().sequence, Some(9));
            } else {
                assert!(result.is_err());
                assert!(rx.is_empty());
                assert_eq!(session.lock().sequence, Some(7));
            }
            server.verify().await;
        }
        let mut queue = Inbox::new(&channel, &tx, "bot");
        queue.push(
            message(
                10,
                "",
                json!([
                    {"url":server.uri(),"size":MESSAGE_ATTACHMENT_BYTES+1}
                ]),
            ),
            Some(10),
        );
        queue.deliver_one().await.unwrap();
        assert!(rx.is_empty());
        assert_eq!(session.lock().sequence, Some(10));
    }

    #[tokio::test]
    async fn attachment_budget_checks_declared_size_streamed_chunks_and_prior_files() {
        let client = reqwest::Client::new();
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"1234".to_vec()))
            .expect(2)
            .mount(&server)
            .await;
        let mut budget = 6;
        assert!(
            download_attachment_bytes(&client, &server.uri(), Some(7), &mut budget)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            download_attachment_bytes(&client, &server.uri(), None, &mut budget)
                .await
                .unwrap()
                .unwrap(),
            b"1234"
        );
        assert_eq!(budget, 2);
        assert!(
            download_attachment_bytes(&client, &server.uri(), None, &mut budget)
                .await
                .unwrap()
                .is_none()
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/file", listener.local_addr().unwrap());
        let serve = async {
            let (mut peer, _) = listener.accept().await.unwrap();
            assert!(peer.read(&mut [0; 512]).await.unwrap() > 0);
            // No terminating chunk. The reader must reject immediately.
            peer.write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n12\r\n1\r\n3\r\n",
            )
            .await
            .unwrap();
            std::future::pending::<()>().await;
        };
        tokio::select! {
            ()=serve=>panic!("mock returned"),
            result=timeout(Duration::from_secs(5),download_attachment_bytes(&client,&url,Some(1),&mut budget))=>{
                assert!(result.unwrap().unwrap().is_none());
            }
        }
        assert_eq!(budget, 0);
    }

    #[tokio::test]
    async fn gateway_heartbeats_continue_and_pending_media_finishes_before_resume() {
        timeout(Duration::from_secs(10), async {
            let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let media = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin = format!("ws://{}",gateway.local_addr().unwrap());
            let preflight = MockServer::start().await;
            Mock::given(method("GET")).respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"url": origin}))
            ).expect(2).mount(&preflight).await;
            let mut channel = channel();
            channel.gateway_preflight_url = Some(preflight.uri());
            let (tx, mut rx) = mpsc::channel::<ChannelMessage>(1);
            let attachment = message(8,"first",json!([{
                "filename":"a.txt","content_type":"text/plain",
                "url":format!("http://{}/a",media.local_addr().unwrap())
            }]));
            for retry in [false,true] {
                let serve = async {
                    if retry {
                        // The failed frame stays with this channel until a new
                        // listener can hand it off. No server replay is needed.
                        let (mut download,_) = media.accept().await.unwrap();
                        assert!(download.read(&mut [0;512]).await.unwrap()>0);
                        download.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await.unwrap();
                        assert_eq!(rx.recv().await.unwrap().content,"first\n\n[Attachments]\n[a.txt]\nok");
                        assert_eq!(rx.recv().await.unwrap().content,"second");
                    }
                    let (socket,_) = gateway.accept().await.unwrap();
                    let mut ws = tokio_tungstenite::accept_async(socket).await.unwrap();
                    let frame = |value:serde_json::Value| Message::Text(value.to_string().into());
                    ws.send(frame(json!({"op":10,"d":{"heartbeat_interval":25}}))).await.unwrap();
                    let first=ws.next().await.unwrap().unwrap();
                    let hello:serde_json::Value=serde_json::from_str(first.to_text().unwrap()).unwrap();
                    if retry {
                        assert_eq!(hello["op"],6);
                        assert_eq!(hello["d"]["seq"],10);
                        ws.send(frame(json!({"op":7,"d":null}))).await.unwrap();
                        return ws;
                    } else {
                        assert_eq!(hello["op"],2);
                        ws.send(frame(json!({"op":0,"s":7,"t":"READY","d":{"session_id":"fixture","resume_gateway_url":origin}}))).await.unwrap();
                    }
                    ws.send(frame(attachment.clone())).await.unwrap();
                    let (mut download,_) = media.accept().await.unwrap();
                    assert!(download.read(&mut [0;512]).await.unwrap()>0);
                    ws.send(frame(message(9,"second",json!([])))).await.unwrap();
                    ws.send(frame(json!({"op":0,"s":10,"t":"PRESENCE_UPDATE","d":{}}))).await.unwrap();
                    // The media response is deliberately withheld across two ticks.
                    let mut ticks=0;
                    while ticks<2 {
                        let packet=ws.next().await.unwrap().unwrap();
                        let v:serde_json::Value=serde_json::from_str(packet.to_text().unwrap()).unwrap();
                        if v["op"]==1 && v["d"]==10 {ticks+=1;}
                    }
                    assert!(rx.is_empty());
                    assert_eq!(channel.gateway_session.lock().sequence,Some(7));
                    download.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n").await.unwrap();
                    // Keep the gateway open until the listener returns. Otherwise
                    // a socket close can win the race with the HTTP failure.
                    ws
                };
                let (outcome,_socket)=tokio::join!(channel.listen(tx.clone()),serve);
                if let Err(ref error) = outcome {
                    assert!(error.to_string().contains("503"),"{error:?}");
                }
                assert_eq!(outcome.is_ok(),retry,"{outcome:?}");
                assert_eq!(channel.gateway_session.lock().sequence,Some(if retry {10}else{7}));
            }
        }).await.expect("Discord stopped serving heartbeats or failed to resume");
    }
}
