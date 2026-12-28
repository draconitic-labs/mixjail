//! A client for Nym's exits, the IP packet routers.
//!
//! The one in nym-sdk 4.0.0 delivers strictly in order, so a message lost on
//! the way back holds up every later one until 8 MiB has piled up. Nym's next
//! release gives up on a gap after 1.5 seconds (nymtech/nym#7400). IP copes
//! with loss and reordering by itself, so this client never waits: it passes
//! packets on as they arrive.

use nym_ip_packet_requests::codec::MultiIpPacketCodec;
use nym_ip_packet_requests::response_helpers::{
    handle_ipr_response, parse_connect_response, parse_connect_response_v10, MixnetMessageOutcome,
};
use nym_ip_packet_requests::{best_supported_version, v10, v9};
use nym_lp_data::packet::frame::{LpFrame, LpFrameKind, SphinxStreamFrameAttributes, SphinxStreamMsgType};
use nym_sdk::ip_packet_client::discovery::{get_best_ipr, lookup_node_version};
use nym_sdk::mixnet::{IncludedSurbs, MixnetClient, MixnetMessageSender, Recipient};
use std::net::Ipv4Addr;
use std::time::Duration;
use tokio::time::timeout;

/// Each packet carries paid return envelopes for the exit's answers. They
/// take up room in the packet, so few go with each one and more at the start.
const ENVELOPES_AT_START: u32 = 10;
const ENVELOPES: u32 = 2;

pub struct Exit {
    client: MixnetClient,
    to: Recipient,
    stream: u64,
    version: u8,
    sent: u32,
    pub address: Ipv4Addr,
    pub counts: Counts,
}

/// Messages that came back, against how many the exit has numbered.
#[derive(Default, Clone, Copy)]
pub struct Counts {
    pub arrived: u32,
    pub numbered: u32,
    pub late: u32,
}

fn text(e: impl std::fmt::Display) -> String {
    e.to_string()
}

impl Exit {
    pub async fn join(wanted: Option<&str>) -> Result<Exit, String> {
        let urls = nym_sdk::NymNetworkDetails::new_mainnet().nym_api_urls();
        let directory = nym_http_api_client::ClientBuilder::new_with_fronted_urls(urls).and_then(|b| b.build()).map_err(text)?;
        let (to, release) = match wanted {
            Some(address) => {
                let to: Recipient = address.parse().map_err(|e| format!("bad exit address: {e}"))?;
                (to, lookup_node_version(&directory, to.gateway()).await.map_err(text)?)
            }
            None => get_best_ipr(directory).await.map_err(text)?,
        };
        let (request, id) = v10::new_connect_request(None);
        let client = MixnetClient::connect_new().await.map_err(text)?;
        let mut exit = Exit { client, to, stream: id, version: v10::VERSION, sent: 0, address: Ipv4Addr::UNSPECIFIED, counts: Counts::default() };
        exit.frame(SphinxStreamMsgType::Open, 0, Vec::new(), ENVELOPES_AT_START).await?;
        if best_supported_version(&release) == Some(v10::VERSION) {
            exit.data(request.to_bytes().map_err(text)?, ENVELOPES_AT_START).await?;
            let answer = exit.answer(|body| {
                let r = v10::response::IpPacketResponse::from_bytes(body).ok()?;
                (r.id() == Some(id)).then(|| parse_connect_response_v10(r).map(|s| s.ips.ipv4).map_err(text))
            });
            if let Ok(address) = timeout(Duration::from_secs(15), answer).await {
                exit.address = address?;
                return Ok(exit);
            }
        }
        // The directory can be ahead of what a node really runs.
        exit.version = v9::VERSION;
        let (request, id) = v9::new_connect_request(None);
        exit.data(request.to_bytes().map_err(text)?, ENVELOPES_AT_START).await?;
        exit.address = exit
            .answer(|body| {
                let r = v9::response::IpPacketResponse::from_bytes(body).ok()?;
                (r.id() == Some(id)).then(|| parse_connect_response(r).map(|ips| ips.ipv4).map_err(text))
            })
            .await?;
        Ok(exit)
    }

    /// Waits for the message that `read` recognises.
    async fn answer<T>(&mut self, read: impl Fn(&[u8]) -> Option<Result<T, String>>) -> Result<T, String> {
        loop {
            let version = self.version;
            let bodies = self.bodies().await?;
            if let Some(found) = bodies.iter().filter(|b| b.first() == Some(&version)).find_map(|b| read(b)) {
                return found;
            }
        }
    }

    pub async fn send(&mut self, packet: &[u8]) -> Result<(), String> {
        let bundle = MultiIpPacketCodec::bundle_one_packet(packet.to_vec().into());
        let request = if self.version == v10::VERSION { v10::new_data_request(bundle).to_bytes() } else { v9::new_data_request(bundle).to_bytes() };
        self.data(request.map_err(text)?, ENVELOPES).await
    }

    /// Safe to cancel: messages wait in the client until they are taken.
    pub async fn receive(&mut self) -> Result<Vec<Vec<u8>>, String> {
        let mut packets = Vec::new();
        for body in self.bodies().await? {
            match handle_ipr_response(&body) {
                Some(MixnetMessageOutcome::IpPackets(list)) => packets.extend(list.iter().map(|p| p.to_vec())),
                Some(MixnetMessageOutcome::Disconnect) => return Err("the exit ended the connection".into()),
                None => {}
            }
        }
        Ok(packets)
    }

    async fn data(&mut self, body: Vec<u8>, envelopes: u32) -> Result<(), String> {
        let number = self.sent;
        self.sent += 1;
        self.frame(SphinxStreamMsgType::Data, number, body, envelopes).await
    }

    async fn frame(&self, msg_type: SphinxStreamMsgType, sequence_num: u32, body: Vec<u8>, envelopes: u32) -> Result<(), String> {
        let head = SphinxStreamFrameAttributes { stream_id: self.stream, msg_type, sequence_num };
        let frame = LpFrame::new_stream(head, body).to_bytes();
        self.client.send_message(self.to, frame, IncludedSurbs::Amount(envelopes)).await.map_err(text)
    }

    async fn bodies(&mut self) -> Result<Vec<Vec<u8>>, String> {
        let messages = self.client.wait_for_messages().await.ok_or("the mixnet client stopped")?;
        let mut bodies = Vec::new();
        for m in messages {
            let Ok(frame) = LpFrame::decode(&m.message) else { continue };
            if frame.kind() != LpFrameKind::SphinxStream {
                continue;
            }
            let Ok(head) = SphinxStreamFrameAttributes::parse(&frame.header.frame_attributes) else { continue };
            if head.stream_id != self.stream || head.msg_type != SphinxStreamMsgType::Data {
                continue;
            }
            self.counts.arrived += 1;
            if head.sequence_num < self.counts.numbered {
                self.counts.late += 1;
            }
            self.counts.numbered = self.counts.numbered.max(head.sequence_num + 1);
            bodies.push(frame.content.to_vec());
        }
        Ok(bodies)
    }

    pub async fn leave(self) {
        self.client.disconnect().await;
    }
}
