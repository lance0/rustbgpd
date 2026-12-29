use super::*;
use crate::{CommandTicket, ImportPolicyInstall, PeerCommand};
use rustbgpd_wire::RouteRefreshMessage;

fn tagged(tag: u32) -> PolicyChain {
    let mut statement = retention_statement(None, PolicyAction::Permit);
    statement.modifications.communities_add.push(tag);
    PolicyChain::new(vec![Policy {
        entries: vec![statement],
        default_action: PolicyAction::Permit,
    }])
}

impl World {
    pub(super) async fn policy(&mut self, input: &mut Input, export: bool) {
        let id = if export { 6 } else { 2 };
        let session = &mut self.peers.get_mut(&id).unwrap().session;
        let chain = tagged(if export { 0xfde8_0001 } else { 0xfde8_0002 });
        let (reply, accepted) = oneshot::channel();
        if export {
            let _ = session
                .handle_command(PeerCommand::UpdateExportPolicy {
                    policy: Some(Box::new(chain.clone())),
                    ticket: CommandTicket::default(),
                    reply,
                })
                .await;
            accepted.await.unwrap().unwrap();
            let (reply, done) = oneshot::channel();
            self.tx
                .send(RibUpdate::ReplacePeerExportPolicy {
                    expected_registration: None,
                    peer: session.rib_peer(),
                    export_policy: Some(chain),
                    reply,
                })
                .await
                .unwrap();
            done.await.unwrap().unwrap();
            input.export = true;
        } else {
            let _ = session
                .handle_command(PeerCommand::UpdateImportPolicy {
                    limits: None,
                    policy: Some(Box::new(chain)),
                    install: ImportPolicyInstall::Change,
                    ticket: CommandTicket::default(),
                    reply,
                })
                .await;
            accepted.await.unwrap().unwrap();
            // Supply the peer's refreshed input, not a modified RIB row.
            for (&(kind, rd, source), &version) in &input.paths {
                if source == id {
                    self.send(id, validation::update(kind, rd, id, version))
                        .await;
                }
            }
            input.import = true;
        }
    }

    pub(super) async fn drain(&mut self, enabled: bool) {
        let session = &mut self.peers.get_mut(&6).unwrap().session;
        let (reply, done) = oneshot::channel();
        let _ = session
            .handle_command(PeerCommand::UpdateGracefulShutdown {
                enabled,
                ticket: CommandTicket::default(),
                reply,
            })
            .await;
        done.await.unwrap().unwrap();
        let (reply, accepted) = oneshot::channel();
        let (done, mut finished) = oneshot::channel();
        self.tx
            .send(RibUpdate::RefreshPeerOutbound {
                peer: session.rib_peer(),
                reply,
                done: Some(done),
            })
            .await
            .unwrap();
        accepted.await.unwrap().unwrap();
        // The acceptance reply can precede all but the first page. Drive
        // the resync clock and return writer credit between replay pages.
        for _ in 0..300 {
            if finished.try_recv() != Err(oneshot::error::TryRecvError::Empty) {
                return;
            }
            let frames = capture::flush(self.peers.get_mut(&6).unwrap(), vec![]).await;
            self.seen.get_mut(&6).unwrap().record(6, frames);
            tokio::time::advance(Duration::from_millis(100)).await;
        }
        panic!("seed {} forced replay stalled", self.seed);
    }

    pub(super) async fn refresh(&mut self, id: u8, orf: bool) {
        let session = &mut self.peers.get_mut(&id).unwrap().session;
        let request = if orf {
            RouteRefreshMessage::new_with_orf(
                V4.0,
                V4.1,
                OrfPayload {
                    when_to_refresh: WhenToRefresh::Immediate,
                    groups: vec![OrfEntryGroup {
                        orf_type: OrfType::AddressPrefix,
                        entries: OrfEntries::AddressPrefix(vec![AddressPrefixOrf {
                            action: OrfAction::Add,
                            match_: OrfMatch::Permit,
                            sequence: 1,
                            min_len: 24,
                            max_len: 24,
                            prefix: Some(Prefix::V4(Ipv4Prefix::new(
                                Ipv4Addr::new(198, 18, 0, 0),
                                16,
                            ))),
                        }]),
                    }],
                },
            )
        } else {
            RouteRefreshMessage::new(VPN.0, VPN.1)
        };
        let frame = rustbgpd_wire::encode_message(&Message::RouteRefresh(request)).unwrap();
        session.read_buf.buf.extend_from_slice(&frame);
        session.process_read_buffer().await;
    }

    pub(super) async fn slow(&self, slow: bool) {
        let peer = self.peers[&6].session.rib_peer();
        self.tx
            .send(RibUpdate::PeerSlowState {
                peer,
                session_id: 1,
                slow,
            })
            .await
            .unwrap();
        let (reply, done) = oneshot::channel();
        self.tx
            .send(RibUpdate::QueryPeerUpdateGroup { peer, reply })
            .await
            .unwrap();
        assert_eq!(done.await.unwrap() == "slow_peer", slow);
    }
}
