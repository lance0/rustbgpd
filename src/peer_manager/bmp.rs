//! BMP configuration follows the acknowledged snapshot, never a trial. The
//! manager owns TCP generations. Configuration acceptance never waits for monitoring.
use rustbgpd_bmp::manager::CollectorUpdate;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use rustbgpd_bmp::{
    BmpCollectorSpec, BmpControlEvent, BmpDumpRequest, BmpEvent, BmpLocRibConfig, BmpManager,
    BmpMonitorFilter, BmpPostDumpRequest, BmpVersion,
};
use rustbgpd_rib::RibUpdate;
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::task::JoinHandle;
use tracing::warn;

use super::{PeerHandle, PeerManager};
use crate::config::{BmpConfig, BmpMonitorView};

pub(super) struct Runtime {
    wanted: Option<BmpConfig>,
    active: BmpMonitorFilter,
    work: Option<Work>,
    events: mpsc::Sender<BmpEvent>,
    loc_loss: Arc<Notify>,
    post_loss: Arc<Notify>,
    pub(super) updates: mpsc::Sender<CollectorUpdate>,
    control: mpsc::Sender<BmpControlEvent>,
    task: JoinHandle<()>,
}

fn views(monitors: impl Iterator<Item = BmpMonitorView>) -> BmpMonitorFilter {
    let mut filter = BmpMonitorFilter {
        rib_in_pre: false,
        ..Default::default()
    };
    for view in monitors {
        match view {
            BmpMonitorView::RibInPre => filter.rib_in_pre = true,
            BmpMonitorView::RibInPost => filter.rib_in_post = true,
            BmpMonitorView::RibOutPost => filter.rib_out_post = true,
            BmpMonitorView::LocRib => filter.loc_rib = true,
        }
    }
    filter
}

fn all_views(config: Option<&BmpConfig>) -> BmpMonitorFilter {
    views(
        config
            .into_iter()
            .flat_map(|bmp| &bmp.collectors)
            .flat_map(|c| c.monitor.iter().copied()),
    )
}

fn collectors(config: Option<&BmpConfig>) -> Vec<BmpCollectorSpec> {
    let Some(config) = config else {
        return Vec::new();
    };
    let (sys_name, sys_descr) = crate::effective_bmp_initiation_strings(config);
    config
        .collectors
        .iter()
        .map(|c| BmpCollectorSpec {
            address: c.address.clone(),
            reconnect_interval: c.reconnect_interval,
            filter: views(c.monitor.iter().copied()),
            version: if c.version == 4 {
                BmpVersion::V4
            } else {
                BmpVersion::V3
            },
            sys_name: sys_name.clone(),
            sys_descr: sys_descr.clone(),
            // Include admission settings and the configured ordering of views.
            identity: serde_json::to_string(c)
                .expect("BMP collector has only JSON scalar and list fields"),
        })
        .collect()
}

impl Runtime {
    fn launch(owner: &PeerManager, queries: mpsc::Sender<RibUpdate>) -> Self {
        let (events, rx) = mpsc::channel(4096);
        let (control, control_rx) = mpsc::channel(256);
        let (updates, update_rx) = mpsc::channel(1);
        let (loc, mut loc_rx) = mpsc::channel::<BmpDumpRequest>(8);
        let (post, mut post_rx) = mpsc::channel::<BmpPostDumpRequest>(8);
        let loc_queries = queries.clone();
        tokio::spawn(async move {
            while let Some(request) = loc_rx.recv().await {
                if loc_queries
                    .send(RibUpdate::QueryBmpLocRibDump {
                        cursor: request.cursor,
                        started_at: request.started_at,
                        reply: request.reply,
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        tokio::spawn(async move {
            while let Some(request) = post_rx.recv().await {
                if queries
                    .send(RibUpdate::QueryBmpInPostDump {
                        neighbors: request.neighbors,
                        connections: request.connections,
                        cursor: request.cursor,
                        reply: request.reply,
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        let manager = BmpManager::new(rx, control_rx, Vec::new(), owner.metrics.clone())
            .with_loc_rib(
                BmpLocRibConfig {
                    local_asn: owner.local_asn,
                    router_id: owner.router_id,
                    open_pdu: rustbgpd_rib::bmp_sync::loc_rib_open_pdu(
                        owner.local_asn,
                        owner.router_id,
                    ),
                },
                loc,
            )
            .with_rib_in_post(post)
            .with_live_collectors(control.clone(), update_rx)
            .with_collector_status(owner.bmp_status.clone());
        Self {
            wanted: None,
            active: all_views(None),
            work: None,
            events,
            loc_loss: manager.loc_rib_loss_signal(),
            post_loss: manager.rib_in_post_loss_signal(),
            updates,
            control,
            task: tokio::spawn(manager.run()),
        }
    }
}

// The peer manager owns and polls one switch alongside its other work. Replacing
// the future cancels unsent requests. Already admitted commands stay ordered on
// each actor's FIFO, so a superseding switch must repeat *every* stage.
type Work = std::pin::Pin<Box<dyn Future<Output = Step> + Send + Sync>>;

#[derive(Clone, Copy)]
pub(super) enum Step {
    InstallSessions,
    Done,
}

pub(super) async fn progress(runtime: &mut Option<Box<Runtime>>) -> Step {
    match runtime.as_mut().and_then(|runtime| runtime.work.as_mut()) {
        Some(work) => work.await,
        None => std::future::pending().await,
    }
}

/// Ask until the answer is yes. A late answer still counts: a repeated request
/// would wait behind the first one, so a receiver that stays slower than any
/// limit would never finish the switch. Ask again only after a refusal or a
/// dropped reply.
async fn retry<F: Future<Output = bool>>(stage: &'static str, mut attempt: impl FnMut() -> F) {
    let mut warned = false;
    loop {
        let mut answer = std::pin::pin!(attempt());
        let early = tokio::time::timeout(Duration::from_secs(5), &mut answer).await;
        if early == Ok(true) {
            return;
        }
        if !warned {
            warn!(
                stage,
                "BMP collector switch is still running; waiting for this step"
            );
            warned = true;
        }
        if early.is_err() && answer.await {
            return;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

async fn reconcile(
    updates: &mpsc::Sender<CollectorUpdate>,
    target: &[BmpCollectorSpec],
    retire_only: bool,
) {
    retry("collectors", || async {
        let (reply, ack) = oneshot::channel();
        updates
            .send(CollectorUpdate {
                target: target.to_vec(),
                retire_only,
                reply,
            })
            .await
            .is_ok()
            && ack.await.is_ok()
    })
    .await;
}

impl PeerManager {
    pub(crate) fn with_live_bmp(mut self, queries: mpsc::Sender<RibUpdate>) -> Self {
        self.bmp_queries = Some(queries);
        self
    }

    pub(crate) fn with_bmp_collector_status(
        mut self,
        status: rustbgpd_bmp::BmpCollectorStatusHandle,
    ) -> Self {
        self.bmp_status = status;
        self
    }

    // New sessions take the active views, not a staged config or a source
    // change still waiting behind routes in the RIB. The sweep below includes
    // every session admitted while the RIB was catching up.
    pub(super) fn active_bmp_views(&self) -> BmpMonitorFilter {
        if self.bmp_queries.is_none() {
            return all_views(self.current_config.bmp.as_ref());
        }
        self.bmp_runtime
            .as_ref()
            .map_or_else(|| all_views(None), |runtime| runtime.active)
    }

    pub(super) fn publish_bmp(&mut self) {
        let Some(queries) = &self.bmp_queries else {
            return;
        };
        let next = self
            .current_config
            .bmp
            .as_ref()
            .filter(|c| !c.collectors.is_empty());
        if self.bmp_runtime.as_ref().and_then(|r| r.wanted.as_ref()) == next {
            return;
        }
        if self.bmp_runtime.is_none() {
            self.bmp_runtime = Some(Box::new(Runtime::launch(self, queries.clone())));
        }
        let runtime = self
            .bmp_runtime
            .as_mut()
            .expect("started before publication");
        let old = runtime.active;
        let new = all_views(next);
        let superseded = runtime.work.is_some();
        let enabled = next.is_some();
        let sessions = superseded
            || enabled != self.bmp_tx.is_some()
            || old.rib_in_pre != new.rib_in_pre
            || old.rib_in_post != new.rib_in_post
            || old.rib_out_post != new.rib_out_post;
        let sources =
            superseded || old.loc_rib != new.loc_rib || old.rib_in_post != new.rib_in_post;
        let retire = superseded || sessions || sources;
        runtime.wanted = next.cloned();
        if !sessions {
            runtime.active = new;
        }
        self.metrics.set_bmp_switch_pending(true);
        let updates = runtime.updates.clone();
        let target = collectors(next);
        let rib = self.rib_tx.clone();
        let events = runtime.events.clone();
        let loc = runtime.loc_loss.clone();
        let post = runtime.post_loss.clone();
        runtime.work = Some(Box::pin(async move {
            // Retire consumers before disabling a tap. Keep survivors, and
            // never subscribe a new collector before its sources are ready.
            // This also lists the new ones, so that they show as disconnected.
            if retire {
                reconcile(&updates, &target, true).await;
            }
            if sources {
                retry("RIB", || async {
                    let (reply, ack) = oneshot::channel();
                    let update = RibUpdate::SetBmpSources {
                        loc_rib: new.loc_rib.then(|| (events.clone(), loc.clone())),
                        rib_in_post: new.rib_in_post.then(|| (events.clone(), post.clone())),
                        reply,
                    };
                    rib.send(update).await.is_ok() && ack.await.is_ok()
                })
                .await;
            }
            if sessions {
                return Step::InstallSessions;
            }
            if enabled {
                reconcile(&updates, &target, false).await;
            }
            Step::Done
        }));
    }

    pub(super) fn advance_bmp(&mut self, step: Step) {
        let runtime = self
            .bmp_runtime
            .as_mut()
            .expect("only active runtime can advance");
        if matches!(step, Step::Done) {
            runtime.work = None;
            self.metrics.set_bmp_switch_pending(false);
            return;
        }
        let new = all_views(runtime.wanted.as_ref());
        let enabled = runtime.wanted.is_some();
        let toggled = enabled != self.bmp_tx.is_some();
        runtime.active = new;
        let updates = runtime.updates.clone();
        let target = collectors(runtime.wanted.as_ref());
        if toggled {
            self.bmp_tx = enabled.then(|| runtime.events.clone());
            self.reset_bmp_exclusions(enabled);
        }
        let mut switches = Vec::with_capacity(self.peers.len());
        for peer in self.peers.values_mut() {
            peer.transport_config.bmp_rib_in_pre = new.rib_in_pre;
            peer.transport_config.bmp_rib_in_post = new.rib_in_post;
            peer.transport_config.bmp_rib_out = new.rib_out_post;
        }
        for (key, peer) in &self.peers {
            if self.left_out_of_bmp(key) {
                continue;
            }
            if enabled && toggled {
                self.metrics.seed_bmp_peer_source_drops(&key.label());
            }
            for handle in
                std::iter::once(peer.handle()).chain(peer.pending_inbound.iter().map(|p| &p.handle))
            {
                let tx = self.bmp_tx.clone();
                let commands = handle.commands_sender();
                switches.push(async move {
                    retry("session", || async {
                        tokio::select! {
                            () = commands.closed() => true,
                            result = PeerHandle::set_bmp_views_with(&commands, tx.clone(), new) => result.is_ok() || commands.is_closed(),
                        }
                    }).await;
                });
            }
        }
        self.bmp_runtime.as_mut().expect("active runtime").work = Some(Box::pin(async move {
            futures::future::join_all(switches).await;
            if enabled {
                reconcile(&updates, &target, false).await;
            }
            Step::Done
        }));
    }

    fn reset_bmp_exclusions(&mut self, enabled: bool) {
        self.bmp_excluded.clear();
        if enabled {
            // Keep the oldest current session at a shared address. Refusing
            // collectors have already failed preflight for a pair.
            let mut holders = std::collections::HashMap::new();
            for (key, peer) in &self.peers {
                if key.vrf.is_some()
                    || !matches!(key.address, std::net::IpAddr::V6(ip) if ip.is_unicast_link_local())
                {
                    continue;
                }
                let holder = holders
                    .entry(key.address)
                    .or_insert((peer.session_id(), key));
                if holder.1 != key {
                    let excluded = if peer.session_id() < holder.0 {
                        std::mem::replace(holder, (peer.session_id(), key)).1
                    } else {
                        key
                    };
                    self.bmp_excluded.insert(excluded.clone());
                    self.metrics.record_bmp_identity_conflict(true);
                }
            }
        }
        self.publish_bmp_excluded_metric();
    }

    pub(super) async fn shutdown_bmp(&mut self) {
        let Some(mut runtime) = self.bmp_runtime.take() else {
            return;
        };
        runtime.work = None;
        self.metrics.set_bmp_switch_pending(false);
        let drain = async {
            let _ = runtime.control.send(BmpControlEvent::Shutdown).await;
            if let Err(error) = (&mut runtime.task).await {
                warn!(%error, "BMP manager failed");
            }
        };
        if tokio::time::timeout(Duration::from_secs(3), drain)
            .await
            .is_err()
        {
            warn!("BMP shutdown timed out");
            runtime.task.abort();
        }
    }
}
