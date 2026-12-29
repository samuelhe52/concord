use std::net::IpAddr;
use std::sync::Arc;

use concord_config::mesh::TailscaleMesh;
use serde::{Deserialize, Serialize};

use crate::claims::Claims;
use crate::digest::{Digest, Dns, Peer, Record};
use crate::tailnet::Snapshot;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Network {
    hostname: String,
    control_url: String,
    accept_routes: bool,
}

impl Network {
    pub(crate) fn for_resume(config: &TailscaleMesh) -> Option<Self> {
        if config.ephemeral || !config.auth_key.is_empty() || !config.exit_node.is_empty() {
            return None;
        }
        Some(Self {
            hostname: config.hostname.clone(),
            control_url: config.control_url.clone(),
            accept_routes: config.accept_routes,
        })
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Resume {
    network: Network,
    local: Vec<String>,
    forward: Vec<String>,
    search: Vec<String>,
    hosts: Vec<String>,
    own: Vec<IpAddr>,
    peers: Vec<IpAddr>,
    routes: Vec<String>,
}

pub(crate) struct Restored {
    pub(crate) saved: Arc<Resume>,
    pub(crate) snapshot: Arc<Snapshot>,
}

impl Resume {
    pub(crate) fn capture(network: &Network, digest: &Digest) -> Self {
        let dns = &digest.dns;
        let hosts = digest
            .own
            .iter()
            .chain(&digest.peers)
            .map(|peer| peer.dns_name.clone())
            .chain(dns.extra.iter().map(|record| record.name.clone()))
            .filter(|host| !host.is_empty())
            .collect();
        Self {
            network: network.clone(),
            local: dns.local.clone(),
            forward: dns.forward.clone(),
            search: dns.search.clone(),
            hosts,
            own: digest
                .own
                .iter()
                .flat_map(|peer| peer.addrs.iter().copied())
                .collect(),
            peers: digest
                .peers
                .iter()
                .flat_map(|peer| peer.addrs.iter().copied())
                .collect(),
            routes: digest
                .peers
                .iter()
                .flat_map(|peer| peer.routes.iter().cloned())
                .collect(),
        }
    }

    pub(crate) fn restore(
        self: Arc<Self>,
        network: &Network,
        links: &[(IpAddr, u8)],
    ) -> Option<Restored> {
        if &self.network != network || self.own.is_empty() {
            return None;
        }
        let snapshot = self.snapshot(links);
        (!snapshot.claims.is_empty()).then_some(Restored {
            saved: self,
            snapshot,
        })
    }

    pub(crate) fn snapshot(&self, links: &[(IpAddr, u8)]) -> Arc<Snapshot> {
        let records = Digest {
            own: Some(Peer {
                addrs: self.own.clone(),
                ..Peer::default()
            }),
            peers: vec![Peer {
                addrs: self.peers.clone(),
                routes: self.routes.clone(),
                ..Peer::default()
            }],
            dns: Dns {
                local: self.local.clone(),
                forward: self.forward.clone(),
                search: self.search.clone(),
                extra: self
                    .hosts
                    .iter()
                    .map(|name| Record {
                        name: name.clone(),
                        ..Record::default()
                    })
                    .collect(),
            },
            ..Digest::default()
        };
        Arc::new(Snapshot {
            claims: Claims::from_records(&records, links),
            ..Snapshot::default()
        })
    }
}
