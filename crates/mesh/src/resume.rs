use std::net::IpAddr;
use std::sync::Arc;

use concord_config::mesh::TailscaleMesh;
use serde::{Deserialize, Serialize};

use crate::claims::Claims;
use crate::digest::{Digest, Dns, Peer, Record};
use crate::slot::FrozenClaims;
use crate::tailnet::Snapshot;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Network {
    hostname: String,
    pub(crate) control_url: String,
    accept_routes: bool,
}

impl Network {
    pub(crate) fn for_resume(config: &TailscaleMesh) -> Option<Self> {
        if config.ephemeral || !config.auth_key.is_empty() || !config.exit_node.is_empty() {
            return None;
        }
        let override_url;
        let server = if config.control_url.is_empty() {
            override_url = std::env::var("TS_CONTROL_URL").unwrap_or_default();
            &override_url
        } else {
            &config.control_url
        };
        Some(Self {
            hostname: config.hostname.clone(),
            control_url: concord_common::mesh::control_server(server).to_owned(),
            accept_routes: config.accept_routes,
        })
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Resume {
    network: Network,
    #[serde(default)]
    pub(crate) node_id: String,
    local: Vec<String>,
    forward: Vec<String>,
    search: Vec<String>,
    hosts: Vec<String>,
    own: Vec<IpAddr>,
    peers: Vec<IpAddr>,
    routes: Vec<String>,
}

impl Resume {
    pub(crate) fn control_url(&self) -> &str {
        &self.network.control_url
    }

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
            node_id: digest
                .own
                .as_ref()
                .map(|p| p.id.clone())
                .unwrap_or_default(),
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
        &self,
        network: &Network,
        links: &[(IpAddr, u8)],
        mut guard: Arc<FrozenClaims>,
    ) -> Option<Arc<FrozenClaims>> {
        if &self.network != network || self.own.is_empty() {
            return None;
        }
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
        let snapshot = Snapshot {
            claims: Claims::guarded(&records, links),
            digest: records,
            reported: false,
        };
        let layers = &mut Arc::make_mut(&mut guard).layers;
        layers.retain(|layer| layer.reported && Self::capture(network, &layer.digest) != *self);
        for layer in layers.iter_mut() {
            *layer = layer.with_links(links);
        }
        layers.push(Arc::new(snapshot));
        Some(guard)
    }
}
