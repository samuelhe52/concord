use super::*;
use crate::remembered::SuffixStore;
use crate::resume::Network;
use crate::testing::{AdmissionProbe, Tracked};
use concord_common::mesh::{NameClaimOutcome, resolve_name_claim};

const MAP: &str = r#"{
    "state":"Running",
    "self":{"id":"s","addrs":["100.64.0.1"]},
    "peers":[{"dns_name":"phone.home.example","addrs":["100.64.0.2","fd7a:115c:a1e0::2"],
              "routes":["192.0.2.0/24"]}],
    "dns":{"search":["home.example"],"local":["home.example"],"forward":["corp.example"]}
}"#;
const WAIT: Duration = Duration::from_secs(3);

fn config() -> TailscaleMesh {
    TailscaleMesh {
        hostname: "phone".into(),
        accept_routes: true,
        ..Default::default()
    }
}

fn joined(digest: &str) -> Arc<MemStateFile> {
    let file = Arc::new(MemStateFile::default());
    let mut node = Tailnet::from_store(SuffixStore::open_for_test(file.clone())).with_network(
        Network::for_resume(&TailscaleMesh {
            control_url: crate::resume::default_control_url(),
            ..config()
        }),
    );
    let _ = node.plan_update(digest, &[]).unwrap();
    assert!(node.plan_resume().unwrap().commit());
    file
}

fn mesh(tracked: &Tracked, starts: &Arc<AtomicUsize>, digest: &'static str) -> Arc<Mesh> {
    let starts = starts.clone();
    let starter: NodeStarter = Arc::new(move |start, tasks, _cancel| {
        starts.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            let (launch, bridge) = Launch::spawn_with(start, &tasks, |_| {
                Ok(ManagedNode::Stub {
                    _guard: Box::new(()),
                    sent_packets: None,
                    dns: None,
                })
            })?;
            bridge.event(Event::Addrs(r#"{"ipv4":"100.64.0.1"}"#));
            bridge.event(Event::Netmap(digest));
            Ok(launch)
        })
    });
    let mut mesh = Mesh::with_starter(test_platform(), tracked.tasks.clone(), starter);
    Arc::get_mut(&mut mesh).unwrap().host = concord_config::Platform::Ios;
    mesh
}

async fn start_with(
    mesh: &Arc<Mesh>,
    file: Arc<MemStateFile>,
) -> (Arc<dyn MeshClaims>, Arc<dyn Outbound>) {
    let staged = mesh
        .stage(&config(), Path::new("tailnet"), &[], Some(file))
        .await
        .unwrap();
    let spec = staged.token.into_spec(test_env(), SockOpts::default());
    assert_eq!(
        mesh.reconcile(ReconcileGoal::ConfigureStopped(spec)).await,
        ReconcileOutcome::Applied
    );
    assert_eq!(
        mesh.reconcile(ReconcileGoal::StartCurrent).await,
        ReconcileOutcome::Applied
    );
    (staged.claims, staged.outbound)
}

async fn active(mesh: &Arc<Mesh>) -> (Arc<dyn MeshClaims>, Arc<dyn Outbound>) {
    let handles = start_with(mesh, joined(MAP)).await;
    let status = mesh.status().await;
    assert_eq!(status.state, MeshState::OnDemand);
    assert_eq!(status.pending_routes, ["192.0.2.0/24"]);
    assert!(status.peers.is_empty());
    handles
}

async fn finish(mesh: &Mesh, tracked: Tracked) {
    mesh.stop().await;
    tracked.token.cancel();
    tracked.tracker.close();
    tracked.tracker.wait().await;
}

#[tokio::test]
async fn saved_names_wake_one_node_and_never_authorize_a_withdrawn_answer() {
    let tracked = Tracked::new();
    let starts = Arc::default();
    let mesh = mesh(
        &tracked,
        &starts,
        r#"{"state":"Running","self":{"addrs":["100.64.0.1"]}}"#,
    );
    let (claims, _) = active(&mesh).await;
    let resolve = |host| resolve_name_claim(&*claims, host, WAIT);
    assert_eq!(resolve("public.example").await, NameClaimOutcome::NotMine);
    assert_eq!(claims.name("phone"), NameClaim::Guarded);
    assert_eq!(claims.name("db.corp.example"), NameClaim::Guarded);
    assert_eq!(starts.load(Ordering::SeqCst), 0);
    let (short, fqdn) = tokio::join!(resolve("phone"), resolve("phone.home.example"));
    assert_eq!(
        (short, fqdn),
        (NameClaimOutcome::Withdrawn, NameClaimOutcome::Withdrawn)
    );
    assert!(mesh.status().await.pending_routes.is_empty());
    assert_eq!(starts.load(Ordering::SeqCst), 1);
    finish(&mesh, tracked).await;
}

#[tokio::test]
async fn a_failed_wake_keeps_the_old_subnets_in_the_tunnel() {
    let tracked = Tracked::new();
    let starter: NodeStarter =
        Arc::new(|_, _, _| Box::pin(async { Err(io::Error::other("library missing")) }));
    let platform = Arc::new(crate::testing::TestPlatform::default());
    let local = "192.0.2.7".parse().unwrap();
    lock(&platform.links).push((local, 24));
    let mut mesh = Mesh::with_starter(platform.clone(), tracked.tasks.clone(), starter);
    Arc::get_mut(&mut mesh).unwrap().host = concord_config::Platform::Ios;
    let (claims, _) = start_with(&mesh, joined(MAP)).await;
    mesh.wake().unwrap();
    tokio::time::timeout(WAIT, async {
        let mut events = mesh.watch();
        while mesh.status().await.state != MeshState::Failed {
            events.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    assert!(mesh.status().await.pending_routes.is_empty());
    lock(&platform.links).clear();
    mesh.link_changed();
    assert_eq!(mesh.status().await.pending_routes, ["192.0.2.0/24"]);
    assert!(claims.subnet(local).is_some());
    lock(&platform.links).push((local, 24));
    mesh.link_changed();
    assert!(claims.subnet(local).is_none());
    finish(&mesh, tracked).await;
}

#[tokio::test]
async fn a_link_change_during_wake_teardown_reaches_the_failed_view() {
    let tracked = Tracked::new();
    let platform = Arc::new(crate::testing::TestPlatform::default());
    let mut mesh = mesh(&tracked, &Arc::default(), MAP);
    Arc::get_mut(&mut mesh).unwrap().platform = platform.clone();
    let (claims, _) = active(&mesh).await;
    mesh.wake().unwrap();
    let slot = mesh.inner.active.load_full();
    let attempt = slot
        .declare_teardown(TeardownEvent::Admin {
            target: ClosingTarget::Failed,
            reason: Some(ExitReason::StartFailed("startup failed".into())),
        })
        .unwrap();
    let local = "192.0.2.7".parse().unwrap();
    lock(&platform.links).push((local, 24));
    mesh.refresh_pending_routes();
    attempt.revoke();
    slot.finish_close(attempt.id);
    let status = mesh.status().await;
    assert_eq!(status.state, MeshState::Failed);
    assert!(status.pending_routes.is_empty());
    assert!(claims.subnet(local).is_none());
    finish(&mesh, tracked).await;
}

#[tokio::test]
async fn first_subnet_datagram_waits_for_the_new_stack() {
    let tracked = Tracked::new();
    let starts = Arc::default();
    let mesh = mesh(&tracked, &starts, MAP);
    let (claims, outbound) = active(&mesh).await;
    assert!(claims.addr("fd7a:115c:a1e0::2".parse().unwrap()).is_some());
    assert!(claims.subnet("192.0.2.7".parse().unwrap()).is_some());
    let env = test_env();
    let cx = DialCx::new(&env, Initiator::Direct, None);
    let dst = Address::new("192.0.2.7", 53);
    let session = tokio::time::timeout(WAIT, outbound.associate(&cx, &dst))
        .await
        .unwrap()
        .unwrap();
    drop(session);
    assert_eq!(starts.load(Ordering::SeqCst), 1);
    finish(&mesh, tracked).await;
}

#[tokio::test]
async fn stopped_demand_is_discarded_and_management_can_wake_a_restart() {
    let tracked = Tracked::new();
    let starts = Arc::default();
    let mesh = mesh(&tracked, &starts, MAP);
    let _ = active(&mesh).await;
    mesh.wake().unwrap();
    mesh.stop().await;
    assert!(mesh.wake().is_err());
    mesh.reconcile(ReconcileGoal::StartCurrent).await;
    assert_eq!(mesh.status().await.state, MeshState::OnDemand);
    assert_eq!(starts.load(Ordering::SeqCst), 0);
    mesh.wake().unwrap();
    mesh.wake().unwrap();
    tokio::time::timeout(WAIT, async {
        let mut events = mesh.watch();
        while mesh.status().await.state != MeshState::Running {
            events.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    assert_eq!(starts.load(Ordering::SeqCst), 1);
    finish(&mesh, tracked).await;
}

#[tokio::test]
async fn inbound_ports_start_the_node_on_boot_and_when_enabled_later() {
    const NO_ROUTES: &str = r#"{
        "state":"Running","self":{"addrs":["100.64.0.1"]},"peers":[{"addrs":["100.64.0.2"]}]
    }"#;
    for boot in [true, false] {
        let tracked = Tracked::new();
        let starts = Arc::default();
        let mesh = mesh(&tracked, &starts, NO_ROUTES);
        let probe = Arc::new(AdmissionProbe::default());
        let file = joined(MAP);
        let stage = || {
            stage_spec(
                &mesh,
                config(),
                "tailnet".into(),
                vec![],
                Some(file.clone()),
            )
        };
        let goal = if boot {
            ReconcileGoal::ConfigureStopped(stage().await)
        } else {
            mesh.reconcile(ReconcileGoal::EnsureRunning(stage().await))
                .await;
            assert_eq!(mesh.status().await.state, MeshState::OnDemand);
            ReconcileGoal::EnsureRunning(stage().await)
        };
        mesh.prepare(goal)
            .await
            .unwrap()
            .with_inbound(probe.inbound(&[53]))
            .apply();
        if boot {
            mesh.reconcile(ReconcileGoal::StartCurrent).await;
            assert_eq!(mesh.status().await.pending_routes, ["192.0.2.0/24"]);
        }
        tokio::time::timeout(WAIT, async {
            let mut events = mesh.watch();
            while probe.open() == 0 {
                events.changed().await.unwrap();
            }
        })
        .await
        .unwrap();
        assert_eq!(starts.load(Ordering::SeqCst), 1);
        finish(&mesh, tracked).await;
    }
}

#[tokio::test]
async fn changed_authority_or_routing_preferences_need_a_fresh_map_before_use() {
    for mut config in [
        TailscaleMesh {
            control_url: "https://new.example".into(),
            ..config()
        },
        TailscaleMesh {
            accept_routes: false,
            ..config()
        },
        TailscaleMesh {
            auth_key: "test-key".into(),
            ..config()
        },
        TailscaleMesh {
            exit_node: "gateway".into(),
            ..config()
        },
    ] {
        let tracked = Tracked::new();
        let starts = Arc::default();
        let mesh = mesh(&tracked, &starts, MAP);
        let runtime_exit = std::mem::take(&mut config.exit_node);
        let mut spec = stage_spec(&mesh, config, "tailnet".into(), vec![], Some(joined(MAP))).await;
        if !runtime_exit.is_empty() {
            spec.update_exit_node(&runtime_exit);
        }
        mesh.reconcile(ReconcileGoal::EnsureRunning(spec)).await;
        let status = mesh.status().await;
        assert_ne!(status.state, MeshState::OnDemand);
        assert!(status.pending_routes.is_empty());
        finish(&mesh, tracked).await;
    }
}

#[tokio::test]
async fn a_running_map_keeps_the_old_routes_until_the_stack_is_ready() {
    let tracked = Tracked::new();
    let bridge = Arc::new(Mutex::new(None));
    let holder = bridge.clone();
    let starter: NodeStarter = Arc::new(move |start, tasks, _cancel| {
        let holder = holder.clone();
        Box::pin(async move {
            let (launch, bridge) = Launch::spawn_with(start, &tasks, |_| {
                Ok(ManagedNode::Stub {
                    _guard: Box::new(()),
                    sent_packets: None,
                    dns: None,
                })
            })?;
            bridge.event(Event::Netmap(
                r#"{
                    "state":"Running","self":{"id":"s","addrs":["100.64.0.1"]},
                    "peers":[{"dns_name":"new.example","addrs":["100.64.0.3"],"routes":["198.51.100.0/24"]}]
                }"#,
            ));
            *lock(&holder) = Some(bridge);
            Ok(launch)
        })
    });
    let mut mesh = Mesh::with_starter(test_platform(), tracked.tasks.clone(), starter);
    Arc::get_mut(&mut mesh).unwrap().host = concord_config::Platform::Ios;
    let (claims, _) = active(&mesh).await;
    mesh.wake().unwrap();
    tokio::time::timeout(WAIT, async {
        let mut events = mesh.watch();
        while mesh.status().await.state != MeshState::Running {
            events.changed().await.unwrap();
        }
        assert_eq!(mesh.status().await.pending_routes, ["192.0.2.0/24"]);
        assert!(claims.has_subnets());
        mesh.stop().await;
        mesh.reconcile(ReconcileGoal::StartCurrent).await;
        assert_eq!(
            mesh.status().await.pending_routes,
            ["192.0.2.0/24", "198.51.100.0/24"]
        );
        assert_eq!(claims.name("new.example"), NameClaim::Guarded);
        assert_eq!(claims.name("phone"), NameClaim::Guarded);
        mesh.wake().unwrap();
        while mesh.status().await.state != MeshState::Running {
            events.changed().await.unwrap();
        }
        lock(&bridge)
            .take()
            .unwrap()
            .event(Event::Addrs(r#"{"ipv4":"100.64.0.1"}"#));
        while !mesh.status().await.pending_routes.is_empty() {
            events.changed().await.unwrap();
        }
        mesh.stop().await;
        mesh.reconcile(ReconcileGoal::StartCurrent).await;
        assert_eq!(mesh.status().await.state, MeshState::OnDemand);
        assert_eq!(mesh.status().await.pending_routes, ["198.51.100.0/24"]);
        assert_eq!(claims.name("phone"), NameClaim::No);
    })
    .await
    .unwrap();
    finish(&mesh, tracked).await;
}

#[tokio::test]
async fn saved_routes_leave_current_local_links_alone_and_follow_link_changes() {
    let tracked = Tracked::new();
    let starts = Arc::default();
    let mut mesh = mesh(&tracked, &starts, MAP);
    let platform = Arc::new(crate::testing::TestPlatform::default());
    let link = ("192.0.2.8".parse().unwrap(), 26);
    lock(&platform.links).push(link);
    Arc::get_mut(&mut mesh).unwrap().platform = platform.clone();
    let (claims, _) = start_with(&mesh, joined(MAP)).await;
    let local = "192.0.2.7".parse().unwrap();
    assert!(claims.subnet(local).is_none());
    assert!(mesh.status().await.pending_routes.is_empty());
    lock(&platform.links).clear();
    mesh.refresh_pending_routes();
    assert!(claims.subnet(local).is_some());
    assert_eq!(mesh.status().await.pending_routes, ["192.0.2.0/24"]);
    lock(&platform.links).push(link);
    mesh.link_changed();
    assert!(claims.subnet(local).is_none());
    assert_eq!(mesh.status().await.state, MeshState::OnDemand);
    assert_eq!(starts.load(Ordering::SeqCst), 0);
    finish(&mesh, tracked).await;
}

#[tokio::test]
async fn a_routing_cache_from_another_node_cannot_defer_the_login_flow() {
    let tracked = Tracked::new();
    let starts = Arc::default();
    let mesh = mesh(&tracked, &starts, r#"{"state":"NeedsLogin"}"#);
    let stale = joined(&MAP.replace(r#""id":"s""#, r#""id":"previous""#));
    let _ = start_with(&mesh, stale).await;
    assert_ne!(mesh.status().await.state, MeshState::OnDemand);
    tokio::time::timeout(WAIT, async {
        let mut events = mesh.watch();
        while mesh.status().await.state != MeshState::NeedsLogin {
            events.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    assert_eq!(starts.load(Ordering::SeqCst), 1);
    finish(&mesh, tracked).await;
}

#[tokio::test]
async fn an_unseen_tailnet_ipv6_address_wakes_for_validation_without_claiming_cgnat() {
    let tracked = Tracked::new();
    let starts = Arc::default();
    let mesh = mesh(&tracked, &starts, MAP);
    let (claims, outbound) = active(&mesh).await;
    let unseen = "fd7a:115c:a1e0:1::7".parse().unwrap();
    assert!(claims.addr(unseen).is_some());
    assert!(claims.addr("100.64.0.9".parse().unwrap()).is_none());
    assert!(claims.addr("fd7a:115c:a1e1::1".parse().unwrap()).is_none());
    let env = test_env();
    let cx = DialCx::new(&env, Initiator::Direct, None);
    let dst = Address::new("fd7a:115c:a1e0:1::7", 53);
    assert!(
        tokio::time::timeout(WAIT, outbound.associate(&cx, &dst))
            .await
            .unwrap()
            .is_err()
    );
    assert_eq!(starts.load(Ordering::SeqCst), 1);
    assert!(claims.addr(unseen).is_none());
    finish(&mesh, tracked).await;
}
