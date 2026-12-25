use std::time::{Duration, Instant};

use super::model::{
    ConfiguredNode, CpuHistory, DisplayNodeIdentity, LoginIdentity, MetricView, NodeMetricCache,
    NodeRole, ResourceValues, SortDirection, SortKey, SortRow, aggregate_cpu, aggregate_disk,
    aggregate_memory, aggregate_network, aggregate_power, display_node_identities, sort_rows,
};
use super::{apply_monitor_row, job_targets_node, update_visible_nodes};
use macluster_metrics::unavailable;
use macluster_protocol::types::{JobRecord, MetricSnapshot};
use macluster_protocol::{control::NodeMonitorRow, identifiers::NodeId};
use std::collections::{BTreeMap, HashMap};

fn metric(cpu: Option<f64>, max: Option<f64>, power: Option<(f64, &str)>) -> MetricSnapshot {
    let mut value = unavailable(1, "fixture");
    value.cpu_percent = cpu;
    value.cpu_max_percent = max;
    if let Some((watts, scope)) = power {
        value.power_watts = Some(watts);
        value.power_scope = Some(scope.to_owned());
    }
    value
}

fn job_record(state: &str, assigned_node: Option<&str>, pinned_node: Option<&str>) -> JobRecord {
    serde_json::from_value(serde_json::json!({
        "id": 1001,
        "spec": {
            "queue": "mini01",
            "node": pinned_node,
            "name": "node-task-count",
            "cwd": "/share",
            "stdout_path": "",
            "stderr_path": "",
            "walltime_secs": null,
            "env": {},
            "snapshot": null
        },
        "state": state,
        "node": assigned_node,
        "created_unix_ms": 0,
        "started_unix_ms": null,
        "finished_unix_ms": null,
        "exit_code": null,
        "end_reason": null,
        "snapshot_sync_pending": false,
        "log_sync_pending": false,
        "waiting_reason": null
    }))
    .unwrap()
}

#[test]
fn node_task_counts_include_active_and_node_pinned_pending_jobs() {
    let running = job_record("RUNNING", Some("mini01-a"), None);
    let pinned_pending = job_record("PENDING", None, Some("mini01-a"));
    let unpinned_pending = job_record("PENDING", None, None);

    assert!(job_targets_node(&running, "mini01-a"));
    assert!(job_targets_node(&pinned_pending, "mini01-a"));
    assert!(!job_targets_node(&pinned_pending, "mini01-b"));
    assert!(!job_targets_node(&unpinned_pending, "mini01-a"));
}

#[test]
fn startup_checks_are_observational_only() {
    assert_eq!(
        super::startup_observation(true, true),
        super::StartupObservation::AgentUpdatePending
    );
    assert_eq!(
        super::startup_observation(false, true),
        super::StartupObservation::LocalPowerUnavailable
    );
    assert_eq!(
        super::startup_observation(false, false),
        super::StartupObservation::Continue
    );
    assert_eq!(
        super::startup_status_message(super::StartupValidation::UpdatePending),
        None
    );
    assert_eq!(
        super::startup_status_message(super::StartupValidation::Builds),
        None
    );
    assert!(
        super::startup_status_message(super::StartupValidation::NodeMaintenancePending).is_some()
    );
}

#[test]
fn controller_monitor_request_latency_reaches_node_details() {
    let received_at = Instant::now();
    let row = NodeMonitorRow {
        node_id: NodeId::new("worker-a").unwrap(),
        metrics: metric(Some(50.0), Some(800.0), None),
        age_ms: Some(0),
        request_latency_ms: Some(87),
        consecutive_failures: 0,
        stale: false,
        confirmed_offline: false,
        agent_responding: None,
        sample_error: None,
        running_tasks: 0,
        waiting_tasks: 0,
        processes: None,
        process_age_ms: None,
        process_stale: false,
        process_error: None,
    };
    let mut metrics = BTreeMap::new();
    let mut processes = BTreeMap::new();
    let mut histories = BTreeMap::new();
    let mut sample_latency = HashMap::new();

    apply_monitor_row(
        &mut metrics,
        &mut processes,
        &mut histories,
        &mut sample_latency,
        "worker-a",
        &row,
        received_at,
        true,
    );

    assert_eq!(
        sample_latency.get("worker-a"),
        Some(&Duration::from_millis(87))
    );
}

#[test]
fn login_compute_identity_is_merged_by_machine_uuid_once() {
    let login = LoginIdentity {
        host: "192.0.2.2".into(),
        machine_uuid: Some("login-uuid".into()),
    };
    let nodes = vec![
        ConfiguredNode {
            id: "mini01-c".into(),
            host: "192.0.2.2".into(),
            machine_uuid: Some("login-uuid".into()),
            queues: vec!["mini01".into()],
            local_transport: false,
        },
        ConfiguredNode {
            id: "mini01-a".into(),
            host: "192.0.2.1".into(),
            machine_uuid: Some("mini-uuid".into()),
            queues: vec!["mini01".into()],
            local_transport: false,
        },
    ];

    let rows = display_node_identities(&login, &nodes, None);

    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].id, "mini01-a");
    let local = rows.iter().find(|row| row.id == "mini01-c").unwrap();
    assert_eq!(local.role, NodeRole::LoginCompute);
    assert_eq!(local.host, "192.0.2.2");
}

#[test]
fn queue_filter_keeps_out_of_queue_login_separate() {
    let login = LoginIdentity {
        host: "192.0.2.2".into(),
        machine_uuid: Some("login-uuid".into()),
    };
    let nodes = vec![
        ConfiguredNode {
            id: "mini01-c".into(),
            host: "192.0.2.2".into(),
            machine_uuid: Some("login-uuid".into()),
            queues: vec!["other".into()],
            local_transport: true,
        },
        ConfiguredNode {
            id: "mini01-a".into(),
            host: "192.0.2.1".into(),
            machine_uuid: Some("mini-uuid".into()),
            queues: vec!["mini01".into()],
            local_transport: false,
        },
    ];

    let rows = display_node_identities(&login, &nodes, Some("mini01"));

    assert_eq!(rows.len(), 2);
    let login_row = rows.iter().find(|row| row.id == "@login").unwrap();
    assert_eq!(login_row.role, NodeRole::Login);
    assert!(!rows.iter().any(|row| row.id == "mini01-c"));
    assert!(rows.iter().any(|row| row.id == "mini01-a"));
}

#[test]
fn login_without_compute_membership_stays_separate_in_full_cluster_view() {
    let login = LoginIdentity {
        host: "192.0.2.2".into(),
        machine_uuid: Some("login-uuid".into()),
    };
    let nodes = vec![ConfiguredNode {
        id: "login-01".into(),
        host: "192.0.2.2".into(),
        machine_uuid: Some("login-uuid".into()),
        queues: Vec::new(),
        local_transport: true,
    }];

    let rows = display_node_identities(&login, &nodes, None);

    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, "@login");
    assert_eq!(rows[0].role, NodeRole::Login);
    assert!(!rows[0].compute_member);
}

#[test]
fn one_shot_monitor_returns_managed_login_and_excludes_storage_transport() {
    use macluster_core::config::ClusterConfig;

    let config = ClusterConfig::parse(
        "[cluster]\nname = \"test\"\nlogin_node = \"login\"\ndefault_queue = \"mini01\"\nshared_root = \"/Users/Shared/macluster\"\nshare_uuid = \"00000000-0000-4000-8000-000000000001\"\nstorage_server = \"login\"\nprotocol_version = 1\n\n[queues.mini01]\nnodes = []\nscheduler = \"fifo\"\n\n[nodes.login]\nhost = \"192.0.2.1\"\ntransport = \"local\"\nmachine_uuid = \"01234567-89ab-cdef-0123-456789abcdef\"\nexecution_uid = 501\n\n[nodes.nas-01]\nhost = \"192.0.2.20\"\ntransport = \"storage\"\n",
    )
    .unwrap();

    let (_, nodes) = super::sample_one_shot(&config, None);

    assert_eq!(
        nodes
            .iter()
            .map(|(id, _, _)| id.as_str())
            .collect::<Vec<_>>(),
        ["login"]
    );
}

#[test]
fn tui_identity_discovery_excludes_storage_transport_nodes() {
    use macluster_core::config::ClusterConfig;

    let config = ClusterConfig::parse(
        "[cluster]\nname = \"test\"\nlogin_node = \"login\"\ndefault_queue = \"default\"\nshared_root = \"/Users/Shared/macluster\"\nshare_uuid = \"00000000-0000-4000-8000-000000000001\"\nstorage_server = \"login\"\nprotocol_version = 1\n\n[queues.default]\nnodes = [\"worker\"]\nscheduler = \"fifo\"\n\n[nodes.login]\nhost = \"192.0.2.1\"\ntransport = \"local\"\nmachine_uuid = \"01234567-89ab-cdef-0123-456789abcdef\"\nexecution_uid = 501\n\n[nodes.worker]\nhost = \"192.0.2.2\"\ntransport = \"ssh\"\nroles = [\"compute\"]\n\n[nodes.nas-01]\nhost = \"192.0.2.20\"\ntransport = \"storage\"\n",
    )
    .unwrap();

    let identities = super::configured_node_identities(&config);
    let ids = identities
        .iter()
        .map(|node| node.id.as_str())
        .collect::<Vec<_>>();

    assert_eq!(ids, ["login", "worker"]);
}

#[test]
fn synthetic_login_key_cannot_collide_with_a_configured_node_id() {
    let login = LoginIdentity {
        host: "localhost".into(),
        machine_uuid: None,
    };
    let nodes = vec![ConfiguredNode {
        id: "login".into(),
        host: "192.0.2.9".into(),
        machine_uuid: None,
        queues: vec!["mini01".into()],
        local_transport: false,
    }];

    let rows = display_node_identities(&login, &nodes, None);

    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].id, "@login");
    assert_eq!(rows[1].id, "login");
    assert_ne!(rows[0].id, rows[1].id);
}

#[test]
fn transient_power_failure_keeps_age_and_error_without_extending_validity() {
    let started = Instant::now();
    let mut cache = NodeMetricCache::default();
    let mut good = metric(Some(10.0), Some(800.0), Some((12.0, "System")));
    good.power_age_ms = Some(2_000);
    cache.apply_success(good, started);
    for second in [4, 10, 30, 59] {
        let mut next = metric(Some(20.0), Some(800.0), None);
        next.errors
            .insert("power".into(), "socket timed out".into());
        cache.apply_success(next, started + Duration::from_secs(second));
        let MetricView::Available { snapshot, .. } =
            cache.view_at(started + Duration::from_secs(second))
        else {
            panic!("missing sample")
        };
        assert_eq!(snapshot.cpu_percent, Some(20.0));
        if second <= 58 {
            assert_eq!(snapshot.power_watts, Some(12.0));
            assert_eq!(snapshot.power_age_ms, Some((second + 2) * 1000));
            assert!(snapshot.errors["power"].contains("socket timed out"));
        } else {
            assert!(snapshot.power_watts.is_none());
        }
    }
}

#[test]
fn failed_request_keeps_last_sample_and_marks_it_stale_by_age() {
    let started = Instant::now();
    let mut cache = NodeMetricCache::default();
    cache.apply_success(metric(Some(77.0), Some(800.0), None), started);
    cache.apply_error("SSH timeout".into());

    match cache.view_at(started + Duration::from_secs(5)) {
        MetricView::Available {
            snapshot, stale, ..
        } => {
            assert_eq!(snapshot.cpu_percent, Some(77.0));
            assert!(!stale);
        }
        other => panic!("expected retained sample, got {other:?}"),
    }
    match cache.view_at(started + Duration::from_secs(6)) {
        MetricView::Available {
            snapshot, stale, ..
        } => {
            assert_eq!(snapshot.cpu_percent, Some(77.0));
            assert!(stale);
        }
        other => panic!("expected stale retained sample, got {other:?}"),
    }
}

#[test]
fn mtop_keeps_failed_nodes_through_the_offline_grace_period() {
    let sampled_at = Instant::now();
    let identities = vec![
        DisplayNodeIdentity {
            id: "@login".into(),
            host: "127.0.0.1".into(),
            role: NodeRole::Login,
            queues: Vec::new(),
            compute_member: false,
        },
        DisplayNodeIdentity {
            id: "worker-a".into(),
            host: "192.0.2.2".into(),
            role: NodeRole::Compute,
            queues: vec!["q".into()],
            compute_member: true,
        },
        DisplayNodeIdentity {
            id: "worker-b".into(),
            host: "192.0.2.3".into(),
            role: NodeRole::Compute,
            queues: vec!["q".into()],
            compute_member: true,
        },
        DisplayNodeIdentity {
            id: "worker-c".into(),
            host: "192.0.2.4".into(),
            role: NodeRole::Compute,
            queues: vec!["q".into()],
            compute_member: true,
        },
    ];
    let mut login_cache = NodeMetricCache::default();
    login_cache.apply_success(metric(Some(15.0), Some(800.0), None), sampled_at);
    login_cache.apply_error("login sample failed".into());
    let mut worker_cache = NodeMetricCache::default();
    worker_cache.apply_success(metric(Some(20.0), Some(800.0), None), sampled_at);
    worker_cache.apply_error("SSH timeout".into());
    let mut healthy_cache = NodeMetricCache::default();
    healthy_cache.apply_success(metric(Some(25.0), Some(800.0), None), sampled_at);
    let mut initial_failure_cache = NodeMetricCache::default();
    initial_failure_cache.apply_error("initial SSH timeout".into());
    let initial_failure_at = Instant::now();
    let mut caches = BTreeMap::from([
        ("@login".into(), login_cache),
        ("worker-a".into(), worker_cache),
        ("worker-b".into(), healthy_cache),
        ("worker-c".into(), initial_failure_cache),
    ]);
    let mut state = super::ui::AppState::empty("all queues");

    update_visible_nodes(
        &mut state,
        &identities,
        &caches,
        &BTreeMap::new(),
        &BTreeMap::new(),
        initial_failure_at + Duration::from_millis(1),
    );
    assert_eq!(
        state.nodes.len(),
        3,
        "retain a node's last sample during the reconnect grace period"
    );
    assert!(
        state
            .nodes
            .iter()
            .any(|node| node.identity.id == "worker-a")
    );
    state.selected_id = Some("worker-a".into());

    caches
        .get_mut("worker-a")
        .unwrap()
        .apply_error("SSH timeout".into());
    let retry_at = initial_failure_at + Duration::from_millis(2);
    update_visible_nodes(
        &mut state,
        &identities,
        &caches,
        &BTreeMap::new(),
        &BTreeMap::new(),
        retry_at,
    );
    assert!(
        state
            .nodes
            .iter()
            .any(|node| node.identity.id == "worker-a")
    );

    caches
        .get_mut("worker-a")
        .unwrap()
        .apply_error("SSH timeout".into());
    let expired_at = Instant::now() + Duration::from_secs(31);
    caches
        .get_mut("worker-b")
        .unwrap()
        .apply_success(metric(Some(25.0), Some(800.0), None), expired_at);
    update_visible_nodes(
        &mut state,
        &identities,
        &caches,
        &BTreeMap::new(),
        &BTreeMap::new(),
        expired_at,
    );
    assert_eq!(
        state
            .nodes
            .iter()
            .map(|node| node.identity.id.as_str())
            .collect::<Vec<_>>(),
        ["@login", "worker-b"]
    );
    assert_eq!(
        state.selected_id.as_deref(),
        Some("worker-a"),
        "hiding a disconnected node must not move the details selection"
    );
    assert_eq!(
        state.selected().map(|node| node.identity.id.as_str()),
        Some("worker-a"),
        "the offline node's details should remain available"
    );
    assert!(state.selected_is_offline());

    caches
        .get_mut("worker-a")
        .unwrap()
        .apply_success(metric(Some(35.0), Some(800.0), None), expired_at);
    update_visible_nodes(
        &mut state,
        &identities,
        &caches,
        &BTreeMap::new(),
        &BTreeMap::new(),
        expired_at,
    );
    assert_eq!(state.nodes.len(), 3, "show the node again after recovery");
    assert_eq!(state.selected_id.as_deref(), Some("worker-a"));
    assert!(!state.selected_is_offline());
}

#[test]
fn sort_keeps_unknown_and_stale_values_last_even_descending() {
    let mut rows = vec![
        SortRow::new(
            "b",
            ResourceValues {
                fresh: true,
                cpu_percent: Some(100.0),
                cpu_max_percent: Some(800.0),
                ..Default::default()
            },
        ),
        SortRow::new(
            "a",
            ResourceValues {
                fresh: false,
                cpu_percent: Some(700.0),
                cpu_max_percent: Some(800.0),
                ..Default::default()
            },
        ),
        SortRow::new("c", ResourceValues::default()),
    ];

    sort_rows(&mut rows, SortKey::Cpu, SortDirection::Descending);

    assert_eq!(
        rows.iter().map(|row| row.id.as_str()).collect::<Vec<_>>(),
        ["b", "a", "c"]
    );
}

#[test]
fn power_keeps_its_longer_freshness_window_after_cpu_values_stale() {
    let mut rows = vec![
        SortRow::new(
            "low-power",
            ResourceValues {
                fresh: false,
                power_fresh: true,
                power_watts: Some(8.0),
                power_scope: Some("SoC".into()),
                ..Default::default()
            },
        ),
        SortRow::new(
            "high-power",
            ResourceValues {
                fresh: false,
                power_fresh: true,
                power_watts: Some(18.0),
                power_scope: Some("SoC".into()),
                ..Default::default()
            },
        ),
    ];

    sort_rows(&mut rows, SortKey::Power, SortDirection::Descending);

    assert_eq!(rows[0].id, "high-power");
    assert_eq!(rows[1].id, "low-power");
}

#[test]
fn cpu_history_keeps_gaps_and_resets_when_capacity_changes() {
    let start = Instant::now();
    let mut history = CpuHistory::default();
    history.record(start, Some(120.0), Some(800.0));
    history.record(start + Duration::from_secs(1), None, Some(800.0));

    assert_eq!(history.points().len(), 2);
    assert_eq!(history.points()[1].percent, None);

    history.record(start + Duration::from_secs(2), Some(50.0), Some(1200.0));

    assert_eq!(history.points().len(), 1);
    assert_eq!(history.points()[0].percent, Some(50.0));
}

#[test]
fn pool_cpu_shows_partial_coverage_and_power_is_grouped_by_scope() {
    let rows = [
        ResourceValues {
            fresh: true,
            cpu_percent: Some(100.0),
            cpu_max_percent: Some(800.0),
            power_watts: Some(8.0),
            power_scope: Some("SoC".into()),
            power_fresh: true,
            ..Default::default()
        },
        ResourceValues {
            fresh: true,
            cpu_percent: None,
            cpu_max_percent: None,
            power_watts: Some(2.0),
            power_scope: Some("CPU".into()),
            power_fresh: true,
            ..Default::default()
        },
        ResourceValues {
            fresh: false,
            cpu_percent: Some(400.0),
            cpu_max_percent: Some(800.0),
            power_watts: Some(9.0),
            power_scope: Some("SoC".into()),
            power_fresh: false,
            ..Default::default()
        },
    ];

    let cpu = aggregate_cpu(&rows);
    let power = aggregate_power(&rows);

    assert_eq!(cpu.cpu_percent, Some(100.0));
    assert_eq!(cpu.valid_nodes, 1);
    assert_eq!(cpu.total_nodes, 3);
    assert_eq!(power.len(), 2);
    assert_eq!(power["CPU"].watts, 2.0);
    assert_eq!(power["SoC"].watts, 8.0);
}

#[test]
fn pool_memory_disk_and_network_sum_only_fresh_complete_pairs() {
    let rows = [
        ResourceValues {
            fresh: true,
            memory_used_bytes: Some(4),
            memory_total_bytes: Some(8),
            disk_read_bytes_per_sec: Some(2.0),
            disk_write_bytes_per_sec: Some(1.0),
            nfs_read_bytes_per_sec: Some(3.0),
            nfs_write_bytes_per_sec: Some(4.0),
            network_rx_bytes_per_sec: Some(4.0),
            network_tx_bytes_per_sec: Some(3.0),
            ..Default::default()
        },
        ResourceValues {
            fresh: true,
            disk_read_bytes_per_sec: Some(0.0),
            disk_write_bytes_per_sec: Some(5.0),
            network_rx_bytes_per_sec: Some(1.0),
            network_tx_bytes_per_sec: Some(4.0),
            ..Default::default()
        },
        ResourceValues {
            fresh: false,
            memory_used_bytes: Some(100),
            memory_total_bytes: Some(100),
            disk_read_bytes_per_sec: Some(100.0),
            disk_write_bytes_per_sec: Some(100.0),
            network_rx_bytes_per_sec: Some(100.0),
            network_tx_bytes_per_sec: Some(100.0),
            ..Default::default()
        },
    ];

    let memory = aggregate_memory(&rows);
    let disk = aggregate_disk(&rows);
    let network = aggregate_network(&rows);

    assert_eq!((memory.used_bytes, memory.total_bytes), (Some(4), Some(8)));
    assert_eq!((memory.valid_nodes, memory.total_nodes), (1, 3));
    assert_eq!(
        (disk.read_bytes_per_sec, disk.write_bytes_per_sec),
        (Some(5.0), Some(10.0))
    );
    assert_eq!(
        (network.rx_bytes_per_sec, network.tx_bytes_per_sec),
        (Some(5.0), Some(7.0))
    );
    assert_eq!((network.valid_nodes, network.total_nodes), (2, 3));
}

#[test]
fn memory_aggregate_sums_compressed_and_swap_across_valid_rows_only() {
    let rows = vec![
        ResourceValues {
            fresh: true,
            memory_used_bytes: Some(8),
            memory_total_bytes: Some(16),
            memory_compressed_bytes: Some(2),
            swap_used_bytes: Some(1),
            ..Default::default()
        },
        ResourceValues {
            fresh: true,
            memory_used_bytes: Some(4),
            memory_total_bytes: Some(16),
            memory_compressed_bytes: Some(3),
            swap_used_bytes: None,
            ..Default::default()
        },
        ResourceValues {
            fresh: false,
            memory_used_bytes: Some(100),
            memory_total_bytes: Some(100),
            memory_compressed_bytes: Some(50),
            swap_used_bytes: Some(50),
            ..Default::default()
        },
    ];

    let memory = aggregate_memory(&rows);
    assert_eq!(memory.used_bytes, Some(12));
    assert_eq!(memory.total_bytes, Some(32));
    assert_eq!(memory.compressed_bytes, Some(5));
    assert_eq!(memory.swap_used_bytes, Some(1));
    assert_eq!((memory.valid_nodes, memory.total_nodes), (2, 3));
}
