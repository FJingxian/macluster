use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use macluster_protocol::types::JobRecord;
use ratatui::{Terminal, backend::TestBackend, layout::Rect, style::Color};

use super::processes::ProcessSort;
use super::{
    model::{DisplayNodeIdentity, MetricView, NodeRole, SortKey, aggregate_power},
    processes::{ProcessInfo, ProcessView},
    ui::{
        AppState, InputAction, LayoutMode, UiNode, disk_capacity_columns, handle_key,
        handle_key_with_node_page_size, job_label, layout_mode, logical_cpu_columns,
        node_page_size, power_text, render, render_process_table, resources,
    },
};

fn rendered_lines(width: u16, height: u16, state: &AppState) -> Vec<String> {
    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
    terminal.draw(|frame| render(frame, state)).unwrap();
    terminal
        .backend()
        .buffer()
        .content()
        .chunks(width as usize)
        .map(|line| line.iter().map(|cell| cell.symbol()).collect::<String>())
        .collect()
}

fn job_record(
    id: u64,
    state: &str,
    assigned_node: Option<&str>,
    pinned_node: Option<&str>,
) -> JobRecord {
    serde_json::from_value(serde_json::json!({
        "id": id,
        "spec": {
            "queue": "mini01",
            "node": pinned_node,
            "name": "layout-test",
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
fn tui_requires_both_terminals_and_no_one_shot_mode() {
    assert!(super::should_use_tui(false, false, true, true, false));
    assert!(!super::should_use_tui(true, false, true, true, false));
    assert!(!super::should_use_tui(false, true, true, true, false));
    assert!(!super::should_use_tui(false, false, false, true, false));
    assert!(!super::should_use_tui(false, false, true, false, false));
    assert!(!super::should_use_tui(false, false, true, true, true));
}

#[test]
fn renderer_handles_wide_medium_compact_and_small_terminals() {
    for (width, height, expected) in [
        (160, 40, LayoutMode::Wide),
        (120, 30, LayoutMode::Medium),
        (80, 24, LayoutMode::Compact),
        (79, 20, LayoutMode::Compact),
    ] {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        let state = AppState::empty("mini01");
        terminal.draw(|frame| render(frame, &state)).unwrap();
        assert_eq!(layout_mode(Rect::new(0, 0, width, height)), expected);
    }
}

#[test]
fn disconnected_selected_node_remains_in_details_and_is_labeled_offline() {
    let identity = |id: &str, role| DisplayNodeIdentity {
        id: id.into(),
        host: format!("{id}.local"),
        role,
        queues: vec!["default".into()],
        compute_member: true,
    };
    let node = |id: &str, role| UiNode {
        identity: identity(id, role),
        metrics: MetricView::Unavailable {
            reason: "SSH timeout".into(),
        },
        jobs: Vec::new(),
        cpu_history: Vec::new(),
        last_error: Some("SSH timeout".into()),
        processes: ProcessView::Loading,
    };
    let mut state = AppState::empty("default");
    state.nodes = vec![node("@login", NodeRole::Login)];
    state.selected_id = Some("default-001".into());
    state.selected_detail = Some(node("default-001", NodeRole::Compute));

    assert!(state.selected_is_offline());
    assert_eq!(
        state
            .selected()
            .map(|selected| selected.identity.id.as_str()),
        Some("default-001")
    );
    let compact = rendered_lines(120, 24, &state).join("\n");
    assert!(compact.contains("default-001"), "details: {compact}");
    assert!(
        compact.contains("OFFLINE · reconnecting"),
        "details: {compact}"
    );

    state.expanded = true;
    let expanded = rendered_lines(160, 40, &state).join("\n");
    assert!(expanded.contains("default-001"), "details: {expanded}");
    assert!(
        expanded.contains("OFFLINE · reconnecting"),
        "details: {expanded}"
    );

    state.select_delta(1);
    assert_eq!(state.selected_id.as_deref(), Some("@login"));
    assert!(!state.selected_is_offline());
}

#[test]
fn stale_monitor_samples_keep_known_nodes_and_last_totals_visible() {
    let mut snapshot = macluster_metrics::unavailable(1, "fixture");
    snapshot.cpu_percent = Some(200.0);
    snapshot.cpu_max_percent = Some(800.0);

    let node = |id: &str| UiNode {
        identity: DisplayNodeIdentity {
            id: id.into(),
            host: format!("{id}.local"),
            role: NodeRole::Compute,
            queues: vec!["default".into()],
            compute_member: true,
        },
        metrics: MetricView::Available {
            snapshot: snapshot.clone(),
            age: std::time::Duration::from_secs(90),
            stale: true,
        },
        jobs: Vec::new(),
        cpu_history: Vec::new(),
        last_error: None,
        processes: ProcessView::Loading,
    };

    let mut state = AppState::empty("default");
    state.nodes = vec![node("default-001"), node("default-002")];
    state.selected_id = Some("default-001".into());

    let screen = rendered_lines(160, 40, &state).join("\n");
    assert!(
        screen.contains("2/2 compute nodes known"),
        "stale samples must not look like offline nodes: {screen}"
    );
    assert!(
        screen.contains("CPU% 400/1600"),
        "the last complete totals should remain visible: {screen}"
    );
    assert!(
        screen.contains("Stale 90s"),
        "the summary must identify stale data explicitly: {screen}"
    );
}

#[test]
fn expanded_resource_panel_fits_a_100_column_terminal() {
    let mut snapshot = macluster_metrics::unavailable(1, "fixture");
    snapshot.cpu_percent = Some(125.0);
    snapshot.cpu_max_percent = Some(800.0);
    snapshot.logical_cpu_percent = Some(vec![0.0, 10.0, 20.0, 30.0, 40.0, 50.0, 60.0, 70.0]);
    let mut state = AppState::empty("mini01");
    state.selected_id = Some("mini01-a".into());
    state.expanded = true;
    state.nodes.push(super::ui::UiNode {
        identity: DisplayNodeIdentity {
            id: "mini01-a".into(),
            host: "192.0.2.11".into(),
            role: NodeRole::Compute,
            queues: vec!["mini01".into()],
            compute_member: true,
        },
        metrics: MetricView::Available {
            snapshot,
            age: std::time::Duration::ZERO,
            stale: false,
        },
        jobs: Vec::new(),
        cpu_history: Vec::new(),
        last_error: None,
        processes: ProcessView::Loading,
    });

    let screen = rendered_lines(100, 24, &state).join("\n");
    assert!(screen.contains("RESOURCES"), "details: {screen:?}");
    assert!(screen.contains("TOP"), "details: {screen:?}");
    assert!(screen.contains("C1"), "details: {screen:?}");

    if let MetricView::Available { snapshot, .. } = &mut state.nodes[0].metrics {
        snapshot.chip_label = Some("Apple M1 Pro (6+2)".into());
    }
    let chip_screen = rendered_lines(100, 24, &state).join("\n");
    assert!(
        chip_screen.contains("Apple M1 Pro (6+2)"),
        "details: {chip_screen:?}"
    );
    assert!(
        !chip_screen.contains("RESOURCES"),
        "chip title should replace RESOURCES: {chip_screen:?}"
    );
}

#[test]
fn expanded_resource_panel_fits_80x24_with_adaptive_gauges() {
    let mut snapshot = macluster_metrics::unavailable(1, "fixture");
    snapshot.cpu_percent = Some(325.0);
    snapshot.cpu_max_percent = Some(1200.0);
    snapshot.logical_cpu_percent = Some(vec![
        5.0, 15.0, 25.0, 35.0, 45.0, 55.0, 65.0, 75.0, 85.0, 95.0, 10.0, 20.0,
    ]);
    snapshot.memory_used_bytes = Some(12 * 1024 * 1024 * 1024);
    snapshot.memory_total_bytes = Some(16 * 1024 * 1024 * 1024);
    snapshot.gpu_percent = Some(42.0);
    snapshot.gpu_age_ms = Some(0);
    snapshot.power_watts = Some(18.4);
    snapshot.power_scope = Some("System".into());
    snapshot.power_age_ms = Some(0);
    snapshot.cpu_temp_celsius = Some(61.2);
    snapshot.fan_speed_rpm = Some(2400.0);
    snapshot.system_disk_capacity = Some(macluster_protocol::types::DiskCapacity {
        mount_point: "/".into(),
        used_bytes: 128 * 1024_u64.pow(3),
        total_bytes: 512 * 1024_u64.pow(3),
    });
    snapshot.external_disk_capacities = vec![
        macluster_protocol::types::DiskCapacity {
            mount_point: "/Volumes/archive".into(),
            used_bytes: 2 * 1024_u64.pow(4),
            total_bytes: 4 * 1024_u64.pow(4),
        },
        macluster_protocol::types::DiskCapacity {
            mount_point: "/Volumes/data".into(),
            used_bytes: 3 * 1024_u64.pow(3),
            total_bytes: 8 * 1024_u64.pow(3),
        },
    ];
    let mut state = AppState::empty("mini01");
    state.selected_id = Some("mini01-a".into());
    state.expanded = true;
    state.nodes.push(super::ui::UiNode {
        identity: DisplayNodeIdentity {
            id: "mini01-a".into(),
            host: "192.0.2.11".into(),
            role: NodeRole::Compute,
            queues: vec!["mini01".into()],
            compute_member: true,
        },
        metrics: MetricView::Available {
            snapshot,
            age: std::time::Duration::ZERO,
            stale: false,
        },
        jobs: Vec::new(),
        cpu_history: Vec::new(),
        last_error: None,
        processes: ProcessView::Loading,
    });

    let lines = rendered_lines(80, 24, &state);
    let screen = lines.join("\n");
    assert!(screen.contains("RESOURCES"), "details: {screen}");
    assert!(
        lines
            .iter()
            .any(|line| line.contains("TOP") && line.contains("RESOURCES")),
        "TOP and RESOURCES must remain side by side: {screen}"
    );
    assert!(
        !screen.contains("RESOURCES · CPU") && !screen.contains("12 logical"),
        "the redundant CPU summary row should be omitted: {screen}"
    );
    let first_cores = lines
        .iter()
        .find(|line| line.contains("C1"))
        .unwrap_or_else(|| panic!("first CPU row missing: {screen}"));
    assert!(
        first_cores.contains("C2"),
        "processor labels should share a row: {first_cores}"
    );
    assert!(
        !screen.contains("CPU0"),
        "compact processor labels must use C1..Cn: {screen}"
    );
    let memory_gpu = lines
        .iter()
        .find(|line| !line.contains("NODE") && line.contains("MEM") && line.contains("GPU"))
        .unwrap_or_else(|| panic!("MEM and GPU should share a row: {screen}"));
    assert!(
        memory_gpu.contains('━') || memory_gpu.contains('█'),
        "{memory_gpu}"
    );
    let sensors = lines
        .iter()
        .find(|line| line.contains("POWER") && line.contains("TEMP") && line.contains("FAN"))
        .unwrap_or_else(|| panic!("sensor values should share a row: {screen}"));
    assert!(sensors.contains("18.4"), "{sensors}");
    assert!(sensors.contains("61.2"), "{sensors}");
    assert!(sensors.contains("2400"), "{sensors}");
    assert!(
        screen.contains("SYS DISK"),
        "system disk row missing: {screen}"
    );
    let external = lines
        .iter()
        .find(|line| line.contains("archive"))
        .unwrap_or_else(|| panic!("external disk gauge missing: {screen}"));
    assert!(external.contains('━') || external.contains('█'));
}

#[test]
fn resource_bar_columns_adapt_to_available_width() {
    assert_eq!(logical_cpu_columns(80, 12), 5);
    assert!(logical_cpu_columns(160, 12) > logical_cpu_columns(80, 12));
    assert_eq!(disk_capacity_columns(80, 4), 2);
    assert_eq!(disk_capacity_columns(160, 4), 4);
}

#[test]
fn node_columns_expand_in_priority_order_as_width_allows() {
    let mut state = AppState::empty("mini01");
    state.nodes.push(super::ui::UiNode {
        identity: DisplayNodeIdentity {
            id: "mini01-a".into(),
            host: "192.0.2.11".into(),
            role: NodeRole::Compute,
            queues: vec!["mini01".into()],
            compute_member: true,
        },
        metrics: MetricView::Loading,
        jobs: Vec::new(),
        cpu_history: Vec::new(),
        last_error: None,
        processes: Default::default(),
    });

    for (width, expected, hidden) in [
        (
            70,
            vec!["NODE", "RUN/WAIT", "CPU%", "MEM(GiB)", "GPU%", "I/O(R/W)"],
            "NET(down/up)",
        ),
        (
            80,
            vec![
                "NODE",
                "RUN/WAIT",
                "CPU%",
                "MEM(GiB)",
                "GPU%",
                "I/O(R/W)",
                "NET(down/up)",
                "POWER",
            ],
            "TEMP",
        ),
        (
            88,
            vec![
                "NODE",
                "RUN/WAIT",
                "CPU%",
                "MEM(GiB)",
                "GPU%",
                "I/O(R/W)",
                "NET(down/up)",
                "POWER",
                "TEMP",
            ],
            "QUEUES",
        ),
        (
            100,
            vec![
                "NODE",
                "RUN/WAIT",
                "CPU%",
                "MEM(GiB)",
                "GPU%",
                "I/O(R/W)",
                "NET(down/up)",
                "POWER",
                "TEMP",
                "QUEUES",
                "AGE",
            ],
            "",
        ),
    ] {
        let lines = rendered_lines(width, 24, &state);
        let header = lines
            .iter()
            .find(|line| line.contains("NODE") && line.contains("CPU"))
            .unwrap_or_else(|| panic!("node header missing at width {width}: {lines:?}"));
        let positions = expected
            .iter()
            .map(|label| {
                header
                    .find(label)
                    .unwrap_or_else(|| panic!("{label} missing at width {width}: {header:?}"))
            })
            .collect::<Vec<_>>();
        assert!(
            positions.windows(2).all(|pair| pair[0] < pair[1]),
            "column order at width {width}: {header:?}"
        );
        if !hidden.is_empty() {
            assert!(
                !header.contains(hidden),
                "{hidden} should wait for more width at {width}: {header:?}"
            );
        }
    }
}

#[test]
fn metric_units_are_in_headers_and_table_values_are_compact() {
    let mut snapshot = macluster_metrics::unavailable(1, "fixture");
    snapshot.cpu_percent = Some(100.0);
    snapshot.cpu_max_percent = Some(800.0);
    snapshot.memory_used_bytes = Some(4 * 1024 * 1024 * 1024);
    snapshot.memory_total_bytes = Some(16 * 1024 * 1024 * 1024);
    snapshot.gpu_percent = Some(72.5);
    snapshot.gpu_age_ms = Some(0);
    snapshot.power_watts = Some(11.2);
    snapshot.power_scope = Some("System".into());
    snapshot.power_age_ms = Some(0);
    snapshot.cpu_temp_celsius = Some(74.3);

    let mut state = AppState::empty("mini01");
    state.nodes.push(super::ui::UiNode {
        identity: DisplayNodeIdentity {
            id: "mini01-a".into(),
            host: "192.0.2.11".into(),
            role: NodeRole::Compute,
            queues: vec!["mini01".into()],
            compute_member: true,
        },
        metrics: MetricView::Available {
            snapshot,
            age: std::time::Duration::ZERO,
            stale: false,
        },
        jobs: vec![],
        cpu_history: vec![],
        last_error: None,
        processes: Default::default(),
    });

    let lines = rendered_lines(160, 24, &state);
    let header = lines
        .iter()
        .find(|line| line.contains("NODE") && line.contains("CPU%") && line.contains("MEM(GiB)"))
        .unwrap();
    let row = lines.iter().find(|line| line.contains("mini01-a")).unwrap();
    assert!(header.contains("GPU%"), "header: {header:?}");
    assert!(header.contains("TEMP"), "header: {header:?}");
    assert!(row.contains("100/800"), "row: {row:?}");
    assert!(!row.contains("100/800%"), "row: {row:?}");
    assert!(row.contains("4.0/16.0"), "row: {row:?}");
    assert!(!row.contains("GiB"), "row: {row:?}");
    assert!(row.contains("72.5"), "row: {row:?}");
    assert!(!row.contains("72.5%"), "row: {row:?}");
    assert!(row.contains("11.2W"), "row: {row:?}");
    assert!(!row.contains("System"), "row: {row:?}");
    let summary_metrics = lines
        .iter()
        .find(|line| line.contains("CPU% 100/800"))
        .unwrap();
    assert!(summary_metrics.contains("MEM(GiB) 4.0 / 16.0"));

    state.selected_id = Some("mini01-a".into());
    state.expanded = true;
    let details = rendered_lines(160, 24, &state).join("\n");
    assert!(
        details.contains("MEM(GiB) 4.0/16.0"),
        "details: {details:?}"
    );
    assert!(details.contains("GPU% 72.5"), "details: {details:?}");
    assert!(details.contains("TEMP 74.3°C"), "details: {details:?}");

    state.expanded = false;
    let compact = rendered_lines(80, 24, &state).join("\n");
    assert!(
        compact.contains("CPU% 100/800"),
        "compact summary: {compact:?}"
    );
    assert!(
        compact.contains("MEM(GiB) 4.0/16.0"),
        "compact summary: {compact:?}"
    );
}

#[test]
fn system_disk_is_shown_in_details_but_not_the_node_table() {
    let mut snapshot = macluster_metrics::unavailable(1, "fixture");
    snapshot.system_disk_capacity = Some(macluster_protocol::types::DiskCapacity {
        mount_point: "/".into(),
        used_bytes: 128 * 1024_u64.pow(3),
        total_bytes: 512 * 1024_u64.pow(3),
    });
    snapshot.external_disk_capacities = vec![
        macluster_protocol::types::DiskCapacity {
            mount_point: "/Volumes/Recovery".into(),
            used_bytes: 128 * 1024_u64.pow(3),
            total_bytes: 512 * 1024_u64.pow(3),
        },
        macluster_protocol::types::DiskCapacity {
            mount_point: "/Volumes/archive".into(),
            used_bytes: 2 * 1024_u64.pow(4),
            total_bytes: 4 * 1024_u64.pow(4),
        },
    ];
    let mut state = AppState::empty("mini01");
    state.selected_id = Some("mini01-a".into());
    state.nodes.push(super::ui::UiNode {
        identity: DisplayNodeIdentity {
            id: "mini01-a".into(),
            host: "192.0.2.11".into(),
            role: NodeRole::Compute,
            queues: vec!["mini01".into()],
            compute_member: true,
        },
        metrics: MetricView::Available {
            snapshot,
            age: std::time::Duration::ZERO,
            stale: false,
        },
        jobs: vec![],
        cpu_history: vec![],
        last_error: None,
        processes: Default::default(),
    });

    let overview = rendered_lines(160, 24, &state).join("\n");
    let table_header = overview
        .lines()
        .find(|line| line.contains("NODE") && line.contains("CPU"))
        .expect("node table header");
    assert!(
        !table_header.contains("SYS DISK"),
        "the changing resource table should omit the stable system-disk capacity: {table_header}"
    );
    assert!(overview.contains("SYS DISK"), "details: {overview}");
    assert!(overview.contains("128.0/512.0 GiB"), "overview: {overview}");
    assert_eq!(
        overview.matches("128.0/512.0 GiB").count(),
        1,
        "system-disk capacity should appear once in the details pane: {overview}"
    );
    assert!(
        !overview.contains("archive 2.0/4.0 TiB"),
        "overview: {overview}"
    );

    state.expanded = true;
    let details = rendered_lines(160, 40, &state).join("\n");
    assert!(
        details.contains("SYS DISK 128.0/512.0 GiB"),
        "details: {details}"
    );
    assert!(
        details.contains("archive 2.0/4.0 TiB"),
        "details: {details}"
    );
    assert!(!details.contains("Recovery"), "details: {details}");

    if let MetricView::Available { snapshot, .. } = &mut state.nodes[0].metrics {
        snapshot.external_disk_capacities[0].used_bytes = 64 * 1024_u64.pow(3);
        snapshot.external_disk_capacities[0].total_bytes = 256 * 1024_u64.pow(3);
    }
    let distinct_recovery = rendered_lines(160, 40, &state).join("\n");
    assert!(
        !distinct_recovery.contains("Recovery"),
        "{distinct_recovery}"
    );

    if let MetricView::Available { snapshot, .. } = &mut state.nodes[0].metrics {
        snapshot.system_disk_capacity = None;
    }
    state.nodes[0].identity.role = NodeRole::Login;
    let login_details = rendered_lines(160, 40, &state).join("\n");
    assert!(!login_details.contains("Recovery"), "{login_details}");
    assert!(login_details.contains("archive"), "{login_details}");
}

#[test]
fn node_columns_grow_to_fit_visible_content_and_shrink_on_narrow_terminals() {
    let mut state = AppState::empty("mini01");
    state.nodes.push(super::ui::UiNode {
        identity: DisplayNodeIdentity {
            id: "compute-node-identifier".into(),
            host: "192.0.2.11".into(),
            role: NodeRole::Compute,
            queues: vec!["long-queue-name".into()],
            compute_member: true,
        },
        metrics: MetricView::Loading,
        jobs: vec![],
        cpu_history: vec![],
        last_error: None,
        processes: Default::default(),
    });

    let narrow = rendered_lines(80, 24, &state).join("\n");
    let wide = rendered_lines(160, 24, &state).join("\n");
    assert!(!narrow.contains("compute-node-identifier"));
    assert!(
        wide.contains("compute-node-identifier"),
        "wide screen: {wide:?}"
    );
    assert!(wide.contains("long-queue-name"), "wide screen: {wide:?}");

    let mut previous_name_width = 0;
    for width in 32..=200 {
        let lines = rendered_lines(width, 24, &state);
        let row = lines.iter().find(|line| line.contains("0/0")).unwrap();
        let name = row
            .split_once("0/0")
            .unwrap()
            .0
            .trim_start_matches('│')
            .trim();
        let name_width = unicode_width::UnicodeWidthStr::width(name);
        assert!(
            name_width >= previous_name_width,
            "node name shrank at terminal width {width}: {row:?}"
        );
        previous_name_width = name_width;
    }
}

#[test]
fn visible_numeric_columns_keep_full_values_and_power_freshness_markers() {
    let mut snapshot = macluster_metrics::unavailable(1, "fixture");
    snapshot.cpu_percent = Some(100.0);
    snapshot.cpu_max_percent = Some(1200.0);
    snapshot.disk_read_bytes_per_sec = Some(1_000_000_000.0);
    snapshot.disk_write_bytes_per_sec = Some(2_000_000_000.0);
    snapshot.power_watts = Some(123.4);
    snapshot.power_scope = Some("System".into());
    snapshot.power_age_ms = Some(18_000);
    let mut state = AppState::empty("mini01");
    state.selected_id = Some("mini01-a".into());
    state.nodes.push(super::ui::UiNode {
        identity: DisplayNodeIdentity {
            id: "mini01-a".into(),
            host: "192.0.2.11".into(),
            role: NodeRole::Compute,
            queues: vec!["mini01".into()],
            compute_member: true,
        },
        metrics: MetricView::Available {
            snapshot,
            age: std::time::Duration::ZERO,
            stale: false,
        },
        jobs: vec![],
        cpu_history: vec![],
        last_error: None,
        processes: Default::default(),
    });
    for width in 40..=200 {
        let lines = rendered_lines(width, 24, &state);
        let header = lines.iter().find(|line| line.contains("NODE")).unwrap();
        let row = lines.iter().find(|line| line.contains("0/0")).unwrap();
        for (label, value) in [
            ("CPU%", "100/1200"),
            ("I/O(R/W)", "1000.0/2000.0 MB/s"),
            ("POWER", "123.4W*"),
        ] {
            if header.contains(label) {
                assert!(
                    row.contains(value),
                    "{label} clipped at width {width}: {row:?}"
                );
            }
        }
    }
}

#[test]
fn gpu_column_and_details_show_real_zero_and_expired_samples_as_na() {
    let make_snapshot = |gpu_percent, gpu_age_ms| {
        let mut snapshot = macluster_metrics::unavailable(1, "fixture");
        snapshot.gpu_percent = gpu_percent;
        snapshot.gpu_source = Some("macmon".into());
        snapshot.gpu_age_ms = Some(gpu_age_ms);
        snapshot.gpu_window_ms = Some(100);
        snapshot
    };
    let mut state = AppState::empty("mini01");
    state.selected_id = Some("node-idle".into());
    for (id, percent, age, stale) in [
        ("node-idle", Some(0.0), 0, false),
        ("node-busy", Some(73.5), 0, false),
        ("node-stale", Some(88.0), 9_000, false),
        ("node-legacy", None, 0, false),
    ] {
        state.nodes.push(super::ui::UiNode {
            identity: DisplayNodeIdentity {
                id: id.into(),
                host: "192.0.2.11".into(),
                role: NodeRole::Compute,
                queues: vec!["mini01".into()],
                compute_member: true,
            },
            metrics: MetricView::Available {
                snapshot: make_snapshot(percent, age),
                age: std::time::Duration::ZERO,
                stale,
            },
            jobs: vec![],
            cpu_history: vec![],
            last_error: None,
            processes: Default::default(),
        });
    }

    let lines = rendered_lines(110, 24, &state);
    let header = lines.iter().find(|line| line.contains("GPU%")).unwrap();
    assert!(header.contains("GPU%"));
    let idle = lines
        .iter()
        .find(|line| line.contains("node-idle"))
        .unwrap();
    let busy = lines
        .iter()
        .find(|line| line.contains("node-busy"))
        .unwrap();
    let stale = lines
        .iter()
        .find(|line| line.contains("node-stale"))
        .unwrap();
    let legacy = lines
        .iter()
        .find(|line| line.contains("node-legacy"))
        .unwrap();
    assert!(idle.contains("0.0"), "idle row: {idle:?}");
    assert!(!idle.contains("0.0%"), "idle row: {idle:?}");
    assert!(busy.contains("73.5"), "busy row: {busy:?}");
    assert!(!busy.contains("73.5%"), "busy row: {busy:?}");
    assert!(stale.contains("N/A"), "stale row: {stale:?}");
    assert!(legacy.contains("N/A"), "legacy row: {legacy:?}");

    state.expanded = true;
    let details = rendered_lines(80, 24, &state).join("\n");
    assert!(details.contains("GPU 0.0%"), "details: {details:?}");
}

#[test]
fn node_task_column_shows_running_over_waiting_counts_and_zero_when_idle() {
    let mut state = AppState::empty("mini01");
    let pending = job_record(2, "PENDING", None, None);
    state.jobs.push(pending.clone());
    state.nodes.push(super::ui::UiNode {
        identity: DisplayNodeIdentity {
            id: "mini01-a".into(),
            host: "192.0.2.11".into(),
            role: NodeRole::Compute,
            queues: vec!["mini01".into()],
            compute_member: true,
        },
        metrics: MetricView::Loading,
        jobs: vec![job_record(1, "RUNNING", Some("mini01-a"), None)],
        cpu_history: Vec::new(),
        last_error: None,
        processes: Default::default(),
    });
    state.nodes.push(super::ui::UiNode {
        identity: DisplayNodeIdentity {
            id: "mini01-b".into(),
            host: "192.0.2.12".into(),
            role: NodeRole::Compute,
            queues: vec!["mini01".into()],
            compute_member: true,
        },
        metrics: MetricView::Loading,
        jobs: Vec::new(),
        cpu_history: Vec::new(),
        last_error: None,
        processes: Default::default(),
    });
    state.nodes.push(super::ui::UiNode {
        identity: DisplayNodeIdentity {
            id: "mini01-c".into(),
            host: "192.0.2.13".into(),
            role: NodeRole::Compute,
            queues: vec!["other".into()],
            compute_member: true,
        },
        metrics: MetricView::Loading,
        jobs: Vec::new(),
        cpu_history: Vec::new(),
        last_error: None,
        processes: Default::default(),
    });

    let lines = rendered_lines(80, 24, &state);
    let active = lines.iter().find(|line| line.contains("mini01-a")).unwrap();
    let eligible = lines.iter().find(|line| line.contains("mini01-b")).unwrap();
    let other_queue = lines.iter().find(|line| line.contains("mini01-c")).unwrap();
    assert!(active.contains("1/1"), "active node row: {active:?}");
    assert!(eligible.contains("0/1"), "eligible node row: {eligible:?}");
    assert!(
        other_queue.contains("0/0"),
        "other queue row: {other_queue:?}"
    );

    state.selected_id = Some("mini01-a".into());
    state.expanded = true;
    let details = rendered_lines(120, 30, &state).join("\n");
    assert!(details.contains("RUN/WAIT 1/1"), "details: {details:?}");
}

#[test]
fn details_show_average_fan_speed_or_na_with_compact_metric_names() {
    let mut snapshot = macluster_metrics::unavailable(1, "fixture");
    let mut value = serde_json::to_value(snapshot).unwrap();
    value["fan_speed_rpm"] = serde_json::json!(1375.5);
    snapshot = serde_json::from_value(value).unwrap();
    let mut state = AppState::empty("mini01");
    state.selected_id = Some("mini01-a".into());
    state.expanded = true;
    state.nodes.push(super::ui::UiNode {
        identity: DisplayNodeIdentity {
            id: "mini01-a".into(),
            host: "192.0.2.11".into(),
            role: NodeRole::Compute,
            queues: vec!["mini01".into()],
            compute_member: true,
        },
        metrics: MetricView::Available {
            snapshot,
            age: std::time::Duration::ZERO,
            stale: false,
        },
        jobs: Vec::new(),
        cpu_history: Vec::new(),
        last_error: None,
        processes: Default::default(),
    });

    let screen = rendered_lines(160, 24, &state).join("\n");
    assert!(screen.contains("FAN 1376 RPM"), "details: {screen:?}");
    assert!(screen.contains("MEM(GiB)"), "details: {screen:?}");
    assert!(screen.contains("I/O(R/W)"), "details: {screen:?}");
    assert!(screen.contains("NET(down/up)"), "details: {screen:?}");

    let narrow_screen = rendered_lines(80, 30, &state).join("\n");
    assert!(
        narrow_screen.contains("FAN 1376 RPM"),
        "narrow details: {narrow_screen:?}"
    );

    let mut no_fan = macluster_metrics::unavailable(1, "fixture");
    let mut value = serde_json::to_value(no_fan).unwrap();
    value["fan_speed_rpm"] = serde_json::Value::Null;
    no_fan = serde_json::from_value(value).unwrap();
    state.nodes[0].metrics = MetricView::Available {
        snapshot: no_fan,
        age: std::time::Duration::ZERO,
        stale: false,
    };
    let screen = rendered_lines(160, 24, &state).join("\n");
    assert!(screen.contains("FAN N/A"), "details: {screen:?}");
}

#[test]
fn old_agents_explain_why_fan_speed_is_unavailable_in_both_detail_modes() {
    let mut snapshot = macluster_metrics::unavailable(1, "fixture");
    snapshot.errors.insert(
        "fan_speed".into(),
        "remote Agent predates fan-speed telemetry; update the Agent before fan RPM can be shown"
            .into(),
    );
    let mut state = AppState::empty("mini01");
    state.selected_id = Some("mini01-a".into());
    state.nodes.push(super::ui::UiNode {
        identity: DisplayNodeIdentity {
            id: "mini01-a".into(),
            host: "192.0.2.11".into(),
            role: NodeRole::Compute,
            queues: vec!["mini01".into()],
            compute_member: true,
        },
        metrics: MetricView::Available {
            snapshot,
            age: std::time::Duration::ZERO,
            stale: false,
        },
        jobs: Vec::new(),
        cpu_history: Vec::new(),
        last_error: None,
        processes: Default::default(),
    });

    state.expanded = true;
    let expanded = rendered_lines(160, 24, &state).join("\n");
    assert!(
        expanded.contains("FAN N/A (update Agent)"),
        "expanded details: {expanded:?}"
    );

    state.expanded = false;
    let compact = rendered_lines(160, 24, &state).join("\n");
    assert!(
        compact.contains("FAN N/A (update Agent)"),
        "compact details: {compact:?}"
    );
}

#[test]
fn renderer_draws_cluster_and_control_labels() {
    let mut terminal = Terminal::new(TestBackend::new(160, 40)).unwrap();
    let state = AppState::empty("mini01");
    terminal.draw(|frame| render(frame, &state)).unwrap();
    let screen = terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|cell| cell.symbol())
        .collect::<String>();
    assert!(screen.contains("mini01"), "rendered buffer: {screen:?}");
    assert!(screen.contains("node ID"), "rendered buffer: {screen:?}");
    assert!(screen.contains("q Quit"), "rendered buffer: {screen:?}");
}

#[test]
fn power_column_omits_soc_and_system_labels_but_keeps_other_scopes() {
    let make_node = |id: &str, watts: f64, scope: &str| {
        let mut snapshot = macluster_metrics::unavailable(1, "fixture");
        snapshot.power_watts = Some(watts);
        snapshot.power_scope = Some(scope.into());
        snapshot.power_age_ms = Some(0);
        super::ui::UiNode {
            identity: DisplayNodeIdentity {
                id: id.into(),
                host: "192.0.2.11".into(),
                role: NodeRole::Compute,
                queues: vec!["mini01".into()],
                compute_member: true,
            },
            metrics: MetricView::Available {
                snapshot,
                age: std::time::Duration::ZERO,
                stale: false,
            },
            jobs: Vec::new(),
            cpu_history: Vec::new(),
            last_error: None,
            processes: Default::default(),
        }
    };
    let mut state = AppState::empty("mini01");
    state.nodes.push(make_node("mini01-soc", 11.2, "SoC"));
    state.nodes.push(make_node("mini01-cpu", 4.5, "CPU"));
    state.nodes.push(make_node("mini01-system", 13.8, "System"));

    let lines = rendered_lines(140, 24, &state);
    let soc_row = lines
        .iter()
        .find(|line| line.contains("mini01-soc"))
        .unwrap();
    let cpu_row = lines
        .iter()
        .find(|line| line.contains("mini01-cpu"))
        .unwrap();
    let system_row = lines
        .iter()
        .find(|line| line.contains("mini01-system"))
        .unwrap();

    assert!(soc_row.contains("11.2W"), "SoC row: {soc_row:?}");
    assert!(!soc_row.contains("SoC"), "SoC row: {soc_row:?}");
    assert!(cpu_row.contains("4.5W CPU"), "CPU row: {cpu_row:?}");
    assert!(system_row.contains("13.8W"), "system row: {system_row:?}");
    assert!(!system_row.contains("System"), "system row: {system_row:?}");
}

#[test]
fn node_table_hides_role_and_link_columns_and_colors_disconnected_id_red() {
    let mut state = AppState::empty("mini01");
    state.selected_id = Some("mini01-down".into());
    state.nodes.push(super::ui::UiNode {
        identity: DisplayNodeIdentity {
            id: "mini01-down".into(),
            host: "192.0.2.50".into(),
            role: NodeRole::Compute,
            queues: vec!["mini01".into()],
            compute_member: true,
        },
        metrics: MetricView::Unavailable {
            reason: "SSH disconnected".into(),
        },
        jobs: vec![],
        cpu_history: vec![],
        last_error: Some("SSH disconnected".into()),
        processes: Default::default(),
    });

    for (width, height) in [(160, 30), (120, 30), (80, 24)] {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|frame| render(frame, &state)).unwrap();
        let buffer = terminal.backend().buffer();
        let lines = buffer
            .content()
            .chunks(width as usize)
            .map(|line| line.iter().map(|cell| cell.symbol()).collect::<String>())
            .collect::<Vec<_>>();
        let screen = lines.join("\n");
        assert!(!lines.iter().any(|line| line.contains("ROLE")));
        assert!(!lines.iter().any(|line| line.contains("LINK")));
        assert!(!screen.contains(" · compute · "));
        assert!(!screen.contains("DOWN"));
        let node_y = lines
            .iter()
            .position(|line| line.contains("mini01-down"))
            .unwrap() as u16;
        let node_x = lines[node_y as usize].find("mini01-down").unwrap() as u16;
        assert_eq!(buffer[(node_x, node_y)].fg, Color::Red);
    }
}

#[test]
fn renderer_defers_cpu_temperature_table_column_until_room_is_available() {
    let snapshot = |temperature| {
        let mut snapshot = macluster_metrics::unavailable(1, "fixture");
        let mut value = serde_json::to_value(snapshot).unwrap();
        value["cpu_temp_celsius"] = serde_json::json!(temperature);
        snapshot = serde_json::from_value(value).unwrap();
        snapshot
    };
    let mut state = AppState::empty("mini01");
    state.selected_id = Some("mini01-c".into());
    state.nodes.push(super::ui::UiNode {
        identity: DisplayNodeIdentity {
            id: "mini01-c".into(),
            host: "192.0.2.12".into(),
            role: NodeRole::LoginCompute,
            queues: vec!["mini01".into()],
            compute_member: true,
        },
        metrics: MetricView::Available {
            snapshot: snapshot(74.3),
            age: std::time::Duration::from_secs(1),
            stale: false,
        },
        jobs: vec![],
        cpu_history: vec![],
        last_error: None,
        processes: Default::default(),
    });
    state.nodes.push(super::ui::UiNode {
        identity: DisplayNodeIdentity {
            id: "mini01-b".into(),
            host: "192.0.2.13".into(),
            role: NodeRole::Compute,
            queues: vec!["mini01".into()],
            compute_member: true,
        },
        metrics: MetricView::Available {
            snapshot: snapshot(99.9),
            age: std::time::Duration::from_secs(7),
            stale: true,
        },
        jobs: vec![],
        cpu_history: vec![],
        last_error: None,
        processes: Default::default(),
    });
    state.nodes.push(super::ui::UiNode {
        identity: DisplayNodeIdentity {
            id: "mini01-a".into(),
            host: "192.0.2.11".into(),
            role: NodeRole::Compute,
            queues: vec!["mini01".into()],
            compute_member: true,
        },
        metrics: MetricView::Available {
            snapshot: snapshot(35.4),
            age: std::time::Duration::from_secs(1),
            stale: false,
        },
        jobs: vec![],
        cpu_history: vec![],
        last_error: None,
        processes: Default::default(),
    });

    for (width, height) in [(160, 40), (80, 24)] {
        let lines = rendered_lines(width, height, &state);
        let screen = lines.join("\n");
        assert!(screen.contains("74.3°C"), "rendered buffer: {screen:?}");
        let summary_temperature = if width < 100 {
            "TEMP max 74.3°C 2/3"
        } else {
            "TEMP max 74.3°C · 2/3"
        };
        assert!(
            screen.contains(summary_temperature),
            "rendered buffer: {screen:?}"
        );
        let node_header = lines.iter().find(|line| line.contains("NODE")).unwrap();
        assert!(
            node_header.contains("MEM(GiB)"),
            "rendered buffer: {screen:?}"
        );
        if width >= 88 {
            assert!(node_header.contains("TEMP"), "rendered buffer: {screen:?}");
            assert!(screen.contains("99.9°C"), "rendered buffer: {screen:?}");
        } else {
            assert!(!node_header.contains("TEMP"), "rendered buffer: {screen:?}");
            assert!(!screen.contains("99.9°C"), "rendered buffer: {screen:?}");
        }
    }
}

#[test]
fn renderer_scrolls_selected_node_into_the_visible_table() {
    let mut terminal = Terminal::new(TestBackend::new(80, 12)).unwrap();
    let mut state = AppState::empty("mini01");
    state.nodes = (0..30)
        .map(|index| super::ui::UiNode {
            identity: DisplayNodeIdentity {
                id: format!("node-{index:02}"),
                host: format!("192.0.2.{index}"),
                role: NodeRole::Compute,
                queues: vec!["mini01".into()],
                compute_member: true,
            },
            metrics: MetricView::Loading,
            jobs: vec![],
            cpu_history: Vec::new(),
            last_error: None,
            processes: Default::default(),
        })
        .collect();
    state.selected_id = Some("node-29".into());
    terminal.draw(|frame| render(frame, &state)).unwrap();
    let screen = terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|cell| cell.symbol())
        .collect::<String>();
    assert!(screen.contains("node-29"), "rendered buffer: {screen:?}");
    assert!(!screen.contains("node-00"), "rendered buffer: {screen:?}");
}

#[test]
fn renderer_keeps_quit_hint_visible_at_low_height() {
    let mut terminal = Terminal::new(TestBackend::new(79, 8)).unwrap();
    let state = AppState::empty("mini01");
    terminal.draw(|frame| render(frame, &state)).unwrap();
    assert_eq!(layout_mode(Rect::new(0, 0, 79, 8)), LayoutMode::TooSmall);
}

#[test]
fn power_details_omit_duplicate_age_and_common_scope_labels() {
    let started = std::time::Instant::now();
    let mut snapshot = macluster_metrics::unavailable(1, "fixture");
    snapshot.power_watts = Some(11.2);
    snapshot.power_scope = Some("SoC".into());
    snapshot.power_age_ms = Some(2_000);
    let fresh = MetricView::Available {
        snapshot: snapshot.clone(),
        age: std::time::Duration::from_secs(1),
        stale: false,
    };
    assert_eq!(power_text(&fresh), "11.2 W");
    assert!(resources(&fresh).power_fresh);

    snapshot.power_age_ms = None;
    let unknown_age = MetricView::Available {
        snapshot,
        age: started.elapsed(),
        stale: false,
    };
    assert_eq!(power_text(&unknown_age), "11.2 W?");
    assert!(!resources(&unknown_age).power_fresh);
}

#[test]
fn cached_power_remains_in_pool_totals_until_the_helper_cache_expires() {
    let mut snapshot = macluster_metrics::unavailable(1, "fixture");
    snapshot.power_watts = Some(11.2);
    snapshot.power_scope = Some("System".into());
    snapshot.power_age_ms = Some(30_000);
    let cached = MetricView::Available {
        snapshot: snapshot.clone(),
        age: std::time::Duration::from_secs(1),
        stale: false,
    };

    assert_eq!(power_text(&cached), "11.2 W*");
    let totals = aggregate_power(&[resources(&cached)]);
    assert_eq!(totals["System"].watts, 11.2);

    snapshot.power_age_ms = Some(60_001);
    let expired = MetricView::Available {
        snapshot,
        age: std::time::Duration::ZERO,
        stale: false,
    };
    assert!(aggregate_power(&[resources(&expired)]).is_empty());
    assert_eq!(power_text(&expired), "N/A");
}

#[test]
fn expanded_details_show_one_sample_age_and_no_system_power_scope() {
    let mut snapshot = macluster_metrics::unavailable(1, "fixture");
    snapshot.power_watts = Some(11.2);
    snapshot.power_scope = Some("System".into());
    snapshot.power_age_ms = Some(3_000);
    let mut state = AppState::empty("mini01");
    state.selected_id = Some("mini01-c".into());
    state.expanded = true;
    state.nodes.push(super::ui::UiNode {
        identity: DisplayNodeIdentity {
            id: "mini01-c".into(),
            host: "192.0.2.12".into(),
            role: NodeRole::Compute,
            queues: vec!["mini01".into()],
            compute_member: true,
        },
        metrics: MetricView::Available {
            snapshot,
            age: std::time::Duration::from_secs(2),
            stale: false,
        },
        jobs: vec![],
        cpu_history: vec![],
        last_error: None,
        processes: ProcessView::Loading,
    });

    let lines = rendered_lines(160, 40, &state);
    let screen = lines.join("\n");

    assert_eq!(screen.matches("sample age").count(), 1, "{screen}");
    let power_line = lines
        .iter()
        .find(|line| line.contains("POWER 11.2 W"))
        .unwrap();
    assert!(!power_line.contains("System"), "{power_line}");
    assert!(!screen.contains("age 5s"), "{screen}");
}

#[test]
fn expanded_details_always_show_system_disk_and_only_fit_external_disks_when_tall() {
    let mut snapshot = macluster_metrics::unavailable(1, "fixture");
    snapshot.system_disk_capacity = Some(macluster_protocol::types::DiskCapacity {
        mount_point: "/".into(),
        used_bytes: 128 * 1024_u64.pow(3),
        total_bytes: 512 * 1024_u64.pow(3),
    });
    snapshot.external_disk_capacities = vec![
        macluster_protocol::types::DiskCapacity {
            mount_point: "/Volumes/archive".into(),
            used_bytes: 2 * 1024_u64.pow(4),
            total_bytes: 4 * 1024_u64.pow(4),
        },
        macluster_protocol::types::DiskCapacity {
            mount_point: "/Volumes/data".into(),
            used_bytes: 3 * 1024_u64.pow(3),
            total_bytes: 8 * 1024_u64.pow(3),
        },
    ];
    let mut state = AppState::empty("mini01");
    state.selected_id = Some("mini01-c".into());
    state.expanded = true;
    state.nodes.push(super::ui::UiNode {
        identity: DisplayNodeIdentity {
            id: "mini01-c".into(),
            host: "192.0.2.12".into(),
            role: NodeRole::Compute,
            queues: vec!["mini01".into()],
            compute_member: true,
        },
        metrics: MetricView::Available {
            snapshot,
            age: std::time::Duration::ZERO,
            stale: false,
        },
        jobs: vec![],
        cpu_history: vec![],
        last_error: None,
        processes: ProcessView::Loading,
    });

    let tall = rendered_lines(160, 40, &state).join("\n");
    let short = rendered_lines(160, 20, &state).join("\n");

    assert!(tall.contains("SYS DISK 128.0/512.0 GiB"), "{tall}");
    assert!(tall.contains("archive 2.0/4.0 TiB"), "{tall}");
    let external_disk_lines = tall
        .lines()
        .filter(|line| line.contains("archive 2.0/4.0 TiB"))
        .collect::<Vec<_>>();
    assert_eq!(external_disk_lines.len(), 1, "{tall}");
    assert!(
        external_disk_lines[0].contains("archive 2.0/4.0 TiB")
            && external_disk_lines[0].contains("data 3.0/8.0 GiB"),
        "{tall}"
    );
    assert!(short.contains("SYS DISK 128.0/512.0 GiB"), "{short}");
    assert!(!short.contains("EXT archive"), "{short}");
}

#[test]
fn process_table_always_uses_a_single_cpu_label() {
    let mut state = AppState::empty("mini01");
    state.selected_id = Some("mini01-c".into());
    state.expanded = true;
    state.nodes.push(super::ui::UiNode {
        identity: DisplayNodeIdentity {
            id: "mini01-c".into(),
            host: "192.0.2.12".into(),
            role: NodeRole::Compute,
            queues: vec!["mini01".into()],
            compute_member: true,
        },
        metrics: MetricView::Loading,
        jobs: vec![],
        cpu_history: vec![],
        last_error: None,
        processes: ProcessView::Available {
            rows: vec![ProcessInfo {
                pid: 42,
                cpu_percent: 200.0,
                memory: "32M".into(),
                cpu_time: "00:01.20".into(),
                command: "rustc".into(),
            }],
            age: std::time::Duration::from_secs(1),
            stale: false,
            warning: None,
        },
    });

    let screen = rendered_lines(160, 40, &state).join("\n");

    assert!(screen.contains("CPU"), "{screen}");
    assert!(!screen.contains("CPU(avg)"), "{screen}");
    assert!(!screen.contains("ps average CPU%"), "{screen}");
    assert!(!screen.contains("refresh failed: Preview:"), "{screen}");
    assert!(screen.contains("rustc"), "{screen}");
    let compact = rendered_lines(80, 24, &state).join("\n");
    assert!(
        !compact.contains("CPU(avg)"),
        "compact process table must use CPU as its label: {compact}"
    );
}

#[test]
fn process_table_prioritizes_pid_cpu_mem_then_elastic_command_and_time() {
    let mut state = AppState::empty("mini01");
    state.selected_id = Some("mini01-c".into());
    state.expanded = true;
    state.nodes.push(super::ui::UiNode {
        identity: DisplayNodeIdentity {
            id: "mini01-c".into(),
            host: "192.0.2.12".into(),
            role: NodeRole::Compute,
            queues: vec!["mini01".into()],
            compute_member: true,
        },
        metrics: MetricView::Loading,
        jobs: vec![],
        cpu_history: vec![],
        last_error: None,
        processes: ProcessView::Available {
            rows: vec![ProcessInfo {
                pid: 42,
                cpu_percent: 200.0,
                memory: "32M".into(),
                cpu_time: "00:01.20".into(),
                command: "abcdefghijklmnopqrstuvwxyz-very-long-command".into(),
            }],
            age: std::time::Duration::from_secs(1),
            stale: false,
            warning: None,
        },
    });

    for (width, height) in [(160, 40), (80, 24)] {
        let screen = rendered_lines(width, height, &state).join("\n");
        let header = screen
            .lines()
            .find(|line| {
                line.contains("PID")
                    && line.contains("CPU%")
                    && line.contains("MEM")
                    && line.contains("COM")
            })
            .unwrap_or_else(|| panic!("process header missing at width {width}: {screen}"));
        let pid = header.find("PID").unwrap();
        let cpu = header.find("CPU%").unwrap();
        let memory = header.find("MEM").unwrap();
        let command = header.find("COM").unwrap();
        if width >= 120 {
            let time = header.find("TIME").unwrap();
            assert!(
                pid < cpu && cpu < memory && memory < time && time < command,
                "wide process header should put COMMAND last at width {width}: {header}"
            );
        } else {
            assert!(
                pid < cpu && cpu < memory && memory < command,
                "compact process header should prioritize COMMAND at width {width}: {header}"
            );
            assert!(
                !header.contains("TIME"),
                "compact process header should omit TIME at width {width}: {header}"
            );
        }

        let row = screen
            .lines()
            .find(|line| {
                line.contains("200.0")
                    && line.contains("32M")
                    && if width >= 120 {
                        line.contains("00:01.20")
                    } else {
                        line.contains("abcd")
                    }
            })
            .unwrap_or_else(|| panic!("process row missing at width {width}: {screen}"));
        assert!(row.contains('…'), "long command should be elided: {row}");
        assert!(
            !row.contains("abcdefghijklmnopqrstuvwxyz-very-long-command"),
            "long command was not truncated: {row}"
        );
        if width >= 120 {
            assert!(
                row.find("00:01.20").unwrap() < row.find("abcd").unwrap(),
                "wide rows should put COMMAND last: {row}"
            );
        } else {
            assert!(
                !row.contains("00:01.20"),
                "compact rows should omit TIME: {row}"
            );
        }
    }
}

#[test]
fn process_table_omits_time_before_command_header_would_be_truncated() {
    let processes = ProcessView::Available {
        rows: vec![ProcessInfo {
            pid: 42,
            cpu_percent: 200.0,
            memory: "32M".into(),
            cpu_time: "00:01.20".into(),
            command: "abcdefghijklmnopqrstuvwxyz".into(),
        }],
        age: std::time::Duration::from_secs(1),
        stale: false,
        warning: None,
    };
    for width in [44, 45, 46] {
        let mut terminal = Terminal::new(TestBackend::new(width, 4)).unwrap();
        terminal
            .draw(|frame| {
                render_process_table(
                    frame,
                    Rect::new(0, 0, width, 4),
                    &processes,
                    ProcessSort::Cpu,
                )
            })
            .unwrap();
        let screen = terminal
            .backend()
            .buffer()
            .content()
            .chunks(width as usize)
            .map(|line| line.iter().map(|cell| cell.symbol()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            screen.contains("COMMAND"),
            "COMMAND must remain complete at width {width}: {screen}"
        );
        assert!(
            !screen.contains("TIME"),
            "TIME must be omitted before COMMAND is truncated at width {width}: {screen}"
        );
    }
}

#[test]
fn expanded_details_show_cpu_sorted_node_processes_and_collapsed_details_hide_them() {
    let mut state = AppState::empty("mini01");
    state.selected_id = Some("mini01-c".into());
    state.nodes.push(super::ui::UiNode {
        identity: DisplayNodeIdentity {
            id: "mini01-c".into(),
            host: "192.0.2.12".into(),
            role: NodeRole::Compute,
            queues: vec!["mini01".into()],
            compute_member: true,
        },
        metrics: MetricView::Loading,
        jobs: vec![],
        cpu_history: vec![],
        last_error: None,
        processes: ProcessView::Available {
            rows: vec![
                ProcessInfo {
                    pid: 42,
                    cpu_percent: 85.0,
                    memory: "32M".into(),
                    cpu_time: "00:01.20".into(),
                    command: "hot_worker".into(),
                },
                ProcessInfo {
                    pid: 17,
                    cpu_percent: 5.0,
                    memory: "128M".into(),
                    cpu_time: "00:00.10".into(),
                    command: "cool_worker".into(),
                },
            ],
            age: std::time::Duration::from_secs(1),
            stale: false,
            warning: None,
        },
    });

    let mut terminal = Terminal::new(TestBackend::new(160, 40)).unwrap();
    state.expanded = true;
    terminal.draw(|frame| render(frame, &state)).unwrap();
    let lines = terminal
        .backend()
        .buffer()
        .content()
        .chunks(160)
        .map(|line| line.iter().map(|cell| cell.symbol()).collect::<String>())
        .collect::<Vec<_>>();
    let hot_line = lines.iter().position(|line| line.contains("hot_worker"));
    let cool_line = lines.iter().position(|line| line.contains("cool_worker"));
    assert!(lines.iter().any(|line| line.contains("PID")));
    assert!(hot_line.is_some(), "rendered lines: {lines:?}");
    assert!(cool_line.is_some(), "rendered lines: {lines:?}");
    assert!(
        hot_line.unwrap() < cool_line.unwrap(),
        "rendered lines: {lines:?}"
    );

    handle_key(
        &mut state,
        KeyEvent::new(KeyCode::Char('m'), KeyModifiers::NONE),
    );
    terminal.draw(|frame| render(frame, &state)).unwrap();
    let memory_lines = terminal
        .backend()
        .buffer()
        .content()
        .chunks(160)
        .map(|line| line.iter().map(|cell| cell.symbol()).collect::<String>())
        .collect::<Vec<_>>();
    let cool_line = memory_lines
        .iter()
        .position(|line| line.contains("cool_worker"));
    let hot_line = memory_lines
        .iter()
        .position(|line| line.contains("hot_worker"));
    assert!(
        memory_lines.iter().any(|line| line.contains("Memory ↓")),
        "rendered lines: {memory_lines:?}"
    );
    assert!(
        cool_line.unwrap() < hot_line.unwrap(),
        "rendered lines: {memory_lines:?}"
    );

    handle_key(
        &mut state,
        KeyEvent::new(KeyCode::Char('c'), KeyModifiers::NONE),
    );
    terminal.draw(|frame| render(frame, &state)).unwrap();
    let cpu_lines = terminal
        .backend()
        .buffer()
        .content()
        .chunks(160)
        .map(|line| line.iter().map(|cell| cell.symbol()).collect::<String>())
        .collect::<Vec<_>>();
    let hot_line = cpu_lines
        .iter()
        .position(|line| line.contains("hot_worker"));
    let cool_line = cpu_lines
        .iter()
        .position(|line| line.contains("cool_worker"));
    assert!(
        hot_line.unwrap() < cool_line.unwrap(),
        "rendered lines: {cpu_lines:?}"
    );

    state.expanded = false;
    terminal.draw(|frame| render(frame, &state)).unwrap();
    let collapsed = terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|cell| cell.symbol())
        .collect::<String>();
    assert!(
        !collapsed.contains("hot_worker"),
        "rendered buffer: {collapsed:?}"
    );
}

#[test]
fn c_and_m_sort_processes_only_while_details_are_open() {
    let mut state = AppState::empty("mini01");
    state.nodes = ["node-b", "node-a"]
        .into_iter()
        .map(|id| super::ui::UiNode {
            identity: DisplayNodeIdentity {
                id: id.into(),
                host: format!("{id}.local"),
                role: NodeRole::Compute,
                queues: vec!["mini01".into()],
                compute_member: true,
            },
            metrics: MetricView::Loading,
            jobs: vec![],
            cpu_history: vec![],
            last_error: None,
            processes: Default::default(),
        })
        .collect();
    state.expanded = true;

    handle_key(
        &mut state,
        KeyEvent::new(KeyCode::Char('c'), KeyModifiers::NONE),
    );
    assert_eq!(state.sort_key, SortKey::Id);
    assert_eq!(state.nodes[0].identity.id, "node-b");
    handle_key(
        &mut state,
        KeyEvent::new(KeyCode::Char('m'), KeyModifiers::NONE),
    );
    assert_eq!(state.sort_key, SortKey::Id);
    assert_eq!(state.nodes[0].identity.id, "node-b");

    state.expanded = false;
    handle_key(
        &mut state,
        KeyEvent::new(KeyCode::Char('c'), KeyModifiers::NONE),
    );
    assert_eq!(state.sort_key, SortKey::Cpu);
}

#[test]
fn multiple_active_jobs_for_one_node_are_labeled_as_conflict() {
    let first: JobRecord = serde_json::from_value(serde_json::json!({
        "id": 1001,
        "spec": {
            "queue": "mini01",
            "node": null,
            "name": "one",
            "cwd": "/share",
            "stdout_path": "",
            "stderr_path": "",
            "walltime_secs": null,
            "env": {},
            "snapshot": {"sha256": "0", "size_bytes": 0}
        },
        "state": "RUNNING",
        "node": "mini01-a",
        "created_unix_ms": 0,
        "started_unix_ms": 0,
        "finished_unix_ms": null,
        "exit_code": null,
        "end_reason": null,
        "snapshot_sync_pending": false,
        "log_sync_pending": false,
        "waiting_reason": null
    }))
    .unwrap();
    let mut second = first.clone();
    second.id = 1002;

    assert_eq!(job_label(&[first.clone()]), "1001 Running");
    assert_eq!(job_label(&[first, second]), "CONFLICT");
}

#[test]
fn input_sorts_and_keeps_selected_node_stable() {
    let mut state = AppState::empty("mini01");
    state.nodes = ["b", "a", "c"]
        .into_iter()
        .map(|id| super::ui::UiNode {
            identity: DisplayNodeIdentity {
                id: id.into(),
                host: format!("{id}.local"),
                role: NodeRole::Compute,
                queues: vec!["mini01".into()],
                compute_member: true,
            },
            metrics: MetricView::Loading,
            jobs: vec![],
            cpu_history: vec![],
            last_error: None,
            processes: Default::default(),
        })
        .collect();
    state.selected_id = Some("b".into());

    handle_key(
        &mut state,
        KeyEvent::new(KeyCode::Char('c'), KeyModifiers::NONE),
    );
    assert_eq!(state.sort_key, SortKey::Cpu);
    assert_eq!(state.nodes[0].identity.id, "a");
    assert_eq!(state.selected_id.as_deref(), Some("b"));
    handle_key(&mut state, KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
    assert_eq!(state.selected_id.as_deref(), Some("c"));
    handle_key(
        &mut state,
        KeyEvent::new(KeyCode::Char('r'), KeyModifiers::NONE),
    );
    assert!(state.refresh_requested);
}

#[test]
fn left_and_right_keys_page_nodes_ten_at_a_time() {
    let mut state = AppState::empty("mini01");
    state.nodes = (0..25)
        .map(|index| super::ui::UiNode {
            identity: DisplayNodeIdentity {
                id: format!("node-{index:02}"),
                host: format!("192.0.2.{}", index + 1),
                role: NodeRole::Compute,
                queues: vec!["mini01".into()],
                compute_member: true,
            },
            metrics: MetricView::Loading,
            jobs: vec![],
            cpu_history: vec![],
            last_error: None,
            processes: Default::default(),
        })
        .collect();
    state.selected_id = Some("node-00".into());

    handle_key(
        &mut state,
        KeyEvent::new(KeyCode::Right, KeyModifiers::NONE),
    );
    assert_eq!(state.selected_id.as_deref(), Some("node-10"));
    handle_key(
        &mut state,
        KeyEvent::new(KeyCode::Right, KeyModifiers::NONE),
    );
    assert_eq!(state.selected_id.as_deref(), Some("node-20"));
    handle_key(&mut state, KeyEvent::new(KeyCode::Left, KeyModifiers::NONE));
    assert_eq!(state.selected_id.as_deref(), Some("node-10"));
}

#[test]
fn node_height_adapts_and_the_table_pages_after_ten_rows() {
    let node = |index: usize| super::ui::UiNode {
        identity: DisplayNodeIdentity {
            id: format!("node-{index:02}"),
            host: format!("192.0.2.{}", index + 1),
            role: NodeRole::Compute,
            queues: vec!["mini01".into()],
            compute_member: true,
        },
        metrics: MetricView::Loading,
        jobs: vec![],
        cpu_history: vec![],
        last_error: None,
        processes: Default::default(),
    };
    let mut few = AppState::empty("mini01");
    few.expanded = true;
    few.nodes = (0..2).map(node).collect();
    few.selected_id = Some("node-00".into());
    let few_lines = rendered_lines(160, 40, &few);
    let few_top_y = few_lines.iter().position(|line| line.contains("TOP ·"));

    let mut many = AppState::empty("mini01");
    many.expanded = true;
    many.nodes = (0..12).map(node).collect();
    many.selected_id = Some("node-00".into());
    let first_page = rendered_lines(160, 40, &many);
    let many_top_y = first_page.iter().position(|line| line.contains("TOP ·"));
    assert!(
        many_top_y > few_top_y,
        "node height should adapt to node count"
    );
    let first_page_text = first_page.join("\n");
    assert!(first_page_text.contains("node-09"), "{first_page_text}");
    assert!(!first_page_text.contains("node-10"), "{first_page_text}");

    handle_key(&mut many, KeyEvent::new(KeyCode::Right, KeyModifiers::NONE));
    let second_page = rendered_lines(160, 40, &many).join("\n");
    assert!(second_page.contains("node-10"), "{second_page}");
    assert!(second_page.contains("node-11"), "{second_page}");
    assert!(!second_page.contains("node-00"), "{second_page}");

    let mut compact = AppState::empty("mini01");
    compact.expanded = true;
    compact.nodes = (0..12).map(node).collect();
    compact.selected_id = Some("node-00".into());
    let compact_page_size = node_page_size(Rect::new(0, 0, 80, 24), compact.nodes.len(), true);
    assert_eq!(compact_page_size, 5);
    handle_key_with_node_page_size(
        &mut compact,
        KeyEvent::new(KeyCode::Right, KeyModifiers::NONE),
        compact_page_size,
    );
    let compact_page = rendered_lines(80, 24, &compact).join("\n");
    assert!(compact_page.contains("node-05"), "{compact_page}");
    assert!(!compact_page.contains("node-00"), "{compact_page}");
    assert!(!compact_page.contains("node-10"), "{compact_page}");
}

#[test]
fn input_toggles_help_and_quits_with_q_or_ctrl_c() {
    let mut state = AppState::empty("mini01");
    handle_key(
        &mut state,
        KeyEvent::new(KeyCode::Char('?'), KeyModifiers::NONE),
    );
    assert!(state.show_help);
    handle_key(&mut state, KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    assert!(!state.show_help);
    assert_eq!(
        handle_key(
            &mut state,
            KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE)
        ),
        InputAction::Quit
    );
    assert_eq!(
        handle_key(
            &mut state,
            KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)
        ),
        InputAction::Quit
    );
}

#[test]
fn summary_and_detail_views_show_compressed_memory_and_swap_only_when_nonzero() {
    let mut snapshot = macluster_metrics::unavailable(0, "ok");
    snapshot.errors.clear();
    snapshot.memory_used_bytes = Some(12 * 1024 * 1024 * 1024);
    snapshot.memory_total_bytes = Some(24 * 1024 * 1024 * 1024);
    snapshot.memory_compressed_bytes = Some(3 * 1024 * 1024 * 1024);
    snapshot.swap_used_bytes = Some(2 * 1024 * 1024 * 1024);

    let mut state = AppState::empty("mini01");
    state.nodes.push(UiNode {
        identity: DisplayNodeIdentity {
            id: "node-01".into(),
            host: "192.0.2.1".into(),
            role: NodeRole::Compute,
            queues: vec!["mini01".into()],
            compute_member: true,
        },
        metrics: MetricView::Available {
            snapshot: snapshot.clone(),
            age: std::time::Duration::ZERO,
            stale: false,
        },
        request_latency: None,
        jobs: Vec::new(),
        processes: ProcessView::Loading,
        fan_control: None,
        offline: false,
    });
    state.selected_id = Some("node-01".into());
    state.expanded = true;

    let rendered = rendered_lines(160, 40, &state).join("\n");
    assert!(rendered.contains("CMP 3.0G"), "{rendered}");
    assert!(rendered.contains("SWP 2.0G"), "{rendered}");

    snapshot.memory_compressed_bytes = Some(0);
    snapshot.swap_used_bytes = Some(0);
    state.nodes[0].metrics = MetricView::Available {
        snapshot,
        age: std::time::Duration::ZERO,
        stale: false,
    };
    let rendered_zero = rendered_lines(160, 40, &state).join("\n");
    assert!(!rendered_zero.contains("CMP "), "{rendered_zero}");
    assert!(!rendered_zero.contains("SWP "), "{rendered_zero}");
}
