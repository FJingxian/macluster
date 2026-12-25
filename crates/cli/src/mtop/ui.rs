use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use macluster_protocol::types::{DiskCapacity, JobRecord, JobState};
use ratatui::{
    Frame,
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Cell, Gauge, HighlightSpacing, Paragraph, Row, Table, TableState},
};
use unicode_width::UnicodeWidthStr;

use super::model::{
    DisplayNodeIdentity, MetricView, NodeRole, ResourceValues, SortDirection, SortKey, SortRow,
    aggregate_cpu, aggregate_cpu_temperature, aggregate_disk, aggregate_memory, aggregate_network,
    aggregate_power, sort_rows,
};
use super::processes::{ProcessInfo, ProcessSort, ProcessView, sort_processes};

const POWER_STALE_AFTER: Duration = Duration::from_secs(15);
const POWER_CACHE_TTL: Duration =
    Duration::from_millis(macluster_protocol::types::POWER_SAMPLE_CACHE_TTL_MS);
const DETAIL_BASE_ROWS: u16 = 5;
const DETAIL_SPLIT_MIN_WIDTH: u16 = 80;
const DETAIL_SPLIT_MIN_HEIGHT: u16 = 10;
const DETAIL_MIN_PROCESS_ROWS: u16 = 3;
const MAX_VISIBLE_NODE_ROWS: usize = 10;
const EXPANDED_DETAIL_MIN_HEIGHT: u16 = 10;
const LOGICAL_CPU_CELL_MIN_WIDTH: u16 = 14;
const DISK_GAUGE_MIN_WIDTH: u16 = 28;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LayoutMode {
    TooSmall,
    Compact,
    Medium,
    Wide,
}

pub fn layout_mode(area: Rect) -> LayoutMode {
    if area.height <= 8 {
        LayoutMode::TooSmall
    } else if area.width >= 140 {
        LayoutMode::Wide
    } else if area.width >= 100 {
        LayoutMode::Medium
    } else {
        LayoutMode::Compact
    }
}

#[derive(Clone, Debug)]
pub struct UiNode {
    pub identity: DisplayNodeIdentity,
    pub metrics: MetricView,
    pub jobs: Vec<JobRecord>,
    pub cpu_history: Vec<Option<f64>>,
    pub last_error: Option<String>,
    pub processes: ProcessView,
}

#[derive(Clone, Debug)]
pub struct AppState {
    pub queue_name: String,
    pub nodes: Vec<UiNode>,
    pub jobs: Vec<JobRecord>,
    pub selected_id: Option<String>,
    pub(super) selected_detail: Option<UiNode>,
    pub sort_key: SortKey,
    pub sort_direction: SortDirection,
    pub process_sort: ProcessSort,
    pub expanded: bool,
    pub show_help: bool,
    pub refresh_requested: bool,
    pub no_color: bool,
    pub updated_at: Option<Instant>,
    pub sample_latency: HashMap<String, Duration>,
    pub jobs_updated_at: Option<Instant>,
    pub job_store_error: Option<String>,
    pub status_message: Option<String>,
}

impl AppState {
    pub fn empty(queue_name: impl Into<String>) -> Self {
        Self {
            queue_name: queue_name.into(),
            nodes: Vec::new(),
            jobs: Vec::new(),
            selected_id: None,
            selected_detail: None,
            sort_key: SortKey::Id,
            sort_direction: SortDirection::Ascending,
            process_sort: ProcessSort::Cpu,
            expanded: false,
            show_help: false,
            refresh_requested: false,
            no_color: false,
            updated_at: None,
            sample_latency: HashMap::new(),
            jobs_updated_at: None,
            job_store_error: None,
            status_message: None,
        }
    }

    pub fn select_delta(&mut self, delta: isize) {
        if self.nodes.is_empty() {
            self.selected_id = None;
            self.selected_detail = None;
            return;
        }
        let selected_index = self
            .selected_id
            .as_ref()
            .and_then(|id| self.nodes.iter().position(|node| &node.identity.id == id));
        let count = self.nodes.len() as isize;
        let next = selected_index.map_or_else(
            || if delta < 0 { count - 1 } else { 0 },
            |index| (index as isize + delta).clamp(0, count - 1),
        ) as usize;
        self.selected_id = Some(self.nodes[next].identity.id.clone());
        self.selected_detail = None;
    }

    pub fn select_first(&mut self) {
        self.selected_id = self.nodes.first().map(|node| node.identity.id.clone());
        self.selected_detail = None;
    }

    pub fn select_last(&mut self) {
        self.selected_id = self.nodes.last().map(|node| node.identity.id.clone());
        self.selected_detail = None;
    }

    pub fn sort(&mut self, key: SortKey) {
        if self.sort_key == key {
            self.sort_direction = match self.sort_direction {
                SortDirection::Ascending => SortDirection::Descending,
                SortDirection::Descending => SortDirection::Ascending,
            };
        } else {
            self.sort_key = key;
            self.sort_direction = SortDirection::Descending;
        }
        self.sort_nodes();
    }

    pub fn sort_by_id(&mut self) {
        self.sort_key = SortKey::Id;
        self.sort_direction = SortDirection::Ascending;
        self.sort_nodes();
    }

    pub fn sort_nodes(&mut self) {
        let selected = self.selected_id.clone();
        let mut rows: Vec<_> = self
            .nodes
            .iter()
            .map(|node| SortRow::new(node.identity.id.clone(), resources(&node.metrics)))
            .collect();
        sort_rows(&mut rows, self.sort_key, self.sort_direction);
        let order: HashMap<_, _> = rows
            .into_iter()
            .enumerate()
            .map(|(index, row)| (row.id, index))
            .collect();
        self.nodes.sort_by_key(|node| order[&node.identity.id]);
        self.selected_id =
            selected.or_else(|| self.nodes.first().map(|node| node.identity.id.clone()));
    }

    pub fn selected(&self) -> Option<&UiNode> {
        let id = self.selected_id.as_ref()?;
        self.nodes
            .iter()
            .find(|node| &node.identity.id == id)
            .or_else(|| {
                self.selected_detail
                    .as_ref()
                    .filter(|node| &node.identity.id == id)
            })
    }

    pub fn selected_is_offline(&self) -> bool {
        let Some(id) = self.selected_id.as_ref() else {
            return false;
        };
        self.selected_detail
            .as_ref()
            .is_some_and(|node| &node.identity.id == id)
            && !self.nodes.iter().any(|node| &node.identity.id == id)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InputAction {
    Continue,
    Quit,
}

#[cfg(test)]
pub fn handle_key(state: &mut AppState, key: KeyEvent) -> InputAction {
    handle_key_with_node_page_size(state, key, MAX_VISIBLE_NODE_ROWS)
}

pub(super) fn handle_key_with_node_page_size(
    state: &mut AppState,
    key: KeyEvent,
    node_page_size: usize,
) -> InputAction {
    if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL)
        || key.code == KeyCode::Char('q')
    {
        return InputAction::Quit;
    }
    match key.code {
        KeyCode::Up | KeyCode::Char('k') => state.select_delta(-1),
        KeyCode::Down | KeyCode::Char('j') => state.select_delta(1),
        KeyCode::Left => state.select_delta(-(node_page_size.max(1) as isize)),
        KeyCode::Right => state.select_delta(node_page_size.max(1) as isize),
        KeyCode::PageUp => state.select_delta(-10),
        KeyCode::PageDown => state.select_delta(10),
        KeyCode::Home => state.select_first(),
        KeyCode::End => state.select_last(),
        KeyCode::Enter => {
            if state.show_help {
                state.show_help = false;
            } else {
                state.expanded = !state.expanded;
            }
        }
        KeyCode::Esc => {
            if state.show_help {
                state.show_help = false;
            } else {
                state.expanded = false;
            }
        }
        KeyCode::Char('c') => {
            if state.expanded {
                state.process_sort = ProcessSort::Cpu;
            } else {
                state.sort(SortKey::Cpu);
            }
        }
        KeyCode::Char('m') => {
            if state.expanded {
                state.process_sort = ProcessSort::Memory;
            } else {
                state.sort(SortKey::Memory);
            }
        }
        KeyCode::Char('n') => state.sort(SortKey::Network),
        KeyCode::Char('p') => state.sort(SortKey::Power),
        KeyCode::Char('i') => state.sort_by_id(),
        KeyCode::Char('r') => state.refresh_requested = true,
        KeyCode::Char('?') => state.show_help = !state.show_help,
        _ => {}
    }
    InputAction::Continue
}

pub(super) fn resources(view: &MetricView) -> ResourceValues {
    let MetricView::Available {
        snapshot,
        age,
        stale,
    } = view
    else {
        return ResourceValues::default();
    };
    let is_fresh = !stale;
    let power_age = snapshot
        .power_age_ms
        .map(Duration::from_millis)
        .map(|source_age| source_age.saturating_add(*age));
    let power_fresh =
        snapshot.power_watts.is_some() && power_age.is_some_and(|age| age <= POWER_CACHE_TTL);
    let gpu_age = snapshot
        .gpu_age_ms
        .map(Duration::from_millis)
        .map(|source_age| source_age.saturating_add(*age));
    let gpu_fresh = !stale
        && snapshot.gpu_percent.is_some()
        && gpu_age.is_some_and(|age| age < Duration::from_secs(8));
    ResourceValues {
        fresh: is_fresh,
        cpu_percent: snapshot.cpu_percent,
        cpu_max_percent: snapshot.cpu_max_percent,
        logical_cpu_percent: snapshot.logical_cpu_percent.clone(),
        cpu_temp_celsius: snapshot.cpu_temp_celsius,
        memory_used_bytes: snapshot.memory_used_bytes,
        memory_total_bytes: snapshot.memory_total_bytes,
        memory_compressed_bytes: snapshot.memory_compressed_bytes,
        swap_used_bytes: snapshot.swap_used_bytes,
        disk_read_bytes_per_sec: snapshot.disk_read_bytes_per_sec,
        disk_write_bytes_per_sec: snapshot.disk_write_bytes_per_sec,
        nfs_read_bytes_per_sec: snapshot.nfs_read_bytes_per_sec,
        nfs_write_bytes_per_sec: snapshot.nfs_write_bytes_per_sec,
        network_rx_bytes_per_sec: snapshot.network_rx_bytes_per_sec,
        network_tx_bytes_per_sec: snapshot.network_tx_bytes_per_sec,
        power_watts: snapshot.power_watts,
        power_scope: snapshot.power_scope.clone(),
        fan_speed_rpm: snapshot.fan_speed_rpm,
        power_fresh,
        gpu_percent: snapshot.gpu_percent,
        gpu_fresh,
    }
}

pub fn render(frame: &mut Frame<'_>, state: &AppState) {
    let area = frame.area();
    match layout_mode(area) {
        LayoutMode::TooSmall => render_too_small(frame, area),
        mode => render_dashboard(frame, area, state, mode),
    }
    if state.show_help && area.width >= 28 && area.height >= 10 {
        render_help(
            frame,
            centered(area, area.width.min(72), area.height.min(18)),
            state,
        );
    }
}

fn render_dashboard(frame: &mut Frame<'_>, area: Rect, state: &AppState, mode: LayoutMode) {
    let has_detail = area.height >= if mode == LayoutMode::Compact { 24 } else { 20 };
    let adaptive_node_height = adaptive_node_height(area.height, state.nodes.len());
    let adaptive_detail_height = area
        .height
        .saturating_sub(5 + 1 + adaptive_node_height)
        .max(1);
    let collapsed_detail_height = 8;
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints(if has_detail {
            [
                Constraint::Length(5),
                if state.expanded {
                    Constraint::Length(adaptive_node_height)
                } else {
                    Constraint::Min(5)
                },
                Constraint::Length(if state.expanded {
                    adaptive_detail_height
                } else {
                    collapsed_detail_height
                }),
                Constraint::Length(1),
            ]
        } else {
            [
                Constraint::Length(5),
                Constraint::Min(2),
                Constraint::Length(1),
                Constraint::Length(1),
            ]
        })
        .split(area);
    let task_counts = task_counts_by_node(&state.nodes, &state.jobs);
    render_summary(frame, chunks[0], state);
    render_nodes(frame, chunks[1], state, &task_counts);
    if has_detail {
        render_detail(frame, chunks[2], state, &task_counts);
    }
    render_footer(frame, chunks[3], state);
}

fn adaptive_node_height(area_height: u16, node_count: usize) -> u16 {
    let desired = (3 + node_count.min(MAX_VISIBLE_NODE_ROWS) as u16).max(3);
    let maximum = area_height.saturating_sub(5 + 1 + EXPANDED_DETAIL_MIN_HEIGHT);
    desired.min(maximum).max(3)
}

pub(super) fn node_page_size(area: Rect, node_count: usize, expanded: bool) -> usize {
    let node_height = if expanded {
        adaptive_node_height(area.height, node_count)
    } else {
        area.height
            .saturating_sub(5 + 1 + 8)
            .max(3)
            .min(3 + MAX_VISIBLE_NODE_ROWS as u16)
    };
    usize::from(node_height.saturating_sub(3)).clamp(1, MAX_VISIBLE_NODE_ROWS)
}

fn render_summary(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let scope_rows: Vec<_> = state
        .nodes
        .iter()
        .filter(|node| node.identity.compute_member)
        .map(|node| resources(&node.metrics))
        .collect();
    let cpu = aggregate_cpu(&scope_rows);
    let cpu_temperature = aggregate_cpu_temperature(&scope_rows);
    let memory = aggregate_memory(&scope_rows);
    let disk = aggregate_disk(&scope_rows);
    let network = aggregate_network(&scope_rows);
    let power = aggregate_power(&scope_rows);
    let known = state
        .nodes
        .iter()
        .filter(|node| {
            node.identity.compute_member && matches!(node.metrics, MetricView::Available { .. })
        })
        .count();
    let fresh = state
        .nodes
        .iter()
        .filter(|node| {
            node.identity.compute_member
                && matches!(node.metrics, MetricView::Available { stale: false, .. })
        })
        .count();
    let compute_nodes = state
        .nodes
        .iter()
        .filter(|node| node.identity.compute_member)
        .count();
    let pending = state
        .jobs
        .iter()
        .filter(|job| job.state == JobState::Pending)
        .count();
    let active = state
        .jobs
        .iter()
        .filter(|job| {
            matches!(
                job.state,
                JobState::Starting | JobState::Running | JobState::Cancelling
            )
        })
        .count();
    let job_summary = if state.job_store_error.is_some() {
        "Jobs N/A".into()
    } else {
        format!("{active} active · {pending} pending")
    };
    let timestamp = state
        .updated_at
        .map_or_else(|| "waiting".into(), |instant| format_age(instant.elapsed()));
    let sample_age = state
        .nodes
        .iter()
        .filter(|node| node.identity.compute_member)
        .filter_map(|node| match &node.metrics {
            MetricView::Available { age, .. } => Some(*age),
            MetricView::Loading | MetricView::Unavailable { .. } => None,
        })
        .max()
        .unwrap_or_default();
    let sample_status = if known > 0 && fresh < known {
        format!("Stale {}", format_age(sample_age))
    } else {
        format!("Updated {timestamp}")
    };
    let title_style = if state.no_color {
        Style::default().add_modifier(Modifier::BOLD)
    } else {
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD)
    };
    let summary = vec![Line::from(Span::styled(
        format!(
            " {}  ·  {}/{} compute nodes known   {}   {}",
            state.queue_name, known, compute_nodes, job_summary, sample_status
        ),
        title_style,
    ))];
    let cpu_text = aggregate_cpu_text(
        cpu.cpu_percent,
        cpu.cpu_max_percent,
        cpu.valid_nodes,
        cpu.total_nodes,
    );
    let memory_text = match (memory.used_bytes, memory.total_bytes) {
        (Some(used), Some(total)) => format!(
            "MEM(GiB) {:.1} / {:.1}{}{}",
            gib(used),
            gib(total),
            coverage(memory.valid_nodes, memory.total_nodes),
            memory_pressure_suffix(memory.compressed_bytes, memory.swap_used_bytes)
        ),
        _ => format!(
            "MEM(GiB) N/A{}",
            coverage(memory.valid_nodes, memory.total_nodes)
        ),
    };
    let power_text = if power.is_empty() {
        format!("Power N/A{}", coverage(0, scope_rows.len()))
    } else {
        format!(
            "Power {}",
            power
                .iter()
                .map(|(scope, aggregate)| format!(
                    "{:.1} W {scope}{}",
                    aggregate.watts,
                    coverage(aggregate.valid_nodes, aggregate.total_nodes)
                ))
                .collect::<Vec<_>>()
                .join(" · ")
        )
    };
    let disk_text = format!(
        "I/O(R/W) {}",
        match (disk.read_bytes_per_sec, disk.write_bytes_per_sec) {
            (Some(read), Some(write)) => format!(
                "{:.2}/{:.2} MB/s{}",
                read / 1_000_000.0,
                write / 1_000_000.0,
                coverage(disk.valid_nodes, disk.total_nodes)
            ),
            _ => format!("N/A{}", coverage(disk.valid_nodes, disk.total_nodes)),
        }
    );
    let network_text = format!(
        "NET(down/up) {}",
        match (network.rx_bytes_per_sec, network.tx_bytes_per_sec) {
            (Some(rx), Some(tx)) => format!(
                "{:.2}/{:.2} MB/s{}",
                rx / 1_000_000.0,
                tx / 1_000_000.0,
                coverage(network.valid_nodes, network.total_nodes)
            ),
            _ => format!("N/A{}", coverage(network.valid_nodes, network.total_nodes)),
        }
    );
    let mut summary = summary;
    let temperature_text = match cpu_temperature.max_celsius {
        Some(value) => format!(
            "TEMP max {value:.1}°C · {}/{}",
            cpu_temperature.valid_nodes, cpu_temperature.total_nodes
        ),
        None => format!(
            "TEMP max N/A · {}/{}",
            cpu_temperature.valid_nodes, cpu_temperature.total_nodes
        ),
    };
    if area.width < 100 {
        let compact_cpu = match (cpu.cpu_percent, cpu.cpu_max_percent) {
            (Some(value), Some(max)) => format!(
                "CPU% {value:.0}/{max:.0}{}",
                compact_coverage(cpu.valid_nodes, cpu.total_nodes)
            ),
            _ => format!(
                "CPU% N/A{}",
                compact_coverage(cpu.valid_nodes, cpu.total_nodes)
            ),
        };
        let compact_memory = match (memory.used_bytes, memory.total_bytes) {
            (Some(used), Some(total)) => format!(
                "MEM(GiB) {:.1}/{:.1}{}",
                gib(used),
                gib(total),
                compact_coverage(memory.valid_nodes, memory.total_nodes)
            ),
            _ => format!(
                "MEM(GiB) N/A{}",
                compact_coverage(memory.valid_nodes, memory.total_nodes)
            ),
        };
        let compact_temperature = match cpu_temperature.max_celsius {
            Some(value) => format!(
                "TEMP max {value:.1}°C {}/{}",
                cpu_temperature.valid_nodes, cpu_temperature.total_nodes
            ),
            None => format!(
                "TEMP max N/A {}/{}",
                cpu_temperature.valid_nodes, cpu_temperature.total_nodes
            ),
        };
        summary.push(Line::from(format!(
            " {compact_cpu}    {compact_memory}    {compact_temperature}"
        )));
        summary.push(Line::from(format!(
            " {disk_text}    {network_text}    {power_text}"
        )));
    } else {
        summary.push(Line::from(format!(
            " {cpu_text}    {memory_text}    {temperature_text}"
        )));
        summary.push(Line::from(format!(
            " {disk_text}    {network_text}    {power_text}"
        )));
    }
    let mut block = Block::bordered().border_type(ratatui::widgets::BorderType::Rounded);
    if !state.no_color {
        block = block.border_style(Style::default().fg(Color::DarkGray));
    }
    frame.render_widget(Paragraph::new(summary).block(block), area);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum NodeColumn {
    Node,
    Task,
    Cpu,
    Memory,
    Gpu,
    Disk,
    Network,
    Power,
    CpuTemp,
    Queues,
    Age,
}

impl NodeColumn {
    const PRIORITY: [Self; 11] = [
        Self::Node,
        Self::Task,
        Self::Cpu,
        Self::Memory,
        Self::Gpu,
        Self::Disk,
        Self::Network,
        Self::Power,
        Self::CpuTemp,
        Self::Queues,
        Self::Age,
    ];

    fn header(self) -> &'static str {
        match self {
            Self::Node => "NODE",
            Self::Task => "RUN/WAIT",
            Self::Cpu => "CPU%",
            Self::Memory => "MEM(GiB)",
            Self::Gpu => "GPU%",
            Self::Disk => "I/O(R/W)",
            Self::Network => "NET(down/up)",
            Self::Power => "POWER",
            Self::CpuTemp => "TEMP",
            Self::Queues => "QUEUES",
            Self::Age => "AGE",
        }
    }

    fn min_width(self) -> u16 {
        match self {
            Self::Node => 8,
            Self::Task => 8,
            Self::Cpu => 7,
            Self::Memory => 8,
            Self::Gpu => 5,
            Self::Disk | Self::Network => 13,
            Self::Power => 6,
            Self::CpuTemp => 6,
            Self::Queues => 6,
            Self::Age => 3,
        }
    }

    fn is_name(self) -> bool {
        matches!(self, Self::Node | Self::Queues)
    }

    fn preferred_width(self) -> u16 {
        match self {
            Self::Node => 12,
            Self::Task => 8,
            Self::Cpu => 8,
            Self::Memory => 11,
            Self::Gpu => 6,
            Self::Disk | Self::Network => 14,
            Self::Power => 8,
            Self::CpuTemp => 7,
            Self::Queues => 12,
            Self::Age => 5,
        }
    }

    fn max_width(self) -> u16 {
        match self {
            Self::Node | Self::Queues => 32,
            Self::Task => 8,
            Self::Cpu => 11,
            Self::Memory => 16,
            Self::Gpu => 7,
            Self::Disk | Self::Network => 20,
            Self::Power => 12,
            Self::CpuTemp => 8,
            Self::Age => 5,
        }
    }
}

fn visible_node_columns(
    width: u16,
    nodes: &[UiNode],
    task_counts: &HashMap<String, TaskCounts>,
) -> Vec<(NodeColumn, u16)> {
    // Reserve the table border and the two-cell row selection marker.
    let available = width.saturating_sub(4) as usize;
    let mut used = 0_usize;
    let mut columns = Vec::new();
    for column in NodeColumn::PRIORITY {
        let content_width = nodes
            .iter()
            .map(|node| UnicodeWidthStr::width(node_cell_value(node, column, task_counts).as_str()))
            .max()
            .unwrap_or(0)
            .min(usize::from(u16::MAX)) as u16;
        // Numeric cells must fit in full, including units and freshness markers.
        // Names have a stable compact width until every column is visible.
        let content_width = if column.is_name() {
            content_width.min(column.preferred_width())
        } else {
            content_width
        };
        let cell_width = column.min_width().max(content_width);
        let spacing = usize::from(!columns.is_empty());
        let required = usize::from(cell_width) + spacing;
        if used + required > available {
            break;
        }
        used += required;
        columns.push((column, cell_width));
    }

    // Keep these widths stable when admitting another column. Spending spare
    // space before the full set fits would make earlier columns shrink again.
    if columns.len() < NodeColumn::PRIORITY.len() {
        return columns;
    }

    let mut remaining = available.saturating_sub(used) as u16;
    for (column, allocated) in &mut columns {
        let content_width = nodes
            .iter()
            .map(|node| {
                UnicodeWidthStr::width(node_cell_value(node, *column, task_counts).as_str())
            })
            .max()
            .unwrap_or(0)
            .min(usize::from(column.max_width())) as u16;
        let wanted = column
            .preferred_width()
            .max(content_width)
            .min(column.max_width());
        let extra = wanted.saturating_sub(*allocated).min(remaining);
        *allocated += extra;
        remaining -= extra;
    }

    // If there is still room, grow flexible columns evenly so wide terminals
    // use the available space without allowing a single long name to dominate.
    const STRETCH_ORDER: [NodeColumn; 8] = [
        NodeColumn::Node,
        NodeColumn::Queues,
        NodeColumn::Disk,
        NodeColumn::Network,
        NodeColumn::Memory,
        NodeColumn::Power,
        NodeColumn::Cpu,
        NodeColumn::CpuTemp,
    ];
    while remaining > 0 {
        let mut grew = false;
        for stretch in STRETCH_ORDER {
            let Some((_, allocated)) = columns.iter_mut().find(|(column, _)| *column == stretch)
            else {
                continue;
            };
            if *allocated < stretch.max_width() && remaining > 0 {
                *allocated += 1;
                remaining -= 1;
                grew = true;
            }
        }
        if !grew {
            break;
        }
    }
    columns
}

fn render_nodes(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &AppState,
    task_counts: &HashMap<String, TaskCounts>,
) {
    let columns = visible_node_columns(area.width, &state.nodes, task_counts);
    let header = Row::new(columns.iter().map(|(column, width)| {
        Cell::from(truncate(column.header(), usize::from(*width)))
            .style(Style::default().add_modifier(Modifier::BOLD))
    }));
    let selected = state.selected_id.as_deref();
    let rows = state.nodes.iter().map(|node| {
        let cells = node_cells(node, &columns, task_counts);
        let id_style = if state.no_color {
            Style::default()
        } else {
            link_style(&node.metrics)
        };
        let cells = cells.into_iter().enumerate().map(|(index, value)| {
            let cell = Cell::from(value);
            if index == 0 {
                cell.style(id_style)
            } else {
                cell
            }
        });
        let style = if selected == Some(node.identity.id.as_str()) && !state.no_color {
            Style::default().bg(Color::Rgb(40, 55, 72))
        } else if state.no_color {
            Style::default()
        } else {
            link_style(&node.metrics)
        };
        Row::new(cells).style(style)
    });
    let constraints = columns
        .iter()
        .map(|(_, width)| Constraint::Length(*width))
        .collect::<Vec<_>>();
    let sort_label = match state.sort_key {
        SortKey::Id => "node ID",
        SortKey::Cpu => "CPU load",
        SortKey::Memory => "memory",
        SortKey::Network => "network",
        SortKey::Power => "power by scope",
    };
    let sort_arrow = if state.sort_direction == SortDirection::Descending {
        "↓"
    } else {
        "↑"
    };
    let table = Table::new(rows, constraints)
        .column_spacing(1)
        .header(header)
        .block(
            Block::bordered()
                .border_type(ratatui::widgets::BorderType::Rounded)
                .title(format!(" Nodes · {sort_label} {sort_arrow} ")),
        )
        .highlight_symbol("› ")
        .highlight_spacing(HighlightSpacing::Always)
        .row_highlight_style(if state.no_color {
            Style::default().add_modifier(Modifier::REVERSED)
        } else {
            Style::default().bg(Color::Blue)
        });
    let selected_index = state
        .selected_id
        .as_ref()
        .and_then(|id| state.nodes.iter().position(|node| &node.identity.id == id));
    let page_size = usize::from(area.height.saturating_sub(3)).clamp(1, MAX_VISIBLE_NODE_ROWS);
    let offset = selected_index
        .map(|index| (index / page_size) * page_size)
        .unwrap_or_default();
    let mut table_state = TableState::default()
        .with_offset(offset)
        .with_selected(selected_index);
    frame.render_stateful_widget(table, area, &mut table_state);
}

fn node_cells(
    node: &UiNode,
    columns: &[(NodeColumn, u16)],
    task_counts: &HashMap<String, TaskCounts>,
) -> Vec<String> {
    columns
        .iter()
        .map(|(column, width)| {
            let value = node_cell_value(node, *column, task_counts);
            if column.is_name() {
                truncate(&value, usize::from(*width))
            } else {
                value
            }
        })
        .collect()
}

fn node_cell_value(
    node: &UiNode,
    column: NodeColumn,
    task_counts: &HashMap<String, TaskCounts>,
) -> String {
    let res = resources(&node.metrics);
    let age = match &node.metrics {
        MetricView::Loading | MetricView::Unavailable { .. } => "—".to_owned(),
        MetricView::Available { age, .. } => format_age(*age),
    };
    let cpu = pair_percent(res.cpu_percent, res.cpu_max_percent);
    let cpu_temperature = cpu_temperature_text(res.cpu_temp_celsius);
    let memory = memory_text(&res);
    let disk = pair_rate(
        res.storage_read_bytes_per_sec(),
        res.storage_write_bytes_per_sec(),
    );
    let network = pair_rate(res.network_rx_bytes_per_sec, res.network_tx_bytes_per_sec);
    let power = power_cell(&node.metrics);
    let gpu = gpu_cell(&res);
    let queues = node.identity.queues.join(",");
    let display_id = if node.identity.role == NodeRole::Login {
        "login"
    } else {
        &node.identity.id
    };
    let tasks = task_counts
        .get(&node.identity.id)
        .copied()
        .unwrap_or_default();
    match column {
        NodeColumn::Node => display_id.to_owned(),
        NodeColumn::Task => format!("{}/{}", tasks.running, tasks.waiting),
        NodeColumn::Cpu => cpu.clone(),
        NodeColumn::Memory => memory.clone(),
        NodeColumn::Gpu => gpu.clone(),
        NodeColumn::Disk => disk.clone(),
        NodeColumn::Network => network.clone(),
        NodeColumn::Power => power.clone(),
        NodeColumn::CpuTemp => cpu_temperature.clone(),
        NodeColumn::Queues => queues,
        NodeColumn::Age => age.clone(),
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct TaskCounts {
    running: usize,
    waiting: usize,
}

fn task_counts_by_node(nodes: &[UiNode], all_jobs: &[JobRecord]) -> HashMap<String, TaskCounts> {
    let mut counts: HashMap<_, _> = nodes
        .iter()
        .map(|node| {
            let running = node
                .jobs
                .iter()
                .filter(|job| {
                    matches!(
                        job.state,
                        JobState::Starting | JobState::Running | JobState::Cancelling
                    )
                })
                .count();
            (
                node.identity.id.clone(),
                TaskCounts {
                    running,
                    waiting: 0,
                },
            )
        })
        .collect();
    let mut pending_by_node = HashMap::<String, usize>::new();
    let mut pending_by_queue = HashMap::<String, usize>::new();
    for job in all_jobs.iter().filter(|job| job.state == JobState::Pending) {
        if let Some(node) = job.spec.node.as_ref() {
            *pending_by_node.entry(node.to_string()).or_default() += 1;
        } else {
            *pending_by_queue
                .entry(job.spec.queue.to_string())
                .or_default() += 1;
        }
    }
    for node in nodes {
        let Some(task_count) = counts.get_mut(&node.identity.id) else {
            continue;
        };
        task_count.waiting = pending_by_node
            .get(&node.identity.id)
            .copied()
            .unwrap_or_default();
        if node.identity.compute_member {
            for queue in &node.identity.queues {
                task_count.waiting += pending_by_queue.get(queue).copied().unwrap_or_default();
            }
        }
    }
    counts
}

fn render_detail(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &AppState,
    task_counts: &HashMap<String, TaskCounts>,
) {
    let Some(node) = state.selected() else {
        frame.render_widget(
            Paragraph::new("No nodes configured").block(Block::bordered().title(" Selected node ")),
            area,
        );
        return;
    };
    let tasks = task_counts
        .get(&node.identity.id)
        .copied()
        .unwrap_or_default();
    let request_latency = state.sample_latency.get(&node.identity.id).map_or_else(
        || "N/A".to_owned(),
        |latency| format!("{}ms", latency.as_millis()),
    );
    if state.expanded {
        render_expanded_detail(
            frame,
            area,
            node,
            tasks,
            state.process_sort,
            state.no_color,
            state.selected_is_offline(),
            &request_latency,
        );
        return;
    }
    let selected_age = match &node.metrics {
        MetricView::Available { age, .. } => format_age(*age),
        _ => "N/A".into(),
    };
    let latest = node
        .cpu_history
        .iter()
        .map(|point| match point {
            None => '·',
            Some(value) if *value < 10.0 => '▁',
            Some(value) if *value < 25.0 => '▂',
            Some(value) if *value < 40.0 => '▃',
            Some(value) if *value < 55.0 => '▄',
            Some(value) if *value < 70.0 => '▅',
            Some(value) if *value < 85.0 => '▆',
            Some(value) if *value < 100.0 => '▇',
            Some(_) => '█',
        })
        .collect::<String>();
    let resources = resources(&node.metrics);
    let system_disk = disk_capacities(&node.metrics)
        .0
        .map(disk_capacity_value)
        .unwrap_or_else(|| "N/A".into());
    let display_id = if node.identity.role == NodeRole::Login {
        "login"
    } else {
        &node.identity.id
    };
    let info = vec![
        Line::from(vec![
            Span::styled(
                display_id,
                if state.no_color {
                    Style::default()
                } else {
                    link_style(&node.metrics)
                },
            ),
            Span::raw(format!(
                " · {}{} · sample age {selected_age} · request {request_latency}",
                node.identity.host,
                if state.selected_is_offline() {
                    " · OFFLINE · reconnecting"
                } else {
                    ""
                }
            )),
        ]),
        Line::from(format!(
            "Queues: {}",
            if node.identity.queues.is_empty() {
                "none".into()
            } else {
                node.identity.queues.join(", ")
            }
        )),
        Line::from(format!(
            "CPU% {}   MEM(GiB) {}{}   GPU% {}   POWER {}",
            pair_percent(resources.cpu_percent, resources.cpu_max_percent),
            memory_text(&resources),
            memory_pressure_suffix(resources.memory_compressed_bytes, resources.swap_used_bytes),
            gpu_cell(&resources),
            power_text(&node.metrics)
        )),
        Line::from(format!(
            "I/O(R/W) {}   NET(down/up) {}   FAN {}",
            pair_rate(
                resources.storage_read_bytes_per_sec(),
                resources.storage_write_bytes_per_sec()
            ),
            pair_rate(
                resources.network_rx_bytes_per_sec,
                resources.network_tx_bytes_per_sec
            ),
            fan_speed_detail_text(&node.metrics, resources.fan_speed_rpm)
        )),
        Line::from(format!(
            "TEMP {}   SYS DISK {system_disk}",
            cpu_temperature_text(resources.cpu_temp_celsius)
        )),
        Line::from(format!("CPU · last 60s  {latest}")),
        Line::from(format!(
            "Jobs: {} · RUN/WAIT {}/{} · database read {}",
            job_label(&node.jobs),
            tasks.running,
            tasks.waiting,
            state
                .jobs_updated_at
                .map_or_else(|| "N/A".into(), |at| format_age(at.elapsed()))
        )),
    ];
    let mut info = info;
    if node.jobs.len() > 1 {
        for job in &node.jobs {
            info.push(Line::from(format!(
                "Job {} {:?} · node {}",
                job.id,
                job.state,
                job.node.as_ref().map_or("unknown", |node| node.as_str())
            )));
        }
    }
    if let Some(error) = node.last_error.as_deref() {
        info.push(Line::from(format!("Last request error: {error}")));
    }
    if let MetricView::Available { snapshot, .. } = &node.metrics {
        for (metric, error) in &snapshot.errors {
            info.push(Line::from(format!("{metric}: {error}")));
        }
    }
    if let MetricView::Unavailable { reason } = &node.metrics {
        info.push(Line::from(format!("Unavailable: {reason}")));
    }
    frame.render_widget(
        Paragraph::new(info)
            .wrap(ratatui::widgets::Wrap { trim: true })
            .block(
                Block::bordered()
                    .border_type(ratatui::widgets::BorderType::Rounded)
                    .title(if state.expanded {
                        " Details · Esc to close "
                    } else {
                        " Selected node · Enter for details "
                    }),
            ),
        area,
    );
}

fn render_expanded_detail(
    frame: &mut Frame<'_>,
    area: Rect,
    node: &UiNode,
    tasks: TaskCounts,
    process_sort: ProcessSort,
    no_color: bool,
    selected_offline: bool,
    request_latency: &str,
) {
    let selected_age = match &node.metrics {
        MetricView::Available { age, .. } => format_age(*age),
        _ => "N/A".into(),
    };
    let resources = resources(&node.metrics);
    let queues = if node.identity.queues.is_empty() {
        "none".to_owned()
    } else {
        node.identity.queues.join(", ")
    };
    let block = Block::bordered()
        .border_type(ratatui::widgets::BorderType::Rounded)
        .title(" Details · c CPU ↓ · m Memory ↓ · Esc to close ");
    let inner = block.inner(area);
    let split_layout =
        area.width >= DETAIL_SPLIT_MIN_WIDTH && area.height >= DETAIL_SPLIT_MIN_HEIGHT;
    let header = detail_header_line(
        node,
        &selected_age,
        request_latency,
        &queues,
        no_color,
        selected_offline,
    );
    if split_layout {
        render_split_expanded_detail(
            frame,
            area,
            header,
            node,
            tasks,
            process_sort,
            no_color,
            &resources,
        );
        return;
    }
    frame.render_widget(block, area);

    let (system_disk, external_disks) = disk_capacities(&node.metrics);
    let external_disk_line = (inner.height > DETAIL_BASE_ROWS + DETAIL_MIN_PROCESS_ROWS)
        .then(|| external_disk_capacity_line(external_disks, inner.width as usize))
        .flatten();
    let external_disk_rows = usize::from(external_disk_line.is_some());
    let mut constraints =
        vec![Constraint::Length(1); DETAIL_BASE_ROWS as usize + external_disk_rows];
    constraints.push(Constraint::Min(1));
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(inner);
    frame.render_widget(Paragraph::new(header), chunks[0]);
    frame.render_widget(
        Paragraph::new(format!(
            "CPU% {}   MEM(GiB) {}{}   GPU% {}   TEMP {}",
            pair_percent(resources.cpu_percent, resources.cpu_max_percent),
            memory_text(&resources),
            memory_pressure_suffix(resources.memory_compressed_bytes, resources.swap_used_bytes),
            gpu_cell(&resources),
            cpu_temperature_text(resources.cpu_temp_celsius)
        )),
        chunks[1],
    );
    frame.render_widget(
        Paragraph::new(format!(
            "I/O(R/W) {}   NET(down/up) {}",
            pair_rate(
                resources.storage_read_bytes_per_sec(),
                resources.storage_write_bytes_per_sec()
            ),
            pair_rate(
                resources.network_rx_bytes_per_sec,
                resources.network_tx_bytes_per_sec
            ),
        )),
        chunks[2],
    );
    frame.render_widget(
        Paragraph::new(format!(
            "POWER {}   FAN {}   {}",
            power_text(&node.metrics),
            fan_speed_detail_text(&node.metrics, resources.fan_speed_rpm),
            system_disk.map_or_else(
                || "SYS DISK N/A".into(),
                |disk| disk_capacity_line("SYS DISK", disk)
            )
        )),
        chunks[3],
    );
    if let Some(line) = external_disk_line {
        frame.render_widget(Paragraph::new(line), chunks[4]);
    }
    let jobs_index = DETAIL_BASE_ROWS as usize - 1 + external_disk_rows;
    let processes_index = DETAIL_BASE_ROWS as usize + external_disk_rows;
    frame.render_widget(
        Paragraph::new(format!(
            "Jobs {} · RUN/WAIT {}/{} · {}",
            job_label(&node.jobs),
            tasks.running,
            tasks.waiting,
            process_status(&node.processes, process_sort)
        )),
        chunks[jobs_index],
    );
    render_process_table(
        frame,
        chunks[processes_index],
        &node.processes,
        process_sort,
    );
}

fn detail_header_line<'a>(
    node: &'a UiNode,
    selected_age: &str,
    request_latency: &str,
    queues: &str,
    no_color: bool,
    selected_offline: bool,
) -> Line<'a> {
    let display_id = if node.identity.role == NodeRole::Login {
        "login"
    } else {
        &node.identity.id
    };
    Line::from(vec![
        Span::styled(
            display_id,
            if no_color {
                Style::default()
            } else {
                link_style(&node.metrics)
            },
        ),
        Span::raw(format!(
            " · {}{} · sample age {selected_age} · request {request_latency} · queues {queues}",
            node.identity.host,
            if selected_offline {
                " · OFFLINE · reconnecting"
            } else {
                ""
            }
        )),
    ])
}

pub(super) fn render_process_table(
    frame: &mut Frame<'_>,
    area: Rect,
    processes: &ProcessView,
    process_sort: ProcessSort,
) {
    let mut rows = match processes {
        ProcessView::Available { rows, .. } => rows.clone(),
        ProcessView::Loading | ProcessView::Unavailable { .. } => Vec::new(),
    };
    sort_processes(&mut rows, process_sort);
    const FULL_FIXED_WIDTH: u16 = 7 + 8 + 9 + 12;
    const FULL_COLUMN_GAPS: u16 = 4;
    const MIN_COMMAND_HEADER_WIDTH: u16 = 7;
    let command_width = area
        .width
        .saturating_sub(FULL_FIXED_WIDTH + FULL_COLUMN_GAPS);
    if command_width >= MIN_COMMAND_HEADER_WIDTH {
        let table = Table::new(
            rows.iter()
                .map(|process| process_row(process, usize::from(command_width))),
            [
                Constraint::Length(7),
                Constraint::Length(8),
                Constraint::Length(9),
                Constraint::Length(12),
                Constraint::Length(command_width),
            ],
        )
        .header(process_table_header(command_width));
        frame.render_widget(table, area);
        return;
    }
    const COMPACT_FIXED_WIDTH: u16 = 6 + 6 + 5;
    const COMPACT_COLUMN_GAPS: u16 = 3;
    let command_width = area
        .width
        .saturating_sub(COMPACT_FIXED_WIDTH + COMPACT_COLUMN_GAPS)
        .max(4);
    let table = Table::new(
        rows.iter()
            .map(|process| process_row_compact(process, usize::from(command_width))),
        [
            Constraint::Length(6),
            Constraint::Length(6),
            Constraint::Length(5),
            Constraint::Length(command_width),
        ],
    )
    .header(
        Row::new(["PID", "CPU%", "MEM", "COMMAND"])
            .style(Style::default().add_modifier(Modifier::BOLD)),
    );
    frame.render_widget(table, area);
}

fn process_table_header(command_width: u16) -> Row<'static> {
    Row::new([
        Cell::from("PID"),
        Cell::from("CPU%"),
        Cell::from("MEM"),
        Cell::from("TIME"),
        Cell::from(truncate("COMMAND", usize::from(command_width))),
    ])
    .style(Style::default().add_modifier(Modifier::BOLD))
}

fn render_split_expanded_detail(
    frame: &mut Frame<'_>,
    area: Rect,
    header: Line<'_>,
    node: &UiNode,
    tasks: TaskCounts,
    process_sort: ProcessSort,
    no_color: bool,
    resources: &ResourceValues,
) {
    let body = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Min(1)])
        .split(area);
    frame.render_widget(
        Paragraph::new(header).style(Style::default().add_modifier(Modifier::BOLD)),
        body[0],
    );

    let pane_width = body[1].width.saturating_sub(1);
    let process_width = if pane_width < 110 {
        (((pane_width as u32 * 46) / 100) as u16)
            .clamp(36, 52)
            .min(pane_width.saturating_sub(39))
    } else {
        (((pane_width as u32 * 35) / 100) as u16)
            .clamp(70, 90)
            .min(pane_width.saturating_sub(50))
    };
    let resource_width = pane_width.saturating_sub(process_width);
    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Length(process_width),
            Constraint::Length(1),
            Constraint::Length(resource_width),
        ])
        .split(body[1]);
    let process_block = Block::bordered()
        .border_type(ratatui::widgets::BorderType::Rounded)
        .title(" TOP · c CPU ↓ · m Memory ↓ ");
    let process_inner = process_block.inner(panes[0]);
    frame.render_widget(process_block, panes[0]);
    let process_pane = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Min(1)])
        .split(process_inner);
    frame.render_widget(
        Paragraph::new(format!(
            "Jobs {} · RUN/WAIT {}/{} · {}",
            job_label(&node.jobs),
            tasks.running,
            tasks.waiting,
            process_status(&node.processes, process_sort)
        )),
        process_pane[0],
    );
    render_process_table(frame, process_pane[1], &node.processes, process_sort);
    render_resource_panel(frame, panes[2], resources, &node.metrics, no_color);
}

pub(super) fn logical_cpu_columns(width: u16, processor_count: usize) -> usize {
    if processor_count == 0 {
        return 1;
    }
    (usize::from(width / LOGICAL_CPU_CELL_MIN_WIDTH))
        .max(1)
        .min(processor_count)
}

pub(super) fn disk_capacity_columns(width: u16, disk_count: usize) -> usize {
    if disk_count == 0 {
        return 1;
    }
    (usize::from(width / DISK_GAUGE_MIN_WIDTH))
        .max(1)
        .min(disk_count)
}

fn render_resource_panel(
    frame: &mut Frame<'_>,
    area: Rect,
    resources: &ResourceValues,
    metrics: &MetricView,
    no_color: bool,
) {
    let resource_title = match metrics {
        MetricView::Available { snapshot, .. } => snapshot
            .chip_label
            .as_deref()
            .map(str::trim)
            .filter(|label| !label.is_empty())
            .map(|label| format!(" {label} "))
            .unwrap_or_else(|| " RESOURCES ".to_owned()),
        MetricView::Loading | MetricView::Unavailable { .. } => " RESOURCES ".to_owned(),
    };
    let block = Block::bordered()
        .border_type(ratatui::widgets::BorderType::Rounded)
        .title(resource_title);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let (system_disk, disks) = disk_capacities(metrics);
    let external_disks = disks
        .iter()
        .filter(|disk| !is_recovery_volume(disk))
        .collect::<Vec<_>>();
    let logical_cpus = resources
        .logical_cpu_percent
        .as_ref()
        .filter(|values| !values.is_empty())
        .map(Vec::len)
        .or_else(|| {
            resources
                .cpu_max_percent
                .filter(|maximum| maximum.is_finite() && *maximum > 0.0)
                .map(|maximum| (maximum / 100.0).round().clamp(1.0, 256.0) as usize)
        })
        .unwrap_or(0);
    let columns = logical_cpu_columns(inner.width, logical_cpus);
    let core_rows = logical_cpus.max(1).div_ceil(columns);
    let core_section_rows = if logical_cpus == 0 { 1 } else { core_rows };
    let base_rows = core_section_rows + 2;
    let remaining_rows = usize::from(inner.height).saturating_sub(base_rows);
    let show_io_network = remaining_rows >= 2;
    let rows_after_io = remaining_rows.saturating_sub(usize::from(show_io_network));
    let show_system_disk = system_disk.is_some() && rows_after_io >= 1;
    let rows_after_system = rows_after_io.saturating_sub(usize::from(show_system_disk));
    let external_columns = disk_capacity_columns(inner.width, external_disks.len());
    let maximum_external_rows = external_disks.len().div_ceil(external_columns);
    let external_rows = maximum_external_rows.min(rows_after_system);
    let visible_rows =
        base_rows + usize::from(show_io_network) + usize::from(show_system_disk) + external_rows;
    let constraints = vec![Constraint::Length(1); visible_rows];
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(inner);
    let mut row = 0;

    if logical_cpus == 0 {
        frame.render_widget(
            Paragraph::new(Span::styled(
                "per-processor data unavailable",
                resource_label_style(Color::DarkGray, no_color),
            )),
            rows[row],
        );
        row += 1;
    } else {
        for core_row in 0..core_rows {
            let first_core = core_row * columns;
            let end_core = (first_core + columns).min(logical_cpus);
            let cells = Layout::default()
                .direction(Direction::Horizontal)
                .constraints(vec![Constraint::Ratio(1, columns as u32); columns])
                .split(rows[row]);
            for core in first_core..end_core {
                render_logical_cpu(
                    frame,
                    cells[core - first_core],
                    core,
                    resources
                        .logical_cpu_percent
                        .as_ref()
                        .and_then(|values| values.get(core))
                        .copied(),
                    logical_cpus,
                    no_color,
                );
            }
            row += 1;
        }
    }

    let memory_ratio = resource_ratio(
        resources.memory_used_bytes.map(|used| used as f64),
        resources.memory_total_bytes.map(|total| total as f64),
    )
    .unwrap_or(0.0);
    let memory_label = match (resources.memory_used_bytes, resources.memory_total_bytes) {
        (Some(_), Some(total)) if total > 0 => {
            format!(
                "MEM(GiB) {} · {:.0}%",
                memory_text(resources),
                memory_ratio * 100.0
            )
        }
        _ => "MEM(GiB) N/A".into(),
    };
    let gpu_ratio = resources
        .gpu_percent
        .filter(|value| resources.gpu_fresh && value.is_finite() && (0.0..=100.0).contains(value))
        .map(|value| value / 100.0)
        .unwrap_or(0.0);
    let gpu_value = gpu_cell(resources);
    let gpu_label = if gpu_value == "N/A" {
        "GPU% N/A".into()
    } else {
        format!("GPU% {gpu_value}%")
    };
    let memory_gpu = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Ratio(1, 2), Constraint::Ratio(1, 2)])
        .split(rows[row]);
    let compact_gauges = memory_gpu[0].width < 26;
    let memory_label = if compact_gauges {
        format!(
            "MEM {} {:.0}%",
            memory_text(resources),
            memory_ratio * 100.0
        )
    } else if memory_gpu[0].width >= 36 && resources.memory_total_bytes.is_some_and(|total| total > 0) {
        format!(
            "{memory_label}{}",
            memory_pressure_suffix(resources.memory_compressed_bytes, resources.swap_used_bytes)
        )
    } else {
        memory_label
    };
    let gpu_label = if compact_gauges {
        if gpu_value == "N/A" {
            "GPU N/A".into()
        } else {
            format!("GPU {gpu_value}%")
        }
    } else {
        gpu_label
    };
    frame.render_widget(
        Gauge::default()
            .ratio(memory_ratio)
            .label(memory_label)
            .use_unicode(true)
            .gauge_style(resource_gauge_style(Color::Green, no_color)),
        memory_gpu[0],
    );
    frame.render_widget(
        Gauge::default()
            .ratio(gpu_ratio)
            .label(gpu_label)
            .use_unicode(true)
            .gauge_style(resource_gauge_style(Color::Magenta, no_color)),
        memory_gpu[1],
    );
    row += 1;

    let sensor_values = [
        ("POWER", power_text(metrics), Color::Yellow),
        (
            "TEMP",
            cpu_temperature_text(resources.cpu_temp_celsius),
            Color::Red,
        ),
        (
            "FAN",
            fan_speed_detail_text(metrics, resources.fan_speed_rpm),
            Color::Cyan,
        ),
    ];
    let sensor_cells = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Ratio(1, 3),
            Constraint::Ratio(1, 3),
            Constraint::Ratio(1, 3),
        ])
        .split(rows[row]);
    for ((label, value, color), cell) in sensor_values.into_iter().zip(sensor_cells.iter()) {
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled(label, resource_label_style(color, no_color)),
                Span::raw(format!(" {value}")),
            ])),
            *cell,
        );
    }
    row += 1;

    if show_io_network {
        let io_network = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Ratio(1, 2), Constraint::Ratio(1, 2)])
            .split(rows[row]);
        let compact_io = io_network[0].width < 26;
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled(
                    if compact_io { "I/O" } else { "I/O(R/W)" },
                    resource_label_style(Color::Blue, no_color),
                ),
                Span::raw(format!(
                    " {}",
                    pair_rate(
                        resources.storage_read_bytes_per_sec(),
                        resources.storage_write_bytes_per_sec(),
                    )
                )),
            ])),
            io_network[0],
        );
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled(
                    if compact_io { "NET" } else { "NET(down/up)" },
                    resource_label_style(Color::LightBlue, no_color),
                ),
                Span::raw(format!(
                    " {}",
                    pair_rate(
                        resources.network_rx_bytes_per_sec,
                        resources.network_tx_bytes_per_sec,
                    )
                )),
            ])),
            io_network[1],
        );
        row += 1;
    }

    if show_system_disk {
        let (disk_ratio, disk_label) = system_disk.map_or_else(
            || (0.0, "SYS DISK N/A".into()),
            |disk| {
                let ratio =
                    resource_ratio(Some(disk.used_bytes as f64), Some(disk.total_bytes as f64))
                        .unwrap_or(0.0);
                (ratio, disk_capacity_line("SYS DISK", disk))
            },
        );
        frame.render_widget(
            Gauge::default()
                .ratio(disk_ratio)
                .label(disk_label)
                .use_unicode(true)
                .gauge_style(resource_gauge_style(Color::Blue, no_color)),
            rows[row],
        );
        row += 1;
    }
    for disk_row in 0..external_rows {
        let first = disk_row * external_columns;
        let end = (first + external_columns).min(external_disks.len());
        let cells = Layout::default()
            .direction(Direction::Horizontal)
            .constraints(vec![
                Constraint::Ratio(1, external_columns as u32);
                external_columns
            ])
            .split(rows[row]);
        for (disk, cell) in external_disks[first..end].iter().zip(cells.iter()) {
            let ratio = resource_ratio(Some(disk.used_bytes as f64), Some(disk.total_bytes as f64))
                .unwrap_or(0.0);
            frame.render_widget(
                Gauge::default()
                    .ratio(ratio)
                    .label(external_disk_gauge_label(disk))
                    .use_unicode(true)
                    .gauge_style(resource_gauge_style(Color::Blue, no_color)),
                *cell,
            );
        }
        row += 1;
    }
}

fn render_logical_cpu(
    frame: &mut Frame<'_>,
    area: Rect,
    index: usize,
    value: Option<f64>,
    processor_count: usize,
    no_color: bool,
) {
    let digits = processor_count.to_string().len().max(1);
    let prefix_width = 1 + digits + 1;
    let content_width = usize::from(area.width.saturating_sub(1));
    let bar_width = content_width.saturating_sub(prefix_width + 5);
    let value = value.filter(|value| value.is_finite() && (0.0..=100.0).contains(value));
    let prefix = format!("C{:<digits$} ", index + 1);
    let mut spans = vec![Span::styled(
        prefix,
        resource_label_style(Color::DarkGray, no_color),
    )];
    if let Some(value) = value {
        let filled = ((value / 100.0) * bar_width as f64).round() as usize;
        let color = if value >= 85.0 {
            Color::Red
        } else if value >= 60.0 {
            Color::Yellow
        } else {
            Color::Green
        };
        let bar_style = resource_label_style(color, no_color);
        spans.push(Span::styled("█".repeat(filled.min(bar_width)), bar_style));
        spans.push(Span::styled(
            "░".repeat(bar_width.saturating_sub(filled)),
            resource_label_style(Color::DarkGray, no_color),
        ));
        spans.push(Span::styled(
            format!(" {value:>3.0}%"),
            resource_label_style(color, no_color),
        ));
    } else {
        spans.push(Span::styled(
            "·".repeat(bar_width),
            resource_label_style(Color::DarkGray, no_color),
        ));
        spans.push(Span::styled(
            "  N/A",
            resource_label_style(Color::DarkGray, no_color),
        ));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn resource_label_style(color: Color, no_color: bool) -> Style {
    if no_color {
        Style::default()
    } else {
        Style::default().fg(color).add_modifier(Modifier::BOLD)
    }
}

fn resource_gauge_style(color: Color, no_color: bool) -> Style {
    if no_color {
        Style::default()
    } else {
        Style::default().fg(color).bg(Color::DarkGray)
    }
}

fn resource_ratio(value: Option<f64>, maximum: Option<f64>) -> Option<f64> {
    let (value, maximum) = (value?, maximum?);
    (value.is_finite() && maximum.is_finite() && maximum > 0.0)
        .then(|| (value / maximum).clamp(0.0, 1.0))
}

fn disk_capacities(view: &MetricView) -> (Option<&DiskCapacity>, &[DiskCapacity]) {
    match view {
        MetricView::Available { snapshot, .. } => (
            snapshot.system_disk_capacity.as_ref(),
            &snapshot.external_disk_capacities,
        ),
        MetricView::Loading | MetricView::Unavailable { .. } => (None, &[]),
    }
}

fn disk_capacity_line(label: &str, disk: &DiskCapacity) -> String {
    format!("{label} {}", disk_capacity_value(disk))
}

fn external_disk_capacity_line(disks: &[DiskCapacity], max_width: usize) -> Option<String> {
    let entries = disks
        .iter()
        .filter(|disk| !is_recovery_volume(disk))
        .map(|disk| format!("{} {}", external_disk_name(disk), disk_capacity_value(disk)))
        .collect::<Vec<_>>();
    if entries.is_empty() {
        return None;
    }
    Some(truncate(&format!("EXT {}", entries.join(" · ")), max_width))
}

fn external_disk_gauge_label(disk: &DiskCapacity) -> String {
    format!("{} {}", external_disk_name(disk), disk_capacity_value(disk))
}

fn external_disk_name(disk: &DiskCapacity) -> &str {
    disk.mount_point
        .strip_prefix("/Volumes/")
        .unwrap_or(&disk.mount_point)
        .split('/')
        .next()
        .filter(|name| !name.is_empty())
        .unwrap_or("volume")
}

fn is_recovery_volume(disk: &DiskCapacity) -> bool {
    disk.mount_point
        .strip_prefix("/Volumes/")
        .is_some_and(|name| name.eq_ignore_ascii_case("Recovery"))
}

fn disk_capacity_value(disk: &DiskCapacity) -> String {
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const TIB: f64 = GIB * 1024.0;
    let (unit, divisor) = if disk.total_bytes as f64 >= TIB {
        ("TiB", TIB)
    } else {
        ("GiB", GIB)
    };
    format!(
        "{:.1}/{:.1} {unit}",
        disk.used_bytes.min(disk.total_bytes) as f64 / divisor,
        disk.total_bytes as f64 / divisor
    )
}

fn process_status(view: &ProcessView, sort: ProcessSort) -> String {
    let sort_label = match sort {
        ProcessSort::Cpu => "CPU ↓",
        ProcessSort::Memory => "Memory ↓",
    };
    match view {
        ProcessView::Loading => {
            format!("Processes · sorted {sort_label} · sampling selected node…")
        }
        ProcessView::Unavailable { reason } => {
            format!("Processes · sorted {sort_label} · unavailable: {reason}")
        }
        ProcessView::Available {
            rows,
            age,
            stale,
            warning,
        } => {
            let freshness = if *stale { " · STALE" } else { "" };
            let no_processes = if rows.is_empty() {
                " · no processes reported"
            } else {
                ""
            };
            let warning = warning
                .as_deref()
                .map(|warning| format!(" · refresh failed: {warning}"))
                .unwrap_or_default();
            format!(
                "Processes · sorted {sort_label} · updated {} ago{freshness}{no_processes}{warning}",
                format_age(*age)
            )
        }
    }
}

fn process_row(process: &ProcessInfo, command_width: usize) -> Row<'static> {
    Row::new([
        process.pid.to_string(),
        format!("{:.1}", process.cpu_percent),
        process.memory.clone(),
        process.cpu_time.clone(),
        truncate(&process.command, command_width),
    ])
}

fn process_row_compact(process: &ProcessInfo, command_width: usize) -> Row<'static> {
    Row::new([
        process.pid.to_string(),
        format!("{:.1}", process.cpu_percent),
        process.memory.clone(),
        truncate(&process.command, command_width),
    ])
}

pub(super) fn job_label(jobs: &[JobRecord]) -> String {
    match jobs {
        [] => "—".into(),
        [job] => format!("{} {:?}", job.id, job.state),
        _ => "CONFLICT".into(),
    }
}

fn power_cell(view: &MetricView) -> String {
    let Some((watts, scope, age)) = power_reading(view) else {
        return "N/A".into();
    };
    let scope = if scope.eq_ignore_ascii_case("soc") || scope.eq_ignore_ascii_case("system") {
        String::new()
    } else {
        format!(" {scope}")
    };
    let age = match age {
        Some(age) if age < POWER_STALE_AFTER => "",
        Some(_) => "*",
        None => "?",
    };
    format!("{watts:.1}W{scope}{age}")
}

pub(super) fn power_text(view: &MetricView) -> String {
    match power_reading(view) {
        Some((watts, scope, Some(age))) => {
            let scope = detail_power_scope(scope);
            let freshness = if age >= POWER_STALE_AFTER { "*" } else { "" };
            format!("{watts:.1} W{scope}{freshness}")
        }
        Some((watts, scope, None)) => {
            format!("{watts:.1} W{}?", detail_power_scope(scope))
        }
        None => "N/A".into(),
    }
}

fn detail_power_scope(scope: &str) -> String {
    if scope.eq_ignore_ascii_case("soc") || scope.eq_ignore_ascii_case("system") {
        String::new()
    } else {
        format!(" {scope}")
    }
}

fn power_reading(view: &MetricView) -> Option<(f64, &str, Option<Duration>)> {
    let MetricView::Available { snapshot, age, .. } = view else {
        return None;
    };
    let (Some(watts), Some(scope)) = (snapshot.power_watts, snapshot.power_scope.as_deref()) else {
        return None;
    };
    let age = snapshot
        .power_age_ms
        .map(Duration::from_millis)
        .map(|source_age| source_age.saturating_add(*age));
    if age.is_some_and(|age| age > POWER_CACHE_TTL) {
        return None;
    }
    Some((watts, scope, age))
}

fn render_footer(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let hint = if state.show_help {
        "? Close help"
    } else if state.expanded {
        "q Quit   ↑↓/jk Select   ←→ Page   c CPU process ↓   m Memory process ↓   n Network   p Power   Enter Collapse   ? Help"
    } else {
        "q Quit   ↑↓/jk Select   ←→ Page   Enter Details   c CPU   m Memory   n Network   p Power   r Refresh   ? Help"
    };
    let status = state
        .status_message
        .as_deref()
        .or(state.job_store_error.as_deref())
        .unwrap_or(hint);
    let color = if !state.no_color && state.status_message.is_some() {
        Color::Yellow
    } else {
        Color::DarkGray
    };
    frame.render_widget(
        Paragraph::new(truncate(status, area.width as usize))
            .style(Style::default().fg(if state.no_color { Color::Reset } else { color })),
        area,
    );
}

fn render_too_small(frame: &mut Frame<'_>, area: Rect) {
    let text = if area.width >= 12 {
        "mtop · q quits"
    } else {
        "q quits"
    };
    frame.render_widget(Paragraph::new(text).alignment(Alignment::Center), area);
}

fn render_help(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let sort_help = if state.expanded {
        " c / m            Sort processes by CPU↓ / memory↓"
    } else {
        " c / m            Sort nodes by CPU / memory"
    };
    let text = vec![
        Line::from(Span::styled(
            " mtop controls ",
            Style::default().add_modifier(Modifier::BOLD),
        )),
        Line::from(" q / Ctrl-C       Quit and restore terminal"),
        Line::from(" ↑↓ / j k         Select node"),
        Line::from(" ← / →            Previous / next 10-node page"),
        Line::from(" PageUp/Down      Scroll node list"),
        Line::from(" Enter / Esc      Toggle details / close help"),
        Line::from(sort_help),
        Line::from(" n / p            Sort nodes by network / power"),
        Line::from(" i                Sort by node ID"),
        Line::from(" r                Request a refresh"),
        Line::from(" ?                Close this help"),
        Line::from(" CPU values are actual percent (8 CPUs can reach 800%)."),
        Line::from(" Unknown or stale values are shown as N/A or STALE."),
    ];
    let mut paragraph = Paragraph::new(text).block(
        Block::bordered()
            .border_type(ratatui::widgets::BorderType::Rounded)
            .title(" Help "),
    );
    if !state.no_color {
        paragraph = paragraph.style(Style::default().bg(Color::Black).fg(Color::White));
    }
    frame.render_widget(paragraph, area);
}

fn centered(area: Rect, width: u16, height: u16) -> Rect {
    Rect::new(
        area.x + area.width.saturating_sub(width) / 2,
        area.y + area.height.saturating_sub(height) / 2,
        width.min(area.width),
        height.min(area.height),
    )
}

fn link_style(view: &MetricView) -> Style {
    match view {
        MetricView::Available { stale: false, .. } => Style::default().fg(Color::Green),
        MetricView::Unavailable { .. } => Style::default().fg(Color::Red),
        MetricView::Available { stale: true, .. } | MetricView::Loading => {
            Style::default().fg(Color::Yellow)
        }
    }
}

fn aggregate_cpu_text(value: Option<f64>, max: Option<f64>, valid: usize, total: usize) -> String {
    match (value, max) {
        (Some(value), Some(max)) => format!("CPU% {value:.0}/{max:.0}{}", coverage(valid, total)),
        _ => format!("CPU% N/A{}", coverage(valid, total)),
    }
}

fn coverage(valid: usize, total: usize) -> String {
    if total > 0 && valid < total {
        format!(" · partial {valid}/{total}")
    } else {
        String::new()
    }
}

fn compact_coverage(valid: usize, total: usize) -> String {
    if total > 0 && valid < total {
        format!(" · {valid}/{total}")
    } else {
        String::new()
    }
}

fn pair_percent(value: Option<f64>, max: Option<f64>) -> String {
    match (value, max) {
        (Some(value), Some(max)) => format!("{value:.0}/{max:.0}"),
        _ => "N/A".into(),
    }
}

fn pair_rate(first: Option<f64>, second: Option<f64>) -> String {
    match (first, second) {
        (Some(a), Some(b)) => format!("{:.1}/{:.1} MB/s", a / 1_000_000.0, b / 1_000_000.0),
        _ => "N/A".into(),
    }
}

fn memory_text(resources: &ResourceValues) -> String {
    match (resources.memory_used_bytes, resources.memory_total_bytes) {
        (Some(used), Some(total)) => format!("{:.1}/{:.1}", gib(used), gib(total)),
        _ => "N/A".into(),
    }
}

fn memory_pressure_suffix(
    compressed_bytes: Option<u64>,
    swap_used_bytes: Option<u64>,
) -> String {
    let mut parts = Vec::with_capacity(2);
    if let Some(compressed) = compressed_bytes.filter(|bytes| *bytes > 0) {
        parts.push(format!("CMP {:.1}G", gib(compressed)));
    }
    if let Some(swap) = swap_used_bytes.filter(|bytes| *bytes > 0) {
        parts.push(format!("SWP {:.1}G", gib(swap)));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(" · {}", parts.join(" · "))
    }
}

fn cpu_temperature_text(value: Option<f64>) -> String {
    match value {
        Some(value) if value.is_finite() && value > 0.0 && value < 150.0 => {
            format!("{value:.1}°C")
        }
        _ => "N/A".into(),
    }
}

fn fan_speed_text(value: Option<f64>) -> String {
    match value {
        Some(value) if value.is_finite() && (0.0..=100_000.0).contains(&value) => {
            format!("{value:.0} RPM")
        }
        _ => "N/A".into(),
    }
}

fn fan_speed_detail_text(view: &MetricView, value: Option<f64>) -> String {
    if matches!(
        view,
        MetricView::Available { snapshot, .. }
            if snapshot.errors.contains_key("fan_speed")
    ) {
        "N/A (update Agent)".into()
    } else {
        fan_speed_text(value)
    }
}

fn gpu_cell(resources: &ResourceValues) -> String {
    match resources
        .gpu_percent
        .filter(|value| resources.gpu_fresh && value.is_finite() && (0.0..=100.0).contains(value))
    {
        Some(value) => format!("{value:.1}"),
        None => "N/A".into(),
    }
}

fn gib(bytes: u64) -> f64 {
    bytes as f64 / 1024.0 / 1024.0 / 1024.0
}

fn format_age(age: Duration) -> String {
    if age.as_secs() < 1 {
        "<1s".into()
    } else {
        format!("{}s", age.as_secs())
    }
}

fn truncate(value: &str, max_width: usize) -> String {
    if UnicodeWidthStr::width(value) <= max_width {
        return value.to_owned();
    }
    if max_width <= 1 {
        return "…".chars().take(max_width).collect();
    }
    let target = max_width - 1;
    let mut result = String::new();
    let mut width = 0;
    for ch in value.chars() {
        let ch_width = UnicodeWidthStr::width(ch.encode_utf8(&mut [0; 4]));
        if width + ch_width > target {
            break;
        }
        result.push(ch);
        width += ch_width;
    }
    result.push('…');
    result
}
