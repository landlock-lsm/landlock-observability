// SPDX-License-Identifier: MIT OR Apache-2.0

use std::cmp::Ordering;
use std::collections::HashMap;

use landlock_observability::aggregate::{AggregatedDenial, DenialKey};
use landlock_observability::event::{BlockerType, DomainId, Event, RulesetId, ScopeAccess};
use landlock_observability::state::{DomainParent, LifecycleState, RulesetVersion};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Paragraph, Scrollbar, ScrollbarOrientation, ScrollbarState, Tabs,
};
use ratatui::Frame;

use super::format;
use super::model::{domain_ruleset, ObservationModel};
use super::theme;

const AUDIT_VISIBLE_ICON: &str = "🔔";
const TRACE_ONLY_ICON: &str = "🔕";

fn visibility(logged: bool) -> (&'static str, &'static str) {
    if logged {
        (AUDIT_VISIBLE_ICON, "audit-visible")
    } else {
        (TRACE_ONLY_ICON, "trace-only")
    }
}

fn denial_row_text(count: u64, visibility: &str, target: &str) -> (String, usize) {
    let prefix = format!("    {count:>6} {visibility}  ");
    let continuation_indent = format::display_width(&prefix);
    (format!("{prefix}{target}"), continuation_indent)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Tab {
    Domains,
    Denials,
    Rulesets,
    Stats,
}

impl Tab {
    const ALL: [Self; 4] = [Self::Domains, Self::Denials, Self::Rulesets, Self::Stats];

    const fn title(self) -> &'static str {
        match self {
            Self::Domains => "Domains [1]",
            Self::Denials => "Denials [2]",
            Self::Rulesets => "Rulesets [3]",
            Self::Stats => "Stats [4]",
        }
    }

    fn index(self) -> usize {
        match self {
            Self::Domains => 0,
            Self::Denials => 1,
            Self::Rulesets => 2,
            Self::Stats => 3,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum RowKind {
    Domain(DomainId),
    DenialDomain(DomainId),
    Denial(DenialKey),
    Ruleset(RulesetId),
    Heading,
}

impl RowKind {
    fn selectable(&self) -> bool {
        !matches!(self, Self::Heading)
    }
}

#[derive(Default)]
pub(super) struct HitMap {
    pub(super) tabs: Rect,
    pub(super) list: Rect,
    pub(super) rows: Vec<RowKind>,
    pub(super) header_rows: u16,
}

pub(super) struct App {
    pub(super) tab: Tab,
    pub(super) paused: bool,
    collector_warning: Option<String>,
    pub(super) selected: Option<RowKind>,
    pub(super) detail: bool,
    pub(super) scroll: usize,
    follow_selection: bool,
    pub(super) dragging_scrollbar: bool,
    pub(super) hit: HitMap,
}

impl App {
    pub(super) fn new() -> Self {
        Self {
            tab: Tab::Domains,
            paused: false,
            collector_warning: None,
            selected: None,
            detail: false,
            scroll: 0,
            follow_selection: true,
            dragging_scrollbar: false,
            hit: HitMap::default(),
        }
    }

    pub(super) fn set_collector_warning(&mut self, warning: String) {
        self.collector_warning = Some(warning);
    }

    pub(super) fn close_detail(&mut self) {
        self.detail = false;
    }

    pub(super) fn set_tab(&mut self, tab: Tab) {
        self.tab = tab;
        self.selected = None;
        self.detail = false;
        self.scroll = 0;
        self.follow_selection = true;
    }

    pub(super) fn cycle_tab(&mut self) {
        self.set_tab(match self.tab {
            Tab::Domains => Tab::Denials,
            Tab::Denials => Tab::Rulesets,
            Tab::Rulesets => Tab::Stats,
            Tab::Stats => Tab::Domains,
        });
    }

    pub(super) fn scroll_by(&mut self, delta: isize) {
        self.follow_selection = false;
        if delta < 0 {
            self.scroll = self.scroll.saturating_sub(delta.unsigned_abs());
        } else {
            self.scroll = self.scroll.saturating_add(delta.unsigned_abs());
        }
    }

    pub(super) fn scroll_to(&mut self, scroll: usize) {
        self.follow_selection = false;
        self.scroll = scroll;
    }

    pub(super) fn move_selection(&mut self, delta: isize) {
        self.follow_selection = true;
        let mut selectable = Vec::new();
        for (index, row) in self.hit.rows.iter().enumerate() {
            if row.selectable()
                && selectable
                    .last()
                    .is_none_or(|(_, previous): &(usize, &RowKind)| *previous != row)
            {
                selectable.push((index, row));
            }
        }
        if selectable.is_empty() {
            return;
        }
        let current = self
            .selected
            .as_ref()
            .and_then(|selected| selectable.iter().position(|(_, row)| *row == selected));
        let last = selectable.len().saturating_sub(1);
        let next = match (current, delta.cmp(&0)) {
            (None, Ordering::Less) => last,
            (None, _) => 0,
            (Some(index), Ordering::Less) => index.saturating_sub(1),
            (Some(index), _) => index.saturating_add(1).min(last),
        };
        if let Some((_, row)) = selectable.get(next) {
            self.selected = Some((*row).clone());
            self.detail = true;
        }
    }

    fn adjust_viewport(&mut self, row_count: usize, visible: usize, selected_index: Option<usize>) {
        self.scroll = viewport_scroll(
            self.scroll,
            row_count,
            visible,
            selected_index,
            self.follow_selection,
        );
    }
}

struct DisplayRow {
    kind: RowKind,
    text: String,
    style: Style,
    continuation_indent: Option<usize>,
}

fn viewport_scroll(
    scroll: usize,
    row_count: usize,
    visible: usize,
    selected_index: Option<usize>,
    follow_selection: bool,
) -> usize {
    let scroll = scroll.min(row_count.saturating_sub(visible));
    if !follow_selection {
        return scroll;
    }
    match selected_index {
        Some(index) if index < scroll => index,
        Some(index) if index >= scroll.saturating_add(visible) => {
            index.saturating_add(1).saturating_sub(visible)
        }
        _ => scroll,
    }
}

fn vertical_areas(areas: &[Rect]) -> Option<(Rect, Rect, Rect)> {
    match areas {
        [tabs, main, footer, ..] => Some((*tabs, *main, *footer)),
        _ => None,
    }
}

fn pane_areas(areas: &[Rect]) -> Option<(Rect, Option<Rect>)> {
    match areas {
        [list, detail, ..] => Some((*list, Some(*detail))),
        [list] => Some((*list, None)),
        [] => None,
    }
}

pub(super) fn draw(frame: &mut Frame<'_>, app: &mut App, model: &ObservationModel) {
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(1),
            Constraint::Length(1),
        ])
        .split(frame.area());
    let (tabs_area, main_area, footer_area) =
        vertical_areas(&vertical).unwrap_or((Rect::default(), Rect::default(), Rect::default()));
    app.hit.tabs = tabs_area;
    let titles = Tab::ALL
        .into_iter()
        .map(|tab| Line::from(tab.title()))
        .collect::<Vec<_>>();
    let status = status_line(app, model);
    frame.render_widget(
        Tabs::new(titles)
            .select(app.tab.index())
            .highlight_style(theme::heading())
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(" landlock-top ")
                    .title_bottom(Line::from(status).right_aligned()),
            ),
        tabs_area,
    );

    let panes = if app.detail && app.tab != Tab::Stats {
        Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(40), Constraint::Percentage(60)])
            .split(main_area)
            .to_vec()
    } else {
        vec![main_area]
    };
    let (list_area, detail_area) = pane_areas(&panes).unwrap_or((Rect::default(), None));
    let rows = match app.tab {
        Tab::Domains => domain_rows(model, app.selected.as_ref()),
        Tab::Denials => denial_rows(model, app.selected.as_ref()),
        Tab::Rulesets => ruleset_rows(model, app.selected.as_ref()),
        Tab::Stats => Vec::new(),
    };
    if app.tab == Tab::Stats {
        draw_stats(frame, list_area, model);
        app.hit = HitMap {
            tabs: tabs_area,
            ..HitMap::default()
        };
    } else {
        draw_list(frame, list_area, app, rows);
        if let Some(detail_area) = detail_area {
            draw_detail(frame, detail_area, app, model);
        }
    }
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(" q/Esc", theme::heading()),
            Span::raw(" quit/close  "),
            Span::styled("1-4/Tab", theme::heading()),
            Span::raw(" tabs  "),
            Span::styled("↑↓", theme::heading()),
            Span::raw(" select  "),
            Span::styled("p", theme::heading()),
            Span::raw(" pause  "),
            Span::styled("Enter", theme::heading()),
            Span::raw(" follow"),
        ])),
        footer_area,
    );
}

fn status_line(app: &App, model: &ObservationModel) -> String {
    let missing_no_new_privs = model.state.domains().any(|domain| {
        domain.lifecycle() == LifecycleState::Allocated && domain.no_new_privs() == Some(false)
    });
    format!(
        " {} domains ({} allocated) | {} denials{}{}{}",
        model.state.domain_count(),
        model.allocated_domains(),
        model.stats.total,
        if app.paused { " | PAUSED" } else { "" },
        if missing_no_new_privs {
            " | WARNING: missing no_new_privs means privilege gain is possible"
        } else {
            ""
        },
        app.collector_warning
            .as_ref()
            .map_or_else(String::new, |warning| format!(
                " | COLLECTOR WARNING: {warning}"
            ))
    )
}

fn draw_list(frame: &mut Frame<'_>, area: Rect, app: &mut App, rows: Vec<DisplayRow>) {
    let content_width = area.width.saturating_sub(2) as usize;
    let rows = rows
        .into_iter()
        .flat_map(|row| {
            let content_start = row
                .text
                .chars()
                .take_while(|character| *character == ' ')
                .count();
            let continuation = row
                .continuation_indent
                .unwrap_or_else(|| content_start.saturating_add(4))
                .min(content_width.saturating_sub(1));
            let continuation = format::continuation_indent(&row.text, content_width, continuation);
            format::wrap_list(
                &row.text,
                content_width,
                content_width.saturating_sub(continuation),
            )
            .into_iter()
            .enumerate()
            .map(move |(index, text)| DisplayRow {
                kind: row.kind.clone(),
                text: if index == 0 {
                    text
                } else {
                    format!("{}{text}", " ".repeat(continuation))
                },
                style: row.style,
                continuation_indent: row.continuation_indent,
            })
        })
        .collect::<Vec<_>>();
    let visible = area.height.saturating_sub(2) as usize;
    let selected_index = app
        .selected
        .as_ref()
        .and_then(|selected| rows.iter().position(|row| &row.kind == selected));
    app.adjust_viewport(rows.len(), visible, selected_index);
    app.hit.list = area;
    app.hit.header_rows = 1;
    app.hit.rows = rows.iter().map(|row| row.kind.clone()).collect();
    let lines = rows
        .iter()
        .skip(app.scroll)
        .take(visible)
        .map(|row| Line::from(Span::styled(row.text.clone(), row.style)))
        .collect::<Vec<_>>();
    frame.render_widget(
        Paragraph::new(lines).block(
            Block::default()
                .borders(Borders::ALL)
                .title(format!(" {} ", app.tab.title())),
        ),
        area,
    );
    if rows.len() > visible {
        let mut state = ScrollbarState::new(rows.len())
            .position(app.scroll)
            .viewport_content_length(visible);
        frame.render_stateful_widget(
            Scrollbar::new(ScrollbarOrientation::VerticalRight),
            area,
            &mut state,
        );
    }
}

fn selected_style(kind: &RowKind, selected: Option<&RowKind>, base: Style) -> Style {
    if selected == Some(kind) {
        base.patch(theme::selected())
    } else {
        base
    }
}

fn tree_prefix(last: &[bool]) -> String {
    if last.len() <= 1 {
        return String::new();
    }
    let mut prefix = String::new();
    let final_index = last.len().saturating_sub(1);
    for (index, is_last) in last.iter().enumerate().skip(1) {
        if index == final_index {
            prefix.push_str(if *is_last { "└─ " } else { "├─ " });
        } else {
            prefix.push_str(if *is_last { "   " } else { "│  " });
        }
    }
    prefix
}

fn domain_rows(model: &ObservationModel, selected: Option<&RowKind>) -> Vec<DisplayRow> {
    model
        .domain_tree()
        .into_iter()
        .filter_map(|(id, trail)| {
            let domain = model.state.domain(id)?;
            let kind = RowKind::Domain(id);
            let creator = match (domain.creator_comm(), domain.creator_tgid()) {
                (Some(comm), Some(tgid)) => {
                    format!("{}[{}]", format::escape(comm), tgid.get())
                }
                _ => "?".to_owned(),
            };
            let count = domain
                .cumulative_denial_count()
                .map_or_else(|| "?".to_owned(), |value| value.to_string());
            let status = match (domain.lifecycle(), domain.no_new_privs()) {
                (LifecycleState::Allocated, Some(false)) => format!(
                    "{}; WARNING: missing no_new_privs means privilege gain is possible",
                    lifecycle(domain.lifecycle())
                ),
                _ => lifecycle(domain.lifecycle()).to_owned(),
            };
            Some(DisplayRow {
                style: selected_style(&kind, selected, lifecycle_style(domain.lifecycle())),
                kind,
                text: format!(
                    "{}{}  {creator}  denials={count}  {status}",
                    tree_prefix(&trail),
                    id
                ),
                continuation_indent: None,
            })
        })
        .collect()
}

fn denial_rows(model: &ObservationModel, selected: Option<&RowKind>) -> Vec<DisplayRow> {
    let mut domains: HashMap<DomainId, Vec<&AggregatedDenial>> = HashMap::new();
    for denial in model.denials.entries() {
        domains
            .entry(denial.key().domain_id())
            .or_default()
            .push(denial);
    }
    let mut domains = domains.into_iter().collect::<Vec<_>>();
    domains.sort_by(|(aid, a), (bid, b)| {
        total(b)
            .cmp(&total(a))
            .then_with(|| aid.get().cmp(&bid.get()))
    });
    let selected_target = match selected {
        Some(RowKind::Denial(key)) => model.denial(key).map(target),
        _ => None,
    };
    let mut rows = Vec::new();
    for (domain, entries) in domains {
        if !rows.is_empty() {
            rows.push(DisplayRow {
                kind: RowKind::Heading,
                text: String::new(),
                style: theme::normal(),
                continuation_indent: None,
            });
        }
        let kind = RowKind::DenialDomain(domain);
        let creator = model
            .state
            .domain(domain)
            .and_then(
                |domain| match (domain.creator_comm(), domain.creator_tgid()) {
                    (Some(comm), Some(tgid)) => {
                        Some(format!("{}[{}]", format::escape(comm), tgid.get()))
                    }
                    _ => None,
                },
            )
            .unwrap_or_else(|| "?".to_owned());
        rows.push(DisplayRow {
            style: selected_style(
                &kind,
                selected,
                theme::observed().add_modifier(ratatui::style::Modifier::BOLD),
            ),
            kind,
            text: format!("Domain {domain} ({creator})"),
            continuation_indent: None,
        });
        let mut groups: HashMap<String, Vec<&AggregatedDenial>> = HashMap::new();
        for entry in entries {
            groups.entry(blockers(entry)).or_default().push(entry);
        }
        let mut groups = groups.into_iter().collect::<Vec<_>>();
        groups.sort_by(|(al, a), (bl, b)| {
            maximum(b)
                .cmp(&maximum(a))
                .then_with(|| total(b).cmp(&total(a)))
                .then_with(|| al.cmp(bl))
        });
        for (label, mut entries) in groups {
            rows.push(DisplayRow {
                kind: RowKind::Heading,
                text: format!("  {label}"),
                style: theme::heading(),
                continuation_indent: None,
            });
            entries.sort_by(|a, b| {
                b.occurrence_count()
                    .cmp(&a.occurrence_count())
                    .then_with(|| {
                        b.latest_timestamp()
                            .as_nanoseconds()
                            .cmp(&a.latest_timestamp().as_nanoseconds())
                    })
                    .then_with(|| target(a).cmp(&target(b)))
            });
            for entry in entries {
                let key = RowKind::Denial(entry.key().clone());
                let (visibility, _) = visibility(entry.logged());
                let mut style = theme::recency(model.denial_age_ns(entry));
                if selected_target
                    .as_ref()
                    .is_some_and(|value| *value == target(entry))
                    && selected != Some(&key)
                {
                    style = style.patch(theme::related());
                }
                style = selected_style(&key, selected, style);
                let (text, continuation_indent) =
                    denial_row_text(entry.occurrence_count(), visibility, &target(entry));
                rows.push(DisplayRow {
                    kind: key,
                    text,
                    style,
                    continuation_indent: Some(continuation_indent),
                });
            }
        }
    }
    rows
}

fn ruleset_rows(model: &ObservationModel, selected: Option<&RowKind>) -> Vec<DisplayRow> {
    let mut rulesets = model.state.rulesets().collect::<Vec<_>>();
    rulesets.sort_by(|a, b| {
        b.creation_timestamp()
            .map(|v| v.as_nanoseconds())
            .cmp(&a.creation_timestamp().map(|v| v.as_nanoseconds()))
            .then_with(|| a.ruleset_id().get().cmp(&b.ruleset_id().get()))
    });
    rulesets
        .into_iter()
        .map(|ruleset| {
            let kind = RowKind::Ruleset(ruleset.ruleset_id());
            DisplayRow {
                style: selected_style(&kind, selected, lifecycle_style(ruleset.lifecycle())),
                kind,
                text: format!(
                    "{}  rules={}  {}",
                    RulesetVersion::new(ruleset.ruleset_id(), ruleset.max_observed_version()),
                    ruleset
                        .filesystem_rule_count()
                        .saturating_add(ruleset.network_rule_count()),
                    lifecycle(ruleset.lifecycle())
                ),
                continuation_indent: None,
            }
        })
        .collect()
}

fn total(entries: &[&AggregatedDenial]) -> u64 {
    entries
        .iter()
        .fold(0, |sum, entry| sum.saturating_add(entry.occurrence_count()))
}
fn maximum(entries: &[&AggregatedDenial]) -> u64 {
    entries
        .iter()
        .map(|entry| entry.occurrence_count())
        .max()
        .unwrap_or(0)
}
fn lifecycle(value: LifecycleState) -> &'static str {
    match value {
        LifecycleState::Allocated => "allocated",
        LifecycleState::Deallocated => "deallocated",
    }
}
fn lifecycle_style(value: LifecycleState) -> Style {
    match value {
        LifecycleState::Allocated => theme::observed(),
        LifecycleState::Deallocated => theme::tombstone(),
    }
}

fn blockers_event(event: &Event) -> String {
    match event {
        Event::DenyAccessFs(event) => format::filesystem_blocker(event.blockers()),
        Event::DenyAccessNet(event) => {
            format::network_blocker(event.blockers_type(), event.blockers_access())
        }
        Event::DenyPtrace(_) => "ptrace".to_owned(),
        Event::DenyScopeSignal(_) => format::scope(ScopeAccess::from_bits(1 << 1)),
        Event::DenyScopeAbstractUnixSocket(_) => format::scope(ScopeAccess::from_bits(1 << 0)),
        // Keep rendering total if the private aggregation invariant regresses.
        _ => "unknown".to_owned(),
    }
}

fn blockers(entry: &AggregatedDenial) -> String {
    blockers_event(entry.latest_event())
}

fn target_event(event: &Event) -> String {
    match event {
        Event::DenyAccessFs(event) => format::escape(event.pathname()),
        Event::DenyAccessNet(event) => {
            let (mut bind, mut connect) = (false, false);
            if event.blockers_type() == BlockerType::NET_ACCESS {
                for name in event.blockers_access().known_names() {
                    bind |= name.as_str().starts_with("bind_");
                    connect |= name.as_str().starts_with("connect_");
                }
            }
            match (bind, connect) {
                (true, false) => format!("sport:{}", event.source_port()),
                (false, true) => format!("dport:{}", event.destination_port()),
                _ => format!(
                    "sport:{}, dport:{}",
                    event.source_port(),
                    event.destination_port()
                ),
            }
        }
        Event::DenyPtrace(event) => format!(
            "pid:{} {}",
            event.tracee_pid().get(),
            format::escape(event.tracee_comm())
        ),
        Event::DenyScopeSignal(event) => format!(
            "pid:{} {}",
            event.target_pid().get(),
            format::escape(event.target_comm())
        ),
        Event::DenyScopeAbstractUnixSocket(event) => event.abstract_name().to_string(),
        // Keep rendering total if the private aggregation invariant regresses.
        _ => "unknown".to_owned(),
    }
}

fn target(entry: &AggregatedDenial) -> String {
    target_event(entry.latest_event())
}

type DetailField = (String, String, Style);

fn detail_lines(
    app: &App,
    model: &ObservationModel,
    width: usize,
    height: usize,
) -> Vec<Line<'static>> {
    let mut fields = Vec::<DetailField>::new();
    let mut calendar_fields = 0..0;
    let mut creator_domain = None;
    let mut creator_at = None;
    match app.selected.as_ref() {
        Some(RowKind::Domain(id)) | Some(RowKind::DenialDomain(id)) => {
            if let Some(domain) = model.state.domain(*id) {
                fields.push(("Domain: ".into(), id.to_string(), theme::normal()));
                fields.push((
                    "Status: ".into(),
                    lifecycle(domain.lifecycle()).into(),
                    lifecycle_style(domain.lifecycle()),
                ));
                fields.push((
                    "Parent: ".into(),
                    match domain.parent() {
                        None => "?".into(),
                        Some(DomainParent::Root) => "0".into(),
                        Some(DomainParent::Domain(id)) => id.to_string(),
                    },
                    theme::normal(),
                ));
                fields.push((
                    "Ruleset: ".into(),
                    domain
                        .ruleset()
                        .map_or_else(|| "?".into(), |ruleset| ruleset.to_string()),
                    theme::normal(),
                ));
                let calendar_start = fields.len();
                fields.push((
                    "Created: ".into(),
                    format::timestamp(model.clock, domain.creation_timestamp()),
                    theme::normal(),
                ));
                calendar_fields = calendar_start..fields.len();
                creator_at = Some(fields.len());
                creator_domain = Some(domain);
                fields.push((
                    "Observed enforcing TIDs: ".into(),
                    domain.enforcement_event_count().to_string(),
                    theme::normal(),
                ));
                fields.push(match (domain.lifecycle(), domain.no_new_privs()) {
                    (_, None) => ("no_new_privs: ".into(), "unknown".into(), theme::unknown()),
                    (_, Some(true)) => (
                        "no_new_privs: ".into(),
                        "set for all latest observed enforcing TIDs".into(),
                        theme::observed(),
                    ),
                    (LifecycleState::Allocated, Some(false)) => (
                        "no_new_privs: ".into(),
                        "WARNING: missing no_new_privs means privilege gain is possible".into(),
                        theme::hot(),
                    ),
                    (_, Some(false)) => (
                        "no_new_privs: ".into(),
                        "historical observation: missing no_new_privs; privilege gain was possible"
                            .into(),
                        theme::tombstone(),
                    ),
                });
                if domain_ruleset(domain).is_some() {
                    fields.push((
                        String::new(),
                        "[Enter] View ruleset".into(),
                        theme::unknown(),
                    ));
                }
            }
        }
        Some(RowKind::Denial(key)) => {
            if let Some(entry) = model.denial(key) {
                fields.push((
                    "Domain: ".into(),
                    key.domain_id().to_string(),
                    theme::normal(),
                ));
                fields.push(("Blocked: ".into(), blockers(entry), theme::normal()));
                fields.push(("Target: ".into(), target(entry), theme::normal()));
                if let Event::DenyScopeAbstractUnixSocket(event) = entry.latest_event() {
                    fields.push((
                        "Latest peer PID: ".into(),
                        event
                            .peer_pid()
                            .map_or_else(|| "unknown".to_owned(), |pid| pid.get().to_string()),
                        theme::normal(),
                    ));
                }
                fields.push((
                    "Count: ".into(),
                    entry.occurrence_count().to_string(),
                    theme::normal(),
                ));
                let calendar_start = fields.len();
                fields.push((
                    "First seen: ".into(),
                    format::timestamp(model.clock, Some(entry.first_timestamp())),
                    theme::normal(),
                ));
                fields.push((
                    "Latest seen: ".into(),
                    format::timestamp(model.clock, Some(entry.latest_timestamp())),
                    theme::normal(),
                ));
                calendar_fields = calendar_start..fields.len();
                fields.push((
                    "same_exec: ".into(),
                    entry.same_exec().to_string(),
                    theme::normal(),
                ));
                fields.push((
                    "Logged: ".into(),
                    {
                        let (marker, label) = visibility(entry.logged());
                        format!("{marker} {label}")
                    },
                    if entry.logged() {
                        theme::observed()
                    } else {
                        theme::trace_only()
                    },
                ));
            }
        }
        Some(RowKind::Ruleset(id)) => {
            if let Some(ruleset) = model.state.ruleset(*id) {
                fields.push((
                    "Ruleset: ".into(),
                    RulesetVersion::new(*id, ruleset.max_observed_version()).to_string(),
                    theme::normal(),
                ));
                fields.push((
                    "Status: ".into(),
                    lifecycle(ruleset.lifecycle()).into(),
                    lifecycle_style(ruleset.lifecycle()),
                ));
                fields.push((
                    "Handled FS: ".into(),
                    ruleset
                        .handled_fs()
                        .map_or_else(|| "?".into(), format::filesystem_rights),
                    theme::normal(),
                ));
                fields.push((
                    "Handled Net: ".into(),
                    ruleset
                        .handled_net()
                        .map_or_else(|| "?".into(), format::network_rights),
                    theme::normal(),
                ));
                fields.push((
                    "Scoped: ".into(),
                    ruleset
                        .scoped()
                        .map_or_else(|| "?".into(), format::scope_rights),
                    theme::normal(),
                ));
                let mut fs_groups: HashMap<String, Vec<String>> = HashMap::new();
                for rule in ruleset.filesystem_rules() {
                    fs_groups
                        .entry(format::filesystem_rights(rule.access_rights()))
                        .or_default()
                        .push(format::escape(rule.pathname()));
                }
                let mut fs_groups = fs_groups.into_iter().collect::<Vec<_>>();
                fs_groups.sort_by(|a, b| a.0.cmp(&b.0));
                for (allowed, mut objects) in fs_groups {
                    fields.push(("FS: ".into(), allowed, theme::heading()));
                    objects.sort();
                    for object in objects {
                        fields.push(("    ".into(), object, theme::normal()));
                    }
                }
                let mut net_groups: HashMap<String, Vec<u64>> = HashMap::new();
                for rule in ruleset.network_rules() {
                    net_groups
                        .entry(format::network_rights(rule.access_rights()))
                        .or_default()
                        .push(rule.port());
                }
                let mut net_groups = net_groups.into_iter().collect::<Vec<_>>();
                net_groups.sort_by(|a, b| a.0.cmp(&b.0));
                for (allowed, mut objects) in net_groups {
                    fields.push(("Net: ".into(), allowed, theme::heading()));
                    objects.sort_unstable();
                    for object in objects {
                        fields.push(("    ".into(), format!("port {object}"), theme::normal()));
                    }
                }
            }
        }
        _ => {}
    }
    if fields.is_empty() {
        return vec![Line::from(Span::styled(
            "Selection no longer retained",
            theme::unknown(),
        ))];
    }
    let mut lines = Vec::new();
    let mut creator_line = 0;
    let mut creation_continuation = Vec::new();
    for (index, field) in fields.into_iter().enumerate() {
        if creator_at == Some(index) {
            creator_line = lines.len();
        }
        if calendar_fields.contains(&index) {
            let mut rows = calendar_lines(field, width);
            if creator_at.is_some() && rows.len() > 1 {
                // Keep one row until we know the warning and shortcut fit.
                creation_continuation = rows;
                append_detail_field(
                    &mut lines,
                    ("Created: ".into(), "…".into(), theme::normal()),
                    width,
                    None,
                );
            } else {
                lines.append(&mut rows);
            }
        } else {
            append_detail_field(&mut lines, field, width, None);
        }
    }
    if let Some(creation_line) = creator_line.checked_sub(1) {
        let extra = creation_continuation.len().saturating_sub(1);
        if !creation_continuation.is_empty() && extra <= height.saturating_sub(lines.len()) {
            lines.splice(creation_line..creator_line, creation_continuation);
            creator_line = creator_line.saturating_add(extra);
        }
    }
    let creator_budget = height.saturating_sub(lines.len());
    let Some(domain) = creator_domain.filter(|_| creator_budget > 0) else {
        return lines;
    };
    let creator_fields: [DetailField; 4] = [
        (
            "Creator comm: ".into(),
            domain
                .creator_comm()
                .map_or_else(|| "?".into(), format::escape_creator),
            theme::normal(),
        ),
        (
            "Creator exe: ".into(),
            domain
                .creator_exe()
                .map_or_else(|| "?".into(), format::escape_creator),
            theme::normal(),
        ),
        (
            "Creator PID: ".into(),
            domain
                .creator_tgid()
                .map_or_else(|| "?".into(), |pid| pid.get().to_string()),
            theme::normal(),
        ),
        (
            "Creator UID: ".into(),
            domain
                .creator_uid()
                .map_or_else(|| "?".into(), |uid| uid.to_string()),
            theme::normal(),
        ),
    ];
    let mut creator_lines = Vec::new();
    let preferred = creator_fields
        .iter()
        .enumerate()
        .map(|(index, (label, value, _))| {
            let label = compact_creator_label(label, value, width);
            let (first, continuation, _) = detail_widths(label, width, true);
            if index < 2 {
                usize::from(first == 0 && !value.is_empty()).saturating_add(1)
            } else {
                // PID and UID contain only ASCII digits or the unknown marker.
                1_usize.saturating_add(
                    value
                        .len()
                        .saturating_sub(first)
                        .div_ceil(continuation.max(1)),
                )
            }
        })
        .collect::<Vec<_>>();
    let mut reserved = vec![1; creator_fields.len()];
    let mut spare = creator_budget.saturating_sub(reserved.len());
    // Allocate spare rows to the numeric values before long text, without
    // changing presentation order. Keep one row per label in either case.
    for (index, preferred) in preferred
        .iter()
        .enumerate()
        .skip(2)
        .chain(preferred.iter().enumerate().take(2))
    {
        let extra = preferred.saturating_sub(1);
        if let Some(remaining) = spare.checked_sub(extra) {
            if let Some(rows) = reserved.get_mut(index) {
                *rows = *preferred;
                spare = remaining;
            }
        }
    }
    for (index, field) in creator_fields.into_iter().enumerate() {
        let reserves = reserved.iter().skip(index.saturating_add(1)).sum();
        let limit = creator_budget
            .saturating_sub(creator_lines.len())
            .saturating_sub(reserves)
            .max(1);
        append_detail_field(&mut creator_lines, field, width, Some(limit));
    }
    if creator_lines.len() <= creator_budget {
        lines.splice(creator_line..creator_line, creator_lines);
    } else {
        // Added information must not displace the enforcement warning or the
        // ruleset shortcut when the pane is too small to display every row.
        lines.extend(creator_lines);
    }
    lines
}

// Calendar dates are ASCII with fixed-width components. Wrap between
// components, keeping the numeric UTC offset intact.
fn calendar_lines((label, value, style): DetailField, width: usize) -> Vec<Line<'static>> {
    let indent = 4.min(width.saturating_sub(10));
    let mut room = width.saturating_sub(label.len());
    let mut part = String::new();
    let mut lines = Vec::new();
    for word in value.split_ascii_whitespace() {
        let needed = word.len().saturating_add(usize::from(!part.is_empty()));
        if needed > room.saturating_sub(part.len()) {
            lines.push(std::mem::take(&mut part));
            room = width.saturating_sub(indent);
        }
        if word.len() > room.saturating_sub(part.len()) {
            part.push('…');
            break;
        }
        if !part.is_empty() {
            part.push(' ');
        }
        part.push_str(word);
    }
    lines.push(part);
    lines
        .into_iter()
        .enumerate()
        .map(|(index, part)| {
            if index == 0 {
                Line::from(vec![
                    Span::styled(label.clone(), theme::heading()),
                    Span::styled(part, style),
                ])
            } else {
                Line::from(Span::styled(format!("{}{part}", " ".repeat(indent)), style))
            }
        })
        .collect()
}

fn compact_creator_label<'a>(label: &'a str, value: &str, width: usize) -> &'a str {
    let label = if label.len() > width {
        label.strip_prefix("Creator ").unwrap_or(label)
    } else {
        label
    };
    if label.len() == width && value.len() == 1 {
        label.strip_suffix(' ').unwrap_or(label)
    } else {
        label
    }
}

fn detail_widths(label: &str, width: usize, creator: bool) -> (usize, usize, usize) {
    let label_width = label.chars().count();
    let aligned = label_width.saturating_add(4).min(width.saturating_sub(1));
    // Leave room for a full Unicode escape when aligned indentation would
    // make a narrow creator continuation too short to show one.
    let indent = if creator && width.saturating_sub(aligned) < "\\u{10ffff}".len() {
        4.min(width.saturating_sub("\\u{10ffff}".len()))
    } else {
        aligned
    };
    (
        width.saturating_sub(label_width),
        width.saturating_sub(indent),
        indent,
    )
}

fn append_detail_field(
    lines: &mut Vec<Line<'static>>,
    field: DetailField,
    width: usize,
    creator_line_limit: Option<usize>,
) {
    let (mut label, value, style) = field;
    let creator = creator_line_limit.is_some();
    if creator {
        let mut compact = compact_creator_label(&label, &value, width);
        if creator_line_limit == Some(1) {
            let short = compact.strip_prefix("Creator ").unwrap_or(compact);
            let room = width.saturating_sub(compact.len());
            // With no continuation row, favor the value over the redundant
            // prefix. Keep the abbreviated label until the full row fits so
            // widening the pane cannot reveal fewer characters of the value.
            if format::display_width(&value) > room {
                compact = short;
            }
        }
        if compact != label {
            label = compact.to_owned();
        }
    }
    let (first_width, _, indent) = detail_widths(&label, width, creator);
    let mut indent = format::continuation_indent(&value, width, indent);
    let continuation_width = width.saturating_sub(indent);
    let parts = if let Some(limit) = creator_line_limit {
        // If only the label fits on the final available row, reuse its
        // trailing space to make the unknown value or omission visible.
        if first_width == 0 && limit == 1 && label.len() == width && label.ends_with(' ') {
            label.pop();
            vec![if value == "?" {
                "?".into()
            } else {
                "…".into()
            }]
        } else {
            let parts = format::wrap_escaped(&value, first_width, continuation_width, limit);
            let compact_indent = indent.min(4);
            // Prefer alignment unless it would hide more of the value. In
            // particular, widening the pane must not cause an omission by
            // switching from compact to aligned indentation.
            if limit > 1
                && compact_indent < indent
                && !parts.iter().flat_map(|part| part.bytes()).eq(value.bytes())
            {
                let compact = format::wrap_escaped(
                    &value,
                    first_width,
                    width.saturating_sub(compact_indent),
                    limit,
                );
                if compact
                    .iter()
                    .flat_map(|part| part.bytes())
                    .eq(value.bytes())
                    || compact.iter().map(String::len).sum::<usize>()
                        > parts.iter().map(String::len).sum()
                {
                    indent = compact_indent;
                    compact
                } else {
                    parts
                }
            } else {
                parts
            }
        }
    } else {
        format::wrap(&value, first_width, continuation_width)
    };
    for (index, part) in parts.into_iter().enumerate() {
        if index == 0 {
            lines.push(Line::from(vec![
                Span::styled(label.clone(), theme::heading()),
                Span::styled(part, style),
            ]));
        } else {
            lines.push(Line::from(Span::styled(
                format!("{}{}", " ".repeat(indent), part),
                style,
            )));
        }
    }
}

fn draw_detail(frame: &mut Frame<'_>, area: Rect, app: &App, model: &ObservationModel) {
    let lines = detail_lines(
        app,
        model,
        usize::from(area.width.saturating_sub(2)),
        usize::from(area.height.saturating_sub(2)),
    );
    frame.render_widget(
        Paragraph::new(lines).block(Block::default().borders(Borders::ALL).title(" Details ")),
        area,
    );
}

fn draw_stats(frame: &mut Frame<'_>, area: Rect, model: &ObservationModel) {
    let labels = ["Filesystem", "Network", "Ptrace", "Signal", "Abstract Unix"];
    let mut lines = vec![Line::from(vec![
        Span::styled("Observed denials: ", theme::heading()),
        Span::raw(model.stats.total.to_string()),
    ])];
    for (label, value) in labels.into_iter().zip(model.stats.by_kind) {
        lines.push(Line::from(format!("  {label}: {value}")));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(format!(
        "Domains: {} allocated / {} observed",
        model.allocated_domains(),
        model.state.domain_count()
    )));
    lines.push(Line::from(format!(
        "Rulesets: {} allocated / {} observed",
        model.allocated_rulesets(),
        model.state.ruleset_count()
    )));
    lines.push(Line::from(format!(
        "Latest event: {}ns",
        model.latest_seen.as_nanoseconds()
    )));
    frame.render_widget(
        Paragraph::new(lines).block(Block::default().borders(Borders::ALL).title(" Statistics ")),
        area,
    );
}

pub(super) fn clicked_tab(area: Rect, column: u16, row: u16) -> Option<Tab> {
    if row != area.y.checked_add(1)? || column <= area.x {
        return None;
    }
    let relative = usize::from(column.checked_sub(area.x)?.checked_sub(1)?);
    let mut start = 0_usize;
    for tab in Tab::ALL {
        let end = start.checked_add(tab.title().len())?.checked_add(2)?;
        if (start..end).contains(&relative) {
            return Some(tab);
        }
        start = end.checked_add(1)?;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use landlock_observability::event::{
        AddRuleNetPortEvent, AddRulePathBeneathEvent, BlockerType, CapturedAbstractUnixSocketName,
        CapturedCommand, CapturedPath, CreateDomainEvent, CreateRulesetEvent, Denial,
        DenialContext, DenyAccessFsEvent, DenyAccessNetEvent, DenyPtraceEvent,
        DenyScopeAbstractUnixSocketEvent, DenyScopeSignalEvent, DomainMembership,
        EnforceDomainEvent, FilesystemAccess, FreeDomainEvent, HierarchySnapshot, KernelTimestamp,
        NetworkAccess, ObserveDomainCreatorEvent, ProcessId, ScopeAccess, ThreadId,
        MIN_LANDLOCK_ID,
    };
    use ratatui::{backend::TestBackend, Terminal};

    use crate::tui::clock::ClockAnchor;

    fn pid(value: u32) -> ProcessId {
        ProcessId::new(value).unwrap()
    }

    fn tid(value: u32) -> ThreadId {
        ThreadId::new(value).unwrap()
    }

    fn denial(domain_offset: u64, count: u64, timestamp: u64, inode: u64) -> Event {
        denial_at(
            domain_offset,
            count,
            timestamp,
            inode,
            format!("/p/{inode}").as_bytes(),
        )
    }

    fn denial_at(domain_offset: u64, count: u64, timestamp: u64, inode: u64, path: &[u8]) -> Event {
        denial_with_timestamp(
            domain_offset,
            count,
            KernelTimestamp::from_nanoseconds(timestamp),
            inode,
            path,
        )
    }

    fn denial_with_timestamp(
        domain_offset: u64,
        count: u64,
        timestamp: KernelTimestamp,
        inode: u64,
        path: &[u8],
    ) -> Event {
        Event::DenyAccessFs(
            DenyAccessFsEvent::builder()
                .timestamp(timestamp)
                .context(
                    DenialContext::builder()
                        .hierarchy(
                            HierarchySnapshot::builder()
                                .domain_id(DomainId::new(MIN_LANDLOCK_ID + domain_offset).unwrap())
                                .parent_id(None)
                                .creator_tgid(pid(1))
                                .creator_comm(CapturedCommand::new(b"x".to_vec(), false).unwrap())
                                .build(),
                        )
                        .cumulative_denial_count(count)
                        .same_exec(true)
                        .logged(count & 1 == 0)
                        .build(),
                )
                .blockers_type(BlockerType::FS_ACCESS)
                .blockers_access(FilesystemAccess::from_bits(4))
                .device(1)
                .inode(inode)
                .pathname(CapturedPath::new(path.to_vec(), false).unwrap())
                .build(),
        )
    }

    fn abstract_denial(peer_pid: Option<ProcessId>) -> Event {
        Event::DenyScopeAbstractUnixSocket(
            DenyScopeAbstractUnixSocketEvent::builder()
                .timestamp(KernelTimestamp::from_nanoseconds(1))
                .context(
                    DenialContext::builder()
                        .hierarchy(
                            HierarchySnapshot::builder()
                                .domain_id(DomainId::new(MIN_LANDLOCK_ID + 1).unwrap())
                                .parent_id(None)
                                .creator_tgid(pid(1))
                                .creator_comm(
                                    CapturedCommand::new(b"creator".to_vec(), false).unwrap(),
                                )
                                .build(),
                        )
                        .cumulative_denial_count(1)
                        .same_exec(true)
                        .logged(false)
                        .build(),
                )
                .peer_domain(DomainMembership::Unsandboxed)
                .peer_pid(peer_pid)
                .abstract_name(
                    CapturedAbstractUnixSocketName::new(b"service\0v1".to_vec(), false).unwrap(),
                )
                .build(),
        )
    }

    #[test]
    fn lifecycle_labels_cover_the_closed_statuses() {
        assert_eq!(lifecycle(LifecycleState::Allocated), "allocated");
        assert_eq!(lifecycle(LifecycleState::Deallocated), "deallocated");
    }

    #[test]
    fn layout_helpers_and_tab_cycle_cover_every_total_case() {
        let first = Rect::new(0, 0, 1, 1);
        let second = Rect::new(1, 1, 2, 2);
        let third = Rect::new(3, 3, 3, 3);
        assert_eq!(
            vertical_areas(&[first, second, third]),
            Some((first, second, third))
        );
        assert_eq!(vertical_areas(&[first, second]), None);
        assert_eq!(pane_areas(&[]), None);
        assert_eq!(pane_areas(&[first]), Some((first, None)));
        assert_eq!(pane_areas(&[first, second]), Some((first, Some(second))));
        assert_eq!(tree_prefix(&[false, false, true]), "│  └─ ");
        assert_eq!(tree_prefix(&[false, true, false]), "   ├─ ");

        let mut app = App::new();
        for expected in [Tab::Denials, Tab::Rulesets, Tab::Stats, Tab::Domains] {
            app.cycle_tab();
            assert_eq!(app.tab, expected);
        }
    }

    #[test]
    fn complete_draw_path_handles_every_tab_and_detail_layout() {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).unwrap();
        let model = ObservationModel::new();
        let mut app = App::new();

        for tab in Tab::ALL {
            app.set_tab(tab);
            app.detail = tab != Tab::Stats;
            terminal
                .draw(|frame| draw(frame, &mut app, &model))
                .unwrap();
            assert_eq!(app.hit.tabs.height, 3);
        }
    }

    #[test]
    fn non_denial_rendering_fallback_is_total() {
        let event = Event::FreeDomain(
            FreeDomainEvent::builder()
                .timestamp(KernelTimestamp::from_nanoseconds(1))
                .domain_id(DomainId::new(MIN_LANDLOCK_ID + 1).unwrap())
                .denial_count(0)
                .build(),
        );

        assert_eq!(blockers_event(&event), "unknown");
        assert_eq!(target_event(&event), "unknown");
    }

    #[test]
    fn typed_process_ids_render_in_domain_and_denial_targets() {
        let domain_id = DomainId::new(MIN_LANDLOCK_ID + 7).unwrap();
        let ruleset_id = RulesetId::new(MIN_LANDLOCK_ID + 8).unwrap();
        let mut model = ObservationModel::new();
        model.observe(&Event::CreateDomain(
            CreateDomainEvent::builder()
                .timestamp(KernelTimestamp::from_nanoseconds(1))
                .ruleset_id(ruleset_id)
                .ruleset_version(9)
                .domain_id(domain_id)
                .parent_id(None)
                .creator_tgid(pid(17))
                .creator_comm(CapturedCommand::new(b"creator".to_vec(), false).unwrap())
                .build(),
        ));
        assert!(domain_rows(&model, None)[0].text.contains("creator[17]"));

        let mut app = App::new();
        app.selected = Some(RowKind::Domain(domain_id));
        let details = detail_lines(&app, &model, 120, 30)
            .into_iter()
            .flat_map(|line| line.spans.into_iter())
            .map(|span| span.content.into_owned())
            .collect::<String>();
        assert!(details.contains("Ruleset: 100000008.9"));

        let Event::DenyScopeAbstractUnixSocket(seed) = abstract_denial(None) else {
            panic!()
        };
        let context = seed.context().clone();
        let ptrace = Event::DenyPtrace(
            DenyPtraceEvent::builder()
                .timestamp(KernelTimestamp::from_nanoseconds(2))
                .context(context.clone())
                .tracee_domain(DomainMembership::Unsandboxed)
                .tracee_pid(pid(42))
                .tracee_comm(CapturedCommand::new(b"tracee".to_vec(), false).unwrap())
                .build(),
        );
        model.observe(&ptrace);
        let ptrace = model
            .denials
            .entries()
            .find(|entry| matches!(entry.latest_event(), Event::DenyPtrace(_)))
            .unwrap();
        assert_eq!(target(ptrace), "pid:42 tracee");

        let signal = Event::DenyScopeSignal(
            DenyScopeSignalEvent::builder()
                .timestamp(KernelTimestamp::from_nanoseconds(3))
                .context(context)
                .target_domain(DomainMembership::Unsandboxed)
                .target_pid(pid(43))
                .target_comm(CapturedCommand::new(b"target".to_vec(), false).unwrap())
                .build(),
        );
        model.observe(&signal);
        let signal = model
            .denials
            .entries()
            .find(|entry| matches!(entry.latest_event(), Event::DenyScopeSignal(_)))
            .unwrap();
        assert_eq!(target(signal), "pid:43 target");
    }

    #[test]
    fn missing_no_new_privs_has_precise_status_and_detail_warning() {
        let mut model = ObservationModel::new();
        let id = DomainId::new(MIN_LANDLOCK_ID + 7).unwrap();
        model.observe(&Event::EnforceDomain(
            EnforceDomainEvent::builder()
                .timestamp(KernelTimestamp::from_nanoseconds(1))
                .domain_id(id)
                .enforcing_tid(tid(10))
                .complete(true)
                .process_wide(true)
                .no_new_privs(false)
                .build(),
        ));

        let rows = domain_rows(&model, None);
        assert!(rows[0]
            .text
            .contains("WARNING: missing no_new_privs means privilege gain is possible"));
        let mut app = App::new();
        assert!(status_line(&app, &model)
            .contains("WARNING: missing no_new_privs means privilege gain is possible"));
        app.selected = Some(RowKind::Domain(id));
        let detail = detail_lines(&app, &model, 120, 30)
            .iter()
            .flat_map(|line| line.spans.iter())
            .map(|span| span.content.as_ref())
            .collect::<String>();
        assert!(detail.contains("WARNING: missing no_new_privs means privilege gain is possible"));
        assert!(!detail.contains("capability"));
        assert!(!detail.contains("escape"));

        model.observe(&Event::FreeDomain(
            FreeDomainEvent::builder()
                .timestamp(KernelTimestamp::from_nanoseconds(2))
                .domain_id(id)
                .denial_count(0)
                .build(),
        ));
        assert!(!domain_rows(&model, None)[0].text.contains("WARNING"));
        assert!(!status_line(&app, &model).contains("missing no_new_privs means"));
        let detail = detail_lines(&app, &model, 120, 30)
            .iter()
            .flat_map(|line| line.spans.iter())
            .map(|span| span.content.as_ref())
            .collect::<String>();
        assert!(detail
            .contains("historical observation: missing no_new_privs; privilege gain was possible"));
        assert!(!detail.contains("WARNING"));
    }

    #[test]
    fn collector_warning_persists_in_status() {
        let model = ObservationModel::new();
        let mut app = App::new();
        app.set_collector_warning("collector output queue is full".to_owned());

        assert!(
            status_line(&app, &model).contains("COLLECTOR WARNING: collector output queue is full")
        );
        app.set_tab(Tab::Denials);
        assert!(
            status_line(&app, &model).contains("COLLECTOR WARNING: collector output queue is full")
        );
    }

    #[test]
    fn abstract_unix_target_is_name_and_peer_pid_is_separate_detail() {
        for (peer_pid, expected_pid) in [(Some(pid(42)), "42"), (None, "unknown")] {
            let mut model = ObservationModel::new();
            model.observe(&abstract_denial(peer_pid));
            let rows = denial_rows(&model, None);
            let denial = rows
                .iter()
                .find(|row| matches!(row.kind, RowKind::Denial(_)))
                .unwrap();
            assert!(denial.text.contains("@service\\u{0}v1"));

            let mut app = App::new();
            app.selected = Some(denial.kind.clone());
            let details = detail_lines(&app, &model, 120, 30)
                .into_iter()
                .flat_map(|line| line.spans.into_iter())
                .map(|span| span.content.into_owned())
                .collect::<String>();
            assert!(details.contains("Target: @service\\u{0}v1"));
            assert!(details.contains(&format!("Latest peer PID: {expected_pid}")));
        }
    }

    #[test]
    fn narrow_domain_list_keeps_fields_after_an_unfit_creator_escape() {
        for (width, expected) in [(7, "…"), (8, "\\u{2026}")] {
            let mut app = App::new();
            app.set_tab(Tab::Domains);
            let mut terminal = Terminal::new(TestBackend::new(width + 2, 14)).unwrap();
            terminal
                .draw(|frame| {
                    draw_list(
                        frame,
                        frame.area(),
                        &mut app,
                        vec![DisplayRow {
                            kind: RowKind::Domain(DomainId::new(MIN_LANDLOCK_ID + 1).unwrap()),
                            text: "100000001  \\u{2026}[10]  denials=1  allocated".into(),
                            style: theme::normal(),
                            continuation_indent: None,
                        }],
                    );
                })
                .unwrap();
            let buffer = terminal.backend().buffer();
            let rows = (1..13)
                .map(|y| {
                    (1..=width)
                        .map(|x| buffer.cell((x, y)).unwrap().symbol())
                        .collect::<String>()
                })
                .collect::<Vec<_>>();
            assert!(rows.iter().any(|row| row.trim() == expected), "{rows:?}");
            let text = rows
                .iter()
                .flat_map(|row| row.chars())
                .filter(|c| *c != ' ')
                .collect::<String>();
            assert!(text.contains("[10]denials=1allocated"), "{rows:?}");
        }
    }

    #[test]
    fn late_creator_fields_are_shown_without_creation_time() {
        let mut model = ObservationModel::new();
        model.clock = Some(ClockAnchor::from_tai_offset(37));
        let id = DomainId::new(MIN_LANDLOCK_ID + 7).unwrap();
        model.observe(&denial(7, 1, 10, 1));
        let mut app = App::new();
        app.detail = true;
        app.selected = Some(RowKind::Domain(id));
        let details = |app: &mut App, model: &ObservationModel| {
            let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
            terminal.draw(|frame| draw(frame, app, model)).unwrap();
            let buffer = terminal.backend().buffer();
            (4..22)
                .map(|y| {
                    (33..79)
                        .filter_map(|x| buffer.cell((x, y)))
                        .map(|cell| cell.symbol())
                        .collect::<String>()
                })
                .collect::<Vec<_>>()
        };
        for (tab, kind) in [
            (Tab::Domains, RowKind::Domain(id)),
            (Tab::Denials, RowKind::DenialDomain(id)),
        ] {
            app.set_tab(tab);
            app.selected = Some(kind);
            app.detail = true;
            let before = details(&mut app, &model);
            for field in ["Creator exe: ?", "Creator UID: ?", "Created: ?"] {
                assert!(before.iter().any(|row| row.trim() == field), "{before:?}");
            }
        }

        model.observe(&Event::ObserveDomainCreator(
            ObserveDomainCreatorEvent::builder()
                .timestamp(KernelTimestamp::from_nanoseconds(11))
                .domain_id(id)
                .creator_uid(0)
                .creator_exe(CapturedPath::new(b"/saved/exe".to_vec(), false).unwrap())
                .build(),
        ));
        assert_eq!(model.state.domain(id).unwrap().creation_timestamp(), None);
        assert_eq!(model.stats.total, 1);
        for (tab, kind) in [
            (Tab::Domains, RowKind::Domain(id)),
            (Tab::Denials, RowKind::DenialDomain(id)),
        ] {
            app.set_tab(tab);
            app.selected = Some(kind);
            app.detail = true;
            let after = details(&mut app, &model);
            for field in ["Creator exe: /saved/exe", "Creator UID: 0", "Created: ?"] {
                assert!(after.iter().any(|row| row.trim() == field), "{after:?}");
            }
        }
    }

    #[test]
    fn denial_detail_dates_keep_ingestion_order() {
        const CHILD: &str = "LANDLOCK_TOP_TEST_DENIAL_DATES_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "tui::ui::tests::denial_detail_dates_keep_ingestion_order",
                ])
                .env(CHILD, "1")
                .env("TZ", "UTC0")
                .output()
                .unwrap();
            let transcript = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && transcript.contains("1 passed"),
                "{transcript}"
            );
            return;
        }
        let mut model = ObservationModel::new();
        let first =
            KernelTimestamp::from_nanoseconds(6).with_tai_nanoseconds(1_800_000_049_000_000_000);
        let latest =
            KernelTimestamp::from_nanoseconds(4).with_tai_nanoseconds(1_799_999_749_000_000_000);
        for (count, timestamp) in [(1, first), (2, latest)] {
            model.observe(&denial_with_timestamp(7, count, timestamp, 1, b"/p/1"));
        }
        let key = model.denials.entries().next().unwrap().key();
        let mut app = App::new();
        app.set_tab(Tab::Denials);
        app.selected = Some(RowKind::Denial(key.clone()));
        app.detail = true;
        let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
        let anchor = ClockAnchor::from_tai_offset(37);
        for (clock, first, latest) in [
            (None, "First seen: ?", "Latest seen: ?"),
            (
                Some(anchor),
                "First seen: 2027-01-15 08:00:12 +0000",
                "Latest seen: 2027-01-15 07:55:12 +0000",
            ),
        ] {
            model.clock = clock;
            terminal
                .draw(|frame| draw(frame, &mut app, &model))
                .unwrap();
            let buffer = terminal.backend().buffer();
            let rows = (4..22)
                .map(|y| {
                    (33..79)
                        .filter_map(|x| buffer.cell((x, y)))
                        .map(|cell| cell.symbol())
                        .collect::<String>()
                })
                .collect::<Vec<_>>();
            assert!(rows.iter().any(|row| row.trim() == first));
            assert!(rows.iter().any(|row| row.trim() == latest));
        }
        let narrow = detail_lines(&app, &model, 20, 24)
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        assert!(narrow.iter().any(|line| line.trim() == "08:00:12 +0000"));
        assert!(narrow.iter().any(|line| line.trim() == "07:55:12 +0000"));
    }

    #[test]
    fn creator_fields_keep_order_escaping_and_unknowns_for_both_domain_rows() {
        let mut model = ObservationModel::new();
        let anchor = ClockAnchor::from_tai_offset(37);
        model.clock = Some(anchor);
        let timestamp =
            KernelTimestamp::from_nanoseconds(9).with_tai_nanoseconds(1_800_000_045_000_000_000);
        let created = format!("Created: {}", anchor.format(timestamp).unwrap());
        let domain = (MIN_LANDLOCK_ID + 7, MIN_LANDLOCK_ID + 8);
        let create = |domain| {
            CreateDomainEvent::builder()
                .timestamp(timestamp)
                .ruleset_id(RulesetId::new(MIN_LANDLOCK_ID + 9).unwrap())
                .ruleset_version(0)
                .domain_id(DomainId::new(domain).unwrap())
                .parent_id(None)
                .creator_tgid(pid(42))
                .creator_comm(CapturedCommand::new(b"worker\x1b".to_vec(), false).unwrap())
        };
        let mut exe = b"/fixture/\xff".to_vec();
        exe.resize(256, 0xff);
        model.observe(&Event::CreateDomain(
            create(domain.0)
                .creator_uid(0)
                .creator_exe(CapturedPath::new(exe, true).unwrap())
                .build(),
        ));
        model.observe(&Event::CreateDomain(create(domain.1).build()));
        let known_id = DomainId::new(domain.0).unwrap();
        model.observe(&Event::EnforceDomain(
            EnforceDomainEvent::builder()
                .timestamp(KernelTimestamp::from_nanoseconds(10))
                .domain_id(known_id)
                .enforcing_tid(tid(43))
                .complete(true)
                .process_wide(false)
                .no_new_privs(false)
                .build(),
        ));

        model.observe(&denial(7, 1, 11, 1));
        for (tab, selected) in [
            (Tab::Domains, RowKind::Domain(known_id)),
            (Tab::Denials, RowKind::DenialDomain(known_id)),
        ] {
            let mut app = App::new();
            app.set_tab(tab);
            let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
            terminal
                .draw(|frame| draw(frame, &mut app, &model))
                .unwrap();
            app.move_selection(1);
            assert_eq!(app.selected, Some(selected));
            assert!(app.detail);
            let lines = detail_lines(&app, &model, 80, 24);
            let creators = lines
                .iter()
                .map(ToString::to_string)
                .filter(|line| line.starts_with("Creator "))
                .collect::<Vec<_>>();
            assert_eq!(creators[0], "Creator comm: worker\\u{1b}");
            assert!(creators[1].starts_with("Creator exe: /fixture/\\xff"));
            assert_eq!(&creators[2..], ["Creator PID: 42", "Creator UID: 0"]);
            assert!(lines.iter().any(|line| line.to_string().contains("\\xff")));
            assert!(lines.iter().any(|line| line.to_string().ends_with('…')));
            assert!(lines.iter().all(|line| !line.to_string().contains('\x1b')));

            let compact = detail_lines(&app, &model, 60, 10)
                .iter()
                .take(10)
                .map(ToString::to_string)
                .collect::<Vec<_>>();
            assert!(compact.iter().any(|line| line.contains("WARNING")));
            assert!(compact
                .iter()
                .any(|line| line.contains("[Enter] View ruleset")));

            terminal
                .draw(|frame| draw(frame, &mut app, &model))
                .unwrap();
            let buffer = terminal.backend().buffer();
            let rendered = (4..22)
                .map(|y| {
                    (33..79)
                        .filter_map(|x| buffer.cell((x, y)))
                        .map(|cell| cell.symbol())
                        .collect::<String>()
                })
                .collect::<Vec<_>>();
            let line = |content: &str| {
                rendered
                    .iter()
                    .position(|row| row.contains(content))
                    .unwrap()
            };
            assert_eq!(line(&created) + 1, line("Creator comm: worker\\u{1b}"),);
            assert!(line("Creator comm:") < line("Creator exe:"));
            assert!(line("Creator exe:") < line("…"));
            assert!(line("…") < line("Creator PID: 42"));
            assert!(rendered[line("…")].trim_end().ends_with("\\xff…"));
            assert!(line("Creator PID: 42") < line("Creator UID: 0"));
            assert!(line("Creator UID: 0") < line("WARNING"));
            assert!(line("WARNING") < line("[Enter] View ruleset"));
        }

        let mut app = App::new();
        app.selected = Some(RowKind::Domain(DomainId::new(domain.1).unwrap()));
        for selected in [
            app.selected.clone().unwrap(),
            RowKind::DenialDomain(DomainId::new(domain.1).unwrap()),
        ] {
            app.selected = Some(selected);
            let mut terminal = Terminal::new(TestBackend::new(35, 10)).unwrap();
            terminal
                .draw(|frame| draw_detail(frame, frame.area(), &app, &model))
                .unwrap();
            let buffer = terminal.backend().buffer();
            let rows = (1..9)
                .map(|y| {
                    (1..34)
                        .map(|x| buffer.cell((x, y)).unwrap().symbol())
                        .collect::<String>()
                })
                .collect::<Vec<_>>();
            assert!(
                rows.iter().any(|row| row.trim() == "[Enter] View ruleset"),
                "{rows:?}"
            );
        }
        let missing = detail_lines(&app, &model, 80, 24)
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        assert!(missing.iter().any(|line| line == "Creator exe: ?"));
        assert!(missing.iter().any(|line| line == "Creator UID: ?"));
        assert!(missing.iter().any(|line| line == "Creator PID: 42"));
    }

    #[test]
    fn widening_a_two_row_creator_path_does_not_hide_value_cells() {
        let path = "/abcdefghijklmnopqrstuvwxyz123";
        let label = "Creator exe: ";
        for width in [26_usize, 27] {
            let mut lines = Vec::new();
            append_detail_field(
                &mut lines,
                (label.into(), path.into(), theme::normal()),
                width,
                Some(2),
            );
            let mut terminal =
                Terminal::new(TestBackend::new(width.try_into().unwrap(), 2)).unwrap();
            terminal
                .draw(|frame| frame.render_widget(Paragraph::new(lines), frame.area()))
                .unwrap();
            let buffer = terminal.backend().buffer();
            let row = |y| {
                (0..width as u16)
                    .map(|x| buffer.cell((x, y)).unwrap().symbol())
                    .collect::<String>()
            };
            assert_eq!(
                format!(
                    "{}{}",
                    row(0).strip_prefix(label).unwrap().trim_end(),
                    row(1).trim()
                ),
                path
            );
        }
    }

    #[test]
    fn creator_values_survive_exact_label_width_in_rendered_cells() {
        let mut lines = Vec::new();
        for (label, value) in [
            ("Creator comm: ", "\\u{301}"),
            ("Creator UID: ", "0"),
            ("Creator UID: ", "?"),
        ] {
            let width = label.len();
            lines.clear();
            append_detail_field(
                &mut lines,
                (label.to_owned(), value.to_owned(), theme::normal()),
                width,
                Some(2),
            );
            let mut terminal =
                Terminal::new(TestBackend::new(width.try_into().unwrap(), 2)).unwrap();
            terminal
                .draw(|frame| frame.render_widget(Paragraph::new(lines.clone()), frame.area()))
                .unwrap();
            let row = |y| {
                (0..width.try_into().unwrap())
                    .map(|x| terminal.backend().buffer().cell((x, y)).unwrap().symbol())
                    .collect::<String>()
            };
            if value.len() == 1 {
                assert_eq!(row(0), format!("{}{value}", label.trim_end()));
            } else {
                assert_eq!(row(1).trim(), value);
            }
        }
    }

    #[test]
    fn creator_values_are_not_hidden_behind_their_labels() {
        let mut model = ObservationModel::new();
        let id = DomainId::new(MIN_LANDLOCK_ID + 7).unwrap();
        model.observe(&Event::CreateDomain(
            CreateDomainEvent::builder()
                .timestamp(KernelTimestamp::from_nanoseconds(9))
                .ruleset_id(RulesetId::new(MIN_LANDLOCK_ID + 9).unwrap())
                .ruleset_version(0)
                .domain_id(id)
                .parent_id(None)
                .creator_tgid(pid(42))
                .creator_comm(CapturedCommand::new(b"xx".to_vec(), false).unwrap())
                .creator_exe(CapturedPath::new(b"/x".to_vec(), false).unwrap())
                .build(),
        ));
        model.observe(&denial(7, 1, 10, 1));
        let mut app = App::new();
        for (tab, kind) in [
            (Tab::Domains, RowKind::Domain(id)),
            (Tab::Denials, RowKind::DenialDomain(id)),
        ] {
            app.set_tab(tab);
            app.selected = Some(kind);
            for width in 13..=16 {
                // Four rows for creator fields, in addition to the base pane.
                let height = detail_lines(&app, &model, usize::from(width), 0).len() + 6;
                let mut terminal =
                    Terminal::new(TestBackend::new(width + 2, height.try_into().unwrap())).unwrap();
                terminal
                    .draw(|frame| draw_detail(frame, frame.area(), &app, &model))
                    .unwrap();
                let buffer = terminal.backend().buffer();
                let rows = (1..height.saturating_sub(1).try_into().unwrap())
                    .map(|y| {
                        (1..=width)
                            .map(|x| buffer.cell((x, y)).unwrap().symbol())
                            .collect::<String>()
                    })
                    .collect::<Vec<_>>();
                for field in ["comm: xx", "exe: /x", "PID: 42"] {
                    assert!(
                        rows.iter().any(|row| row.trim_end().ends_with(field)),
                        "missing {field} at {width}: {rows:?}"
                    );
                }
                assert!(rows
                    .iter()
                    .any(|row| matches!(row.trim_end(), "Creator UID:?" | "Creator UID: ?")));
            }
        }
    }

    #[test]
    fn widening_a_one_row_creator_field_does_not_hide_value_cells() {
        let value = "abcdefghijkl";
        let mut previous = 0;
        for width in 13..=27 {
            let mut lines = Vec::new();
            append_detail_field(
                &mut lines,
                (
                    "Creator comm: ".to_owned(),
                    value.to_owned(),
                    theme::normal(),
                ),
                usize::from(width),
                Some(1),
            );
            let mut terminal = Terminal::new(TestBackend::new(width, 1)).unwrap();
            terminal
                .draw(|frame| frame.render_widget(Paragraph::new(lines), frame.area()))
                .unwrap();
            let row = (0..width)
                .map(|x| terminal.backend().buffer().cell((x, 0)).unwrap().symbol())
                .collect::<String>();
            let current = row
                .split_once(": ")
                .unwrap()
                .1
                .trim_end()
                .trim_end_matches('…');
            assert!(value.starts_with(current));
            assert!(
                current.len() >= previous,
                "less visible at width {width}: {row}"
            );
            previous = current.len();
        }
        assert_eq!(previous, value.len());
    }

    #[test]
    fn compact_creator_path_does_not_consume_rows_needed_by_uid() {
        let mut model = ObservationModel::new();
        let id = DomainId::new(MIN_LANDLOCK_ID + 7).unwrap();
        let create = |domain| {
            CreateDomainEvent::builder()
                .timestamp(KernelTimestamp::from_nanoseconds(9))
                .ruleset_id(RulesetId::new(MIN_LANDLOCK_ID + 9).unwrap())
                .ruleset_version(0)
                .domain_id(domain)
                .parent_id(None)
                .creator_tgid(pid(42))
                .creator_comm(CapturedCommand::new(b"worker".to_vec(), false).unwrap())
                .creator_exe(
                    CapturedPath::new(format!("/{}", "a".repeat(100)).into_bytes(), false).unwrap(),
                )
        };
        let root_id = DomainId::new(MIN_LANDLOCK_ID + 8).unwrap();
        model.observe(&Event::CreateDomain(
            create(id).creator_uid(1_234_567_890).build(),
        ));
        model.observe(&Event::CreateDomain(create(root_id).creator_uid(0).build()));
        let mut app = App::new();
        app.selected = Some(RowKind::Domain(id));
        let width = 22;
        let base = detail_lines(&app, &model, width, 0);
        assert!(base
            .iter()
            .all(|line| !line.to_string().starts_with("Creator ")));
        let base_rows = base.len();
        let lines = detail_lines(&app, &model, width, base_rows + 5)
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        assert_eq!(
            lines.iter().filter(|line| line.starts_with("exe:")).count(),
            1
        );
        let exe = lines
            .iter()
            .position(|line| line.starts_with("exe:"))
            .unwrap();
        assert!(lines[exe].starts_with("exe: /aaaa"));
        assert!(lines[exe].ends_with('…'));
        assert!(lines[exe + 1].starts_with("Creator PID: 42"));
        let uid = lines
            .iter()
            .position(|line| line.starts_with("Creator UID:"))
            .unwrap();
        assert_eq!(
            format!(
                "{}{}",
                lines[uid].strip_prefix("Creator UID: ").unwrap(),
                lines[uid + 1].trim()
            ),
            "1234567890"
        );

        for (domain, budget, expected) in [(id, 6, "1234567890"), (root_id, 5, "Creator UID:0")] {
            app.selected = Some(RowKind::Domain(domain));
            let width = 13;
            let base_rows = detail_lines(&app, &model, width, 0).len();
            let height = base_rows + budget;
            let mut terminal = Terminal::new(TestBackend::new(
                width.try_into().unwrap(),
                height.try_into().unwrap(),
            ))
            .unwrap();
            terminal
                .draw(|frame| {
                    frame.render_widget(
                        Paragraph::new(detail_lines(&app, &model, width, height)),
                        frame.area(),
                    )
                })
                .unwrap();
            assert!((0..height.try_into().unwrap()).any(|y| {
                (0..width.try_into().unwrap())
                    .map(|x| terminal.backend().buffer().cell((x, y)).unwrap().symbol())
                    .collect::<String>()
                    .trim()
                    == expected
            }));
        }
    }

    #[test]
    fn closing_detail_retains_semantic_selection() {
        let mut app = App::new();
        app.selected = Some(RowKind::Domain(DomainId::new(MIN_LANDLOCK_ID + 7).unwrap()));
        app.detail = true;

        app.close_detail();

        assert!(!app.detail);
        assert_eq!(
            app.selected,
            Some(RowKind::Domain(DomainId::new(MIN_LANDLOCK_ID + 7).unwrap()))
        );
    }

    #[test]
    fn narrow_denial_target_reclaims_indent_for_escaped_ellipsis() {
        let mut model = ObservationModel::new();
        model.observe(&denial_at(1, 1, 1, 1, "/abcdefghij…/café".as_bytes()));
        let mut app = App::new();
        app.set_tab(Tab::Denials);
        app.selected = denial_rows(&model, None)
            .into_iter()
            .find_map(|row| matches!(row.kind, RowKind::Denial(_)).then_some(row.kind));
        assert!(app.selected.is_some());
        let mut terminal = Terminal::new(TestBackend::new(21, 20)).unwrap();
        terminal
            .draw(|frame| draw_detail(frame, frame.area(), &app, &model))
            .unwrap();
        let buffer = terminal.backend().buffer();
        let rows = (1..19)
            .map(|y| {
                (1..20)
                    .map(|x| buffer.cell((x, y)).unwrap().symbol())
                    .collect::<String>()
                    .trim()
                    .to_owned()
            })
            .collect::<Vec<_>>();
        assert!(rows
            .windows(3)
            .any(|lines| lines == ["Target: /abcdefghij", r"\u{2026}", "/café"]));
    }

    #[test]
    fn denial_details_keep_access_family_prefix() {
        let events = [
            denial(1, 1, 1, 1),
            Event::DenyAccessNet(
                DenyAccessNetEvent::builder()
                    .timestamp(KernelTimestamp::from_nanoseconds(1))
                    .context(
                        DenialContext::builder()
                            .hierarchy(
                                HierarchySnapshot::builder()
                                    .domain_id(DomainId::new(MIN_LANDLOCK_ID + 1).unwrap())
                                    .parent_id(None)
                                    .creator_tgid(pid(1))
                                    .creator_comm(
                                        CapturedCommand::new(b"x".to_vec(), false).unwrap(),
                                    )
                                    .build(),
                            )
                            .cumulative_denial_count(1)
                            .same_exec(true)
                            .logged(false)
                            .build(),
                    )
                    .blockers_type(BlockerType::NET_ACCESS)
                    .blockers_access(NetworkAccess::from_bits(1 << 1))
                    .source_port(0)
                    .destination_port(443)
                    .build(),
            ),
        ];

        for (event, expected) in events
            .into_iter()
            .zip(["Blocked: FS: read_file", "Blocked: Net: connect_tcp"])
        {
            let mut model = ObservationModel::new();
            model.observe(&event);
            let mut app = App::new();
            app.selected = denial_rows(&model, None)
                .into_iter()
                .find_map(|row| match row.kind {
                    RowKind::Denial(_) => Some(row.kind),
                    _ => None,
                });

            let blocked = detail_lines(&app, &model, 80, 30)
                .into_iter()
                .map(|line| {
                    line.spans
                        .into_iter()
                        .map(|span| span.content)
                        .collect::<String>()
                })
                .find(|line| line.starts_with("Blocked: "))
                .unwrap();

            assert_eq!(blocked, expected);
        }
    }

    #[test]
    fn ruleset_details_use_one_access_family_prefix() {
        let id = RulesetId::new(MIN_LANDLOCK_ID + 7).unwrap();
        let mut model = ObservationModel::new();
        for event in [
            Event::CreateRuleset(
                CreateRulesetEvent::builder()
                    .timestamp(KernelTimestamp::from_nanoseconds(1))
                    .ruleset_id(id)
                    .ruleset_version(0)
                    .handled_fs(FilesystemAccess::from_bits(1 << 2))
                    .handled_net(NetworkAccess::from_bits(1 << 1))
                    .scoped(ScopeAccess::from_bits(1 << 1))
                    .build(),
            ),
            Event::AddRulePathBeneath(
                AddRulePathBeneathEvent::builder()
                    .timestamp(KernelTimestamp::from_nanoseconds(2))
                    .ruleset_id(id)
                    .ruleset_version(1)
                    .access_rights(FilesystemAccess::from_bits(1 << 1))
                    .device(1)
                    .inode(2)
                    .pathname(CapturedPath::new(b"/tmp/file".to_vec(), false).unwrap())
                    .build(),
            ),
            Event::AddRuleNetPort(
                AddRuleNetPortEvent::builder()
                    .timestamp(KernelTimestamp::from_nanoseconds(3))
                    .ruleset_id(id)
                    .ruleset_version(2)
                    .access_rights(NetworkAccess::from_bits(1 << 1))
                    .port(443)
                    .build(),
            ),
        ] {
            model.observe(&event);
        }
        assert_eq!(ruleset_rows(&model, None).len(), 1);

        let mut app = App::new();
        app.selected = Some(RowKind::Ruleset(id));

        let lines = detail_lines(&app, &model, 80, 30)
            .into_iter()
            .map(|line| {
                line.spans
                    .into_iter()
                    .map(|span| span.content)
                    .collect::<String>()
            })
            .collect::<Vec<_>>();

        assert_eq!(
            lines,
            [
                "Ruleset: 100000007.2",
                "Status: allocated",
                "Handled FS: read_file",
                "Handled Net: connect_tcp",
                "Scoped: signal",
                "FS: write_file",
                "    /tmp/file",
                "Net: connect_tcp",
                "    port 443",
            ]
        );
    }

    #[test]
    fn denial_groups_follow_impact_policy_and_headings_have_no_counts() {
        let mut model = ObservationModel::new();
        for event in [
            denial(1, 1, 1, 1),
            denial(2, 1, 2, 2),
            denial(2, 2, 3, 2),
            denial(2, 3, 4, 3),
        ] {
            model.observe(&event);
        }
        let rows = denial_rows(&model, None);
        assert!(rows[0].text.starts_with("Domain 100000002 ("));
        assert!(!rows[0].text.contains("denials="));
        assert!(rows.iter().any(|row| row.text.contains(AUDIT_VISIBLE_ICON)));
        assert!(rows.iter().any(|row| row.text.contains(TRACE_ONLY_ICON)));
    }

    #[test]
    fn visibility_column_is_two_cells_and_target_continuations_align() {
        let (audit_marker, _) = visibility(true);
        let (trace_marker, _) = visibility(false);
        assert_eq!(Line::from(audit_marker).width(), 2);
        assert_eq!(Line::from(trace_marker).width(), 2);

        let mut model = ObservationModel::new();
        model.observe(&denial(1, 1, 1, 1));
        model.observe(&denial(1, 2, 2, 2));
        let rows = denial_rows(&model, None);
        let trace = rows.iter().find(|row| row.text.contains("/p/1")).unwrap();
        let audit = rows.iter().find(|row| row.text.contains("/p/2")).unwrap();
        let trace_prefix = trace.text.split_once("/p/1").unwrap().0;
        let audit_prefix = audit.text.split_once("/p/2").unwrap().0;

        assert_eq!(Line::from(trace_prefix).width(), 15);
        assert_eq!(Line::from(audit_prefix).width(), 15);
        assert_eq!(trace.continuation_indent, Some(15));
        assert_eq!(audit.continuation_indent, Some(15));

        let (wide_count, wide_indent) = denial_row_text(1_000_000, TRACE_ONLY_ICON, "/wide/count");
        let wide_prefix = wide_count.split_once("/wide/count").unwrap().0;
        assert_eq!(format::display_width(wide_prefix), wide_indent);
        assert_eq!(wide_indent, 16);

        let mut app = App::new();
        app.selected = Some(trace.kind.clone());
        let detail = detail_lines(&app, &model, 80, 30)
            .into_iter()
            .map(|line| {
                line.spans
                    .into_iter()
                    .map(|span| span.content)
                    .collect::<String>()
            })
            .find(|line| line.starts_with("Logged: "))
            .unwrap();
        assert_eq!(detail, "Logged: 🔕 trace-only");
    }

    #[test]
    fn trace_only_rows_preserve_every_recency_style() {
        let mut model = ObservationModel::new();
        for event in [
            denial(1, 1, 31_000_000_000, 1),
            denial(1, 3, 29_000_000_000, 2),
            denial(1, 5, 5_000_000_000, 3),
            denial(1, 7, 0, 4),
        ] {
            model.observe(&event);
        }

        let rows = denial_rows(&model, None);
        for (inode, expected) in [
            (1, theme::hot()),
            (2, theme::recent()),
            (3, theme::cooling()),
            (4, theme::cold()),
        ] {
            let row = rows
                .iter()
                .find(|row| {
                    let (marker, _) = visibility(false);
                    row.text.contains(&format!("{marker}  /p/{inode}"))
                })
                .unwrap();
            assert_eq!(row.style, expected);
        }
    }

    #[test]
    fn selection_survives_row_reordering_by_key() {
        let mut model = ObservationModel::new();
        model.observe(&denial(1, 1, 1, 1));
        model.observe(&denial(1, 2, 2, 2));
        let rows = denial_rows(&model, None);
        let selected = rows
            .iter()
            .find_map(|row| match &row.kind {
                RowKind::Denial(key) if target(model.denial(key).unwrap()).ends_with("/1") => {
                    Some(row.kind.clone())
                }
                _ => None,
            })
            .unwrap();
        model.observe(&denial(1, 3, 3, 1));
        let reordered = denial_rows(&model, Some(&selected));
        assert!(reordered.iter().any(|row| row.kind == selected));
    }

    #[test]
    fn keyboard_selection_resumes_following_after_manual_scroll() {
        let domains = (1..=5)
            .map(|offset| RowKind::Domain(DomainId::new(MIN_LANDLOCK_ID + offset).unwrap()))
            .collect::<Vec<_>>();
        let mut app = App::new();
        app.hit.rows = vec![
            domains[0].clone(),
            domains[0].clone(),
            domains[1].clone(),
            domains[2].clone(),
            domains[2].clone(),
            domains[3].clone(),
            domains[4].clone(),
        ];
        app.selected = Some(domains[4].clone());
        app.scroll_to(2);

        app.adjust_viewport(app.hit.rows.len(), 3, Some(6));
        assert_eq!(app.scroll, 2);

        app.move_selection(-1);
        assert_eq!(app.selected, Some(domains[3].clone()));
        app.adjust_viewport(app.hit.rows.len(), 3, Some(5));
        assert_eq!(app.scroll, 3);

        app.selected = None;
        app.move_selection(-1);
        assert_eq!(app.selected, Some(domains[4].clone()));
        app.selected = None;
        app.move_selection(1);
        assert_eq!(app.selected, Some(domains[0].clone()));
        app.move_selection(1);
        assert_eq!(app.selected, Some(domains[1].clone()));
    }

    #[test]
    fn mouse_tab_mapping_matches_rendered_titles() {
        let area = Rect::new(0, 0, 80, 3);
        assert_eq!(clicked_tab(area, 2, 1), Some(Tab::Domains));
        assert_eq!(clicked_tab(area, 16, 1), Some(Tab::Denials));
        assert_eq!(clicked_tab(area, 1, 0), None);
    }
}
