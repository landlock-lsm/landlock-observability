// SPDX-License-Identifier: MIT OR Apache-2.0

use std::io::{self, Write};

use landlock_observability::aggregate::{AggregatedDenial, DenialAggregator};
use landlock_observability::event::{
    BlockerType, CapturedBytes, CapturedBytesOrigin, Denial, DomainId, DomainMembership, Event,
    FilesystemBlockers, NetworkAccess, RulesetId,
};
use landlock_observability::state::{
    DomainParent, DomainState, LifecycleState, RulesetVersion, State,
};

const DENIAL_KIND_COUNT: usize = 5;

#[derive(Clone, Copy)]
enum DenialKind {
    Fs,
    Net,
    Ptrace,
    Signal,
    AbstractUnix,
}

impl DenialKind {
    const ALL: [Self; DENIAL_KIND_COUNT] = [
        Self::Fs,
        Self::Net,
        Self::Ptrace,
        Self::Signal,
        Self::AbstractUnix,
    ];

    fn counter(self, counters: &mut [u64; DENIAL_KIND_COUNT]) -> &mut u64 {
        let [fs, net, ptrace, signal, abstract_unix] = counters;
        match self {
            Self::Fs => fs,
            Self::Net => net,
            Self::Ptrace => ptrace,
            Self::Signal => signal,
            Self::AbstractUnix => abstract_unix,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Fs => "FS",
            Self::Net => "NET",
            Self::Ptrace => "PTRACE",
            Self::Signal => "SIGNAL",
            Self::AbstractUnix => "ABSTRACT_UNIX",
        }
    }

    const fn stats_label(self) -> &'static str {
        match self {
            Self::Fs => "fs",
            Self::Net => "net",
            Self::Ptrace => "ptrace",
            Self::Signal => "signal",
            Self::AbstractUnix => "abstract_unix",
        }
    }

    fn from_event(event: &Event) -> Option<Self> {
        match event {
            Event::DenyAccessFs(_) => Some(Self::Fs),
            Event::DenyAccessNet(_) => Some(Self::Net),
            Event::DenyPtrace(_) => Some(Self::Ptrace),
            Event::DenyScopeSignal(_) => Some(Self::Signal),
            Event::DenyScopeAbstractUnixSocket(_) => Some(Self::AbstractUnix),
            _ => None,
        }
    }
}

#[derive(Default)]
struct Stats {
    total_denials: u64,
    denials: [u64; DENIAL_KIND_COUNT],
}

impl Stats {
    fn observe(&mut self, kind: DenialKind) {
        self.total_denials = self.total_denials.saturating_add(1);
        let counter = kind.counter(&mut self.denials);
        *counter = counter.saturating_add(1);
    }
}

pub(crate) struct Batch {
    state: State,
    denials: DenialAggregator,
    stats: Stats,
    allocated_domains: usize,
}

impl Batch {
    pub(crate) fn new() -> Self {
        Self {
            state: State::new(),
            denials: DenialAggregator::new(),
            stats: Stats::default(),
            allocated_domains: 0,
        }
    }

    fn process(&mut self, event: &Event) -> Vec<String> {
        // Creator-only samples must not change batch domain discovery or counts.
        if matches!(event, Event::ObserveDomainCreator(_)) {
            return Vec::new();
        }
        let affected_domains = affected_domain_ids(event);
        let previous_domains = affected_domains
            .iter()
            .map(|id| {
                self.state.domain(*id).map(|domain| {
                    (
                        format_domain(domain),
                        domain.lifecycle() == LifecycleState::Allocated,
                    )
                })
            })
            .collect::<Vec<_>>();
        let deallocated_ruleset = match event {
            Event::FreeRuleset(event) => Some((
                event.ruleset_id(),
                deallocated_ruleset_identity(&self.state, event.ruleset_id()),
            )),
            _ => None,
        };
        let previous_domain_counts = (self.allocated_domains, self.state.domain_count());

        self.state.apply(event);
        let denial_record = DenialKind::from_event(event).and_then(|kind| {
            self.denials
                .observe_entry(event)
                .and_then(|denial| format_denial(kind, denial))
        });
        if let Some(kind) = DenialKind::from_event(event) {
            self.stats.observe(kind);
        }

        let mut records = Vec::new();
        for (id, previous) in affected_domains.into_iter().zip(previous_domains) {
            let current = self.state.domain(id).map(|domain| {
                (
                    format_domain(domain),
                    domain.lifecycle() == LifecycleState::Allocated,
                )
            });
            match (
                previous.as_ref().map(|(_, allocated)| *allocated),
                current.as_ref(),
            ) {
                (Some(true), Some((_, false))) => {
                    self.allocated_domains = self.allocated_domains.saturating_sub(1);
                }
                (Some(false) | None, Some((_, true))) => {
                    self.allocated_domains = self.allocated_domains.saturating_add(1);
                }
                _ => {}
            }
            if current.as_ref().map(|(record, _)| record)
                != previous.as_ref().map(|(record, _)| record)
            {
                if let Some((record, _)) = current {
                    records.push(record);
                }
            }
        }

        if let Some((id, previous)) = deallocated_ruleset {
            let current = deallocated_ruleset_identity(&self.state, id);
            if current != previous {
                if let Some(ruleset) = current {
                    records.push(format!("DROP_RULESET ruleset={ruleset}"));
                }
            }
        }

        if let Some(record) = denial_record {
            records.push(record);
        }

        let domain_counts = (self.allocated_domains, self.state.domain_count());
        if !records.is_empty() || previous_domain_counts != domain_counts {
            records.push(format_stats(
                self.allocated_domains,
                self.state.domain_count(),
                &self.stats,
            ));
        }
        records
    }

    pub(crate) fn process_and_write<W: Write>(
        &mut self,
        event: &Event,
        output: &mut W,
    ) -> io::Result<()> {
        let records = self.process(event);
        if records.is_empty() {
            return Ok(());
        }
        for record in records {
            writeln!(output, "{record}")?;
        }
        output.flush()
    }
}

fn affected_domain_ids(event: &Event) -> Vec<DomainId> {
    fn add_denial(
        ids: &mut Vec<DomainId>,
        domain: DomainId,
        parent: Option<DomainId>,
        membership: Option<DomainMembership>,
    ) {
        ids.push(domain);
        ids.extend(parent);
        if let Some(DomainMembership::Sandboxed(id)) = membership {
            ids.push(id);
        }
    }

    let mut ids = Vec::with_capacity(3);
    match event {
        Event::CreateDomain(event) => {
            ids.push(event.domain_id());
            ids.extend(event.parent_id());
        }
        Event::FreeDomain(event) => ids.push(event.domain_id()),
        Event::EnforceDomain(event) => ids.push(event.domain_id()),
        Event::DenyAccessFs(event) => add_denial(
            &mut ids,
            event.context().hierarchy().domain_id(),
            event.context().hierarchy().parent_id(),
            None,
        ),
        Event::DenyAccessNet(event) => add_denial(
            &mut ids,
            event.context().hierarchy().domain_id(),
            event.context().hierarchy().parent_id(),
            None,
        ),
        Event::DenyPtrace(event) => add_denial(
            &mut ids,
            event.context().hierarchy().domain_id(),
            event.context().hierarchy().parent_id(),
            Some(event.tracee_domain()),
        ),
        Event::DenyScopeSignal(event) => add_denial(
            &mut ids,
            event.context().hierarchy().domain_id(),
            event.context().hierarchy().parent_id(),
            Some(event.target_domain()),
        ),
        Event::DenyScopeAbstractUnixSocket(event) => add_denial(
            &mut ids,
            event.context().hierarchy().domain_id(),
            event.context().hierarchy().parent_id(),
            Some(event.peer_domain()),
        ),
        _ => {}
    }
    ids.sort_unstable_by_key(|id| id.get());
    ids.dedup();
    ids
}

fn deallocated_ruleset_identity(state: &State, id: RulesetId) -> Option<RulesetVersion> {
    let ruleset = state.ruleset(id)?;
    if ruleset.lifecycle() != LifecycleState::Deallocated {
        return None;
    }
    ruleset
        .final_version()
        .map(|version| RulesetVersion::new(id, version))
}

fn format_domain(domain: &DomainState) -> String {
    let parent = match domain.parent() {
        None => "?".to_owned(),
        Some(DomainParent::Root) => "0".to_owned(),
        Some(DomainParent::Domain(id)) => id.to_string(),
    };
    let ruleset = domain
        .ruleset()
        .map_or_else(|| "?".to_owned(), |value| value.to_string());
    let creator = match (domain.creator_comm(), domain.creator_tgid()) {
        (Some(comm), Some(tgid)) => format!("{}[{}]", escape(comm), tgid.get()),
        _ => "?".to_owned(),
    };
    let no_new_privs = domain
        .no_new_privs()
        .map_or("?", |value| if value { "1" } else { "0" });
    format!(
        "DOMAIN domain={} parent={parent} ruleset={ruleset} creator={creator} no_new_privs={no_new_privs}",
        domain.domain_id()
    )
}

fn escape<K: CapturedBytesOrigin>(value: &CapturedBytes<K>) -> String {
    let mut escaped = String::new();
    for byte in value.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'/') {
            escaped.push(char::from(*byte));
        } else {
            use std::fmt::Write as _;
            let _ = write!(escaped, "\\x{byte:02x}");
        }
    }
    if value.bytes_omitted() {
        escaped.push('…');
    }
    escaped
}

fn filesystem_blockers(blockers: FilesystemBlockers) -> String {
    match blockers {
        FilesystemBlockers::Access(access) => access_blockers(
            "FS",
            access.known_names().map(|name| name.as_str()),
            access.unknown_bits(),
        ),
        FilesystemBlockers::ChangeTopology => "FS:change_topology".to_owned(),
        FilesystemBlockers::Other {
            request_type,
            access,
            ..
        } if request_type == BlockerType::FS_CHANGE_TOPOLOGY => {
            format!("FS:change_topology,access=0x{:x}", access.bits())
        }
        FilesystemBlockers::Other {
            request_type,
            access,
            ..
        } => format!(
            "FS:request_type=0x{:x},access=0x{:x}",
            request_type.raw(),
            access.bits()
        ),
        _ => "FS:unknown".to_owned(),
    }
}

fn network_blockers(blockers_type: BlockerType, access: NetworkAccess) -> String {
    if blockers_type == BlockerType::NET_ACCESS {
        access_blockers(
            "Net",
            access.known_names().map(|name| name.as_str()),
            access.unknown_bits(),
        )
    } else {
        format!(
            "Net:request_type=0x{:x},access=0x{:x}",
            blockers_type.raw(),
            access.bits()
        )
    }
}

fn access_blockers<'a>(
    prefix: &str,
    names: impl Iterator<Item = &'a str>,
    unknown_bits: u64,
) -> String {
    let mut parts = names.map(str::to_owned).collect::<Vec<_>>();
    if unknown_bits != 0 {
        parts.push(format!("0x{unknown_bits:x}"));
    }
    if parts.is_empty() {
        format!("0x{unknown_bits:x}")
    } else {
        format!("{prefix}:{}", parts.join(","))
    }
}

fn domain_membership(value: DomainMembership) -> String {
    match value {
        DomainMembership::Unsandboxed => "0".to_owned(),
        DomainMembership::Sandboxed(id) => id.to_string(),
    }
}

fn elapsed(first_ns: u64, latest_ns: u64) -> String {
    let seconds = latest_ns.saturating_sub(first_ns) / 1_000_000_000;
    if seconds < 60 {
        format!("{seconds}s")
    } else if seconds < 3600 {
        format!("{}m{}s", seconds / 60, seconds % 60)
    } else {
        format!("{}h{}m", seconds / 3600, (seconds % 3600) / 60)
    }
}

type DenialFields = (
    DomainId,
    String,
    String,
    Option<(&'static str, DomainMembership)>,
);

fn denial_fields(event: &Event) -> Option<DenialFields> {
    match event {
        Event::DenyAccessFs(event) => Some((
            event.context().hierarchy().domain_id(),
            filesystem_blockers(event.blockers()),
            escape(event.pathname()),
            None,
        )),
        Event::DenyAccessNet(event) => {
            let (mut has_bind, mut has_connect) = (false, false);
            if event.blockers_type() == BlockerType::NET_ACCESS {
                for name in event.blockers_access().known_names() {
                    has_bind |= name.as_str().starts_with("bind_");
                    has_connect |= name.as_str().starts_with("connect_");
                }
            }
            let target = match (has_bind, has_connect) {
                (true, false) => format!("sport:{}", event.source_port()),
                (false, true) => format!("dport:{}", event.destination_port()),
                _ => format!(
                    "sport:{},dport:{}",
                    event.source_port(),
                    event.destination_port()
                ),
            };
            Some((
                event.context().hierarchy().domain_id(),
                network_blockers(event.blockers_type(), event.blockers_access()),
                target,
                None,
            ))
        }
        Event::DenyPtrace(event) => Some((
            event.context().hierarchy().domain_id(),
            "ptrace".to_owned(),
            format!(
                "pid:{}:{}",
                event.tracee_pid().get(),
                escape(event.tracee_comm())
            ),
            Some(("tracee_domain", event.tracee_domain())),
        )),
        Event::DenyScopeSignal(event) => Some((
            event.context().hierarchy().domain_id(),
            "Scope:signal".to_owned(),
            format!(
                "pid:{}:{}",
                event.target_pid().get(),
                escape(event.target_comm())
            ),
            Some(("target_domain", event.target_domain())),
        )),
        Event::DenyScopeAbstractUnixSocket(event) => Some((
            event.context().hierarchy().domain_id(),
            "Scope:abstract_unix_socket".to_owned(),
            format!("@{}", escape(event.abstract_name())),
            Some(("peer_domain", event.peer_domain())),
        )),
        // Keep output total if the private aggregation invariant regresses.
        _ => None,
    }
}

fn format_denial(kind: DenialKind, denial: &AggregatedDenial) -> Option<String> {
    let (domain, blockers, target, relation) = denial_fields(denial.latest_event())?;
    let relation = relation.map_or_else(String::new, |(label, membership)| {
        format!(" {label}={}", domain_membership(membership))
    });
    Some(format!(
        "DENIAL type={} domain={} blockers={blockers} target={target} count={} age={} same_exec={} logged={}{}",
        kind.label(),
        domain,
        denial.occurrence_count(),
        elapsed(
            denial.first_timestamp().as_nanoseconds(),
            denial.latest_timestamp().as_nanoseconds()
        ),
        u8::from(denial.same_exec()),
        u8::from(denial.logged()),
        relation,
    ))
}

fn format_stats(allocated: usize, total: usize, stats: &Stats) -> String {
    let mut kinds = String::new();
    for (index, (kind, count)) in DenialKind::ALL.into_iter().zip(stats.denials).enumerate() {
        if index != 0 {
            kinds.push(' ');
        }
        use std::fmt::Write as _;
        let _ = write!(kinds, "{}={count}", kind.stats_label());
    }
    format!(
        "STATS domains={allocated}/{} denials={} ({kinds})",
        total, stats.total_denials
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use landlock_observability::event::FilesystemAccess;
    use landlock_observability::event::{
        CapturedPath, CreateDomainEvent, DenialContext, DenyAccessFsEvent, DenyAccessNetEvent,
        DenyPtraceEvent, DenyScopeAbstractUnixSocketEvent, DenyScopeSignalEvent,
        EnforceDomainEvent, FreeDomainEvent, FreeRulesetEvent, HierarchySnapshot, KernelTimestamp,
        ObserveDomainCreatorEvent, ProcessId, ThreadId, MIN_LANDLOCK_ID,
    };

    fn timestamp(seconds: u64) -> KernelTimestamp {
        KernelTimestamp::from_nanoseconds(seconds * 1_000_000_000)
    }

    fn captured<K: CapturedBytesOrigin>(bytes: &[u8]) -> CapturedBytes<K> {
        CapturedBytes::new(bytes.to_vec(), false).unwrap()
    }

    fn pid(value: u32) -> ProcessId {
        ProcessId::new(value).unwrap()
    }

    fn tid(value: u32) -> ThreadId {
        ThreadId::new(value).unwrap()
    }

    fn context(domain_offset: u64, parent_offset: Option<u64>, count: u64) -> DenialContext {
        DenialContext::builder()
            .hierarchy(
                HierarchySnapshot::builder()
                    .domain_id(DomainId::new(MIN_LANDLOCK_ID + domain_offset).unwrap())
                    .parent_id(
                        parent_offset
                            .map(|offset| DomainId::new(MIN_LANDLOCK_ID + offset).unwrap()),
                    )
                    .creator_tgid(pid(10))
                    .creator_comm(captured(b"creator"))
                    .build(),
            )
            .cumulative_denial_count(count)
            .same_exec(true)
            .logged(false)
            .build()
    }

    fn fs(seconds: u64, blockers: u64, path: &[u8]) -> Event {
        fs_type(seconds, BlockerType::FS_ACCESS, blockers, path)
    }

    fn fs_type(seconds: u64, blockers_type: BlockerType, blockers: u64, path: &[u8]) -> Event {
        Event::DenyAccessFs(
            DenyAccessFsEvent::builder()
                .timestamp(timestamp(seconds))
                .context(context(0x10, None, seconds))
                .blockers_type(blockers_type)
                .blockers_access(FilesystemAccess::from_bits(blockers))
                .device(1)
                .inode(2)
                .pathname(captured(path))
                .build(),
        )
    }

    #[test]
    fn creator_only_observations_do_not_change_batch_output() {
        let event = Event::ObserveDomainCreator(
            ObserveDomainCreatorEvent::builder()
                .timestamp(timestamp(1))
                .domain_id(DomainId::new(MIN_LANDLOCK_ID + 0x10).unwrap())
                .creator_uid(0)
                .creator_exe(captured(b"/saved/exe"))
                .build(),
        );
        let mut batch = Batch::new();
        assert!(batch.process(&event).is_empty());
        assert_eq!(batch.state.domain_count(), 0);
        let denial = fs(2, 1, b"/path");
        let mut baseline = Batch::new();
        assert_eq!(batch.process(&denial), baseline.process(&denial));
        assert!(batch.process(&event).is_empty());
        let id = DomainId::new(MIN_LANDLOCK_ID + 0x10).unwrap();
        let domain = batch.state.domain(id).unwrap();
        assert_eq!(domain.creator_uid(), None);
        assert_eq!(domain.creator_exe(), None);
        let next = fs(3, 1, b"/path");
        assert_eq!(batch.process(&next), baseline.process(&next));
    }

    #[test]
    fn non_denial_field_fallback_is_total() {
        let event = Event::FreeDomain(
            FreeDomainEvent::builder()
                .timestamp(timestamp(1))
                .domain_id(DomainId::new(MIN_LANDLOCK_ID + 1).unwrap())
                .denial_count(0)
                .build(),
        );

        assert!(denial_fields(&event).is_none());
    }

    #[test]
    fn lifecycle_records_are_identity_deduplicated_and_accept_late_objects() {
        let create = Event::CreateDomain(
            CreateDomainEvent::builder()
                .timestamp(timestamp(1))
                .ruleset_id(RulesetId::new(MIN_LANDLOCK_ID + 0x20).unwrap())
                .ruleset_version(3)
                .domain_id(DomainId::new(MIN_LANDLOCK_ID + 0x10).unwrap())
                .parent_id(None)
                .creator_tgid(pid(42))
                .creator_comm(captured(b"shell"))
                .build(),
        );
        let mut batch = Batch::new();
        assert_eq!(
            batch.process(&create),
            [
                "DOMAIN domain=100000010 parent=0 ruleset=100000020.3 creator=shell[42] no_new_privs=?",
                "STATS domains=1/1 denials=0 (fs=0 net=0 ptrace=0 signal=0 abstract_unix=0)",
            ]
        );
        assert!(batch.process(&create).is_empty());

        let late_create = Event::CreateDomain(
            CreateDomainEvent::builder()
                .timestamp(timestamp(2))
                .ruleset_id(RulesetId::new(MIN_LANDLOCK_ID + 0x30).unwrap())
                .ruleset_version(4)
                .domain_id(DomainId::new(MIN_LANDLOCK_ID + 0x10).unwrap())
                .parent_id(Some(DomainId::new(MIN_LANDLOCK_ID + 0x11).unwrap()))
                .creator_tgid(pid(43))
                .creator_comm(captured(b"upgraded"))
                .build(),
        );
        assert_eq!(
            batch.process(&late_create),
            [
                "DOMAIN domain=100000010 parent=100000011 ruleset=100000030.4 creator=upgraded[43] no_new_privs=?",
                "DOMAIN domain=100000011 parent=? ruleset=? creator=? no_new_privs=?",
                "STATS domains=2/2 denials=0 (fs=0 net=0 ptrace=0 signal=0 abstract_unix=0)",
            ]
        );
        assert!(batch.process(&late_create).is_empty());

        let late_free = Event::FreeRuleset(
            FreeRulesetEvent::builder()
                .timestamp(timestamp(2))
                .ruleset_id(RulesetId::new(MIN_LANDLOCK_ID + 0xab).unwrap())
                .ruleset_version(7)
                .build(),
        );
        assert_eq!(
            batch.process(&late_free),
            [
                "DROP_RULESET ruleset=1000000ab.7",
                "STATS domains=2/2 denials=0 (fs=0 net=0 ptrace=0 signal=0 abstract_unix=0)",
            ]
        );
        assert!(batch.process(&late_free).is_empty());

        let late_domain = Event::FreeDomain(
            FreeDomainEvent::builder()
                .timestamp(timestamp(3))
                .domain_id(DomainId::new(MIN_LANDLOCK_ID + 0xcd).unwrap())
                .denial_count(0)
                .build(),
        );
        assert_eq!(
            batch.process(&late_domain),
            [
                "DOMAIN domain=1000000cd parent=? ruleset=? creator=? no_new_privs=?",
                "STATS domains=2/3 denials=0 (fs=0 net=0 ptrace=0 signal=0 abstract_unix=0)",
            ]
        );
    }

    #[test]
    fn enforcement_reports_weakest_observed_no_new_privs_fact() {
        let mut batch = Batch::new();
        let id = DomainId::new(MIN_LANDLOCK_ID + 0x10).unwrap();
        let first = Event::EnforceDomain(
            EnforceDomainEvent::builder()
                .timestamp(timestamp(1))
                .domain_id(id)
                .enforcing_tid(tid(100))
                .complete(false)
                .process_wide(true)
                .no_new_privs(true)
                .build(),
        );
        let weakest = Event::EnforceDomain(
            EnforceDomainEvent::builder()
                .timestamp(timestamp(2))
                .domain_id(id)
                .enforcing_tid(tid(101))
                .complete(true)
                .process_wide(true)
                .no_new_privs(false)
                .build(),
        );
        let updated = Event::EnforceDomain(
            EnforceDomainEvent::builder()
                .timestamp(timestamp(3))
                .domain_id(id)
                .enforcing_tid(tid(101))
                .complete(true)
                .process_wide(true)
                .no_new_privs(true)
                .build(),
        );
        assert_eq!(
            batch.process(&first),
            [
                "DOMAIN domain=100000010 parent=? ruleset=? creator=? no_new_privs=1",
                "STATS domains=1/1 denials=0 (fs=0 net=0 ptrace=0 signal=0 abstract_unix=0)",
            ]
        );
        assert_eq!(
            batch.process(&weakest),
            [
                "DOMAIN domain=100000010 parent=? ruleset=? creator=? no_new_privs=0",
                "STATS domains=1/1 denials=0 (fs=0 net=0 ptrace=0 signal=0 abstract_unix=0)",
            ]
        );
        assert_eq!(
            batch.process(&updated),
            [
                "DOMAIN domain=100000010 parent=? ruleset=? creator=? no_new_privs=1",
                "STATS domains=1/1 denials=0 (fs=0 net=0 ptrace=0 signal=0 abstract_unix=0)",
            ]
        );
    }

    #[test]
    fn all_denial_kinds_have_lines_relations_and_independent_counters() {
        let events = [
            fs(1, 4, b"/tmp/file"),
            Event::DenyAccessNet(
                DenyAccessNetEvent::builder()
                    .timestamp(timestamp(2))
                    .context(context(0x10, None, 2))
                    .blockers_type(BlockerType::NET_ACCESS)
                    .blockers_access(NetworkAccess::from_bits(2))
                    .source_port(0)
                    .destination_port(443)
                    .build(),
            ),
            Event::DenyPtrace(
                DenyPtraceEvent::builder()
                    .timestamp(timestamp(3))
                    .context(context(0x10, None, 3))
                    .tracee_domain(DomainMembership::Unsandboxed)
                    .tracee_pid(pid(20))
                    .tracee_comm(captured(b"tracee"))
                    .build(),
            ),
            Event::DenyScopeSignal(
                DenyScopeSignalEvent::builder()
                    .timestamp(timestamp(4))
                    .context(context(0x10, None, 4))
                    .target_domain(DomainMembership::Sandboxed(
                        DomainId::new(MIN_LANDLOCK_ID + 0x22).unwrap(),
                    ))
                    .target_pid(pid(21))
                    .target_comm(captured(b"tar:get"))
                    .build(),
            ),
            Event::DenyScopeAbstractUnixSocket(
                DenyScopeAbstractUnixSocketEvent::builder()
                    .timestamp(timestamp(5))
                    .context(context(0x10, None, 5))
                    .peer_domain(DomainMembership::Unsandboxed)
                    .peer_pid(Some(pid(22)))
                    .abstract_name(captured(b"service\0v1"))
                    .build(),
            ),
        ];
        let mut batch = Batch::new();
        let output = events
            .iter()
            .flat_map(|event| batch.process(event))
            .collect::<Vec<_>>()
            .join("\n");

        let denials = output
            .lines()
            .filter(|line| line.starts_with("DENIAL "))
            .collect::<Vec<_>>();
        assert_eq!(
            denials,
            [
                "DENIAL type=FS domain=100000010 blockers=FS:read_file target=/tmp/file count=1 age=0s same_exec=1 logged=0",
                "DENIAL type=NET domain=100000010 blockers=Net:connect_tcp target=dport:443 count=1 age=0s same_exec=1 logged=0",
                "DENIAL type=PTRACE domain=100000010 blockers=ptrace target=pid:20:tracee count=1 age=0s same_exec=1 logged=0 tracee_domain=0",
                "DENIAL type=SIGNAL domain=100000010 blockers=Scope:signal target=pid:21:tar\\x3aget count=1 age=0s same_exec=1 logged=0 target_domain=100000022",
                "DENIAL type=ABSTRACT_UNIX domain=100000010 blockers=Scope:abstract_unix_socket target=@service\\x00v1 count=1 age=0s same_exec=1 logged=0 peer_domain=0",
            ]
        );
        assert!(output.ends_with(
            "STATS domains=2/2 denials=5 (fs=1 net=1 ptrace=1 signal=1 abstract_unix=1)"
        ));
    }

    #[test]
    fn denial_flags_are_rendered_exactly() {
        let event = Event::DenyAccessFs(
            DenyAccessFsEvent::builder()
                .timestamp(timestamp(1))
                .context(
                    DenialContext::builder()
                        .hierarchy(
                            HierarchySnapshot::builder()
                                .domain_id(DomainId::new(MIN_LANDLOCK_ID + 0x10).unwrap())
                                .parent_id(None)
                                .creator_tgid(pid(10))
                                .creator_comm(captured(b"creator"))
                                .build(),
                        )
                        .cumulative_denial_count(1)
                        .same_exec(false)
                        .logged(true)
                        .build(),
                )
                .blockers_type(BlockerType::FS_ACCESS)
                .blockers_access(FilesystemAccess::from_bits(4))
                .device(1)
                .inode(2)
                .pathname(captured(b"/tmp/file"))
                .build(),
        );

        assert_eq!(
            Batch::new().process(&event)[1],
            "DENIAL type=FS domain=100000010 blockers=FS:read_file target=/tmp/file count=1 age=0s same_exec=0 logged=1"
        );
    }

    #[test]
    fn unknown_access_bits_are_numeric_alongside_semantic_names() {
        let mut batch = Batch::new();
        let output = batch.process(&fs(1, 0x8000_0000_0000_0004, b"/x"));
        assert!(output[1].contains("blockers=FS:read_file,0x8000000000000000"));

        let network = Event::DenyAccessNet(
            DenyAccessNetEvent::builder()
                .timestamp(timestamp(2))
                .context(context(0x10, None, 2))
                .blockers_type(BlockerType::NET_ACCESS)
                .blockers_access(NetworkAccess::from_bits(0x8000_0000_0000_0001))
                .source_port(7)
                .destination_port(9)
                .build(),
        );
        let output = batch.process(&network);
        assert!(output[0].contains("blockers=Net:bind_tcp,0x8000000000000000"));
    }

    #[test]
    fn kernel_bytes_are_escaped_without_utf8_or_terminal_interpretation() {
        assert_eq!(
            escape(&CapturedPath::new(b"safe/path A=%,\\\n\x1b\xff".to_vec(), false).unwrap()),
            "safe/path\\x20A\\x3d\\x25\\x2c\\x5c\\x0a\\x1b\\xff"
        );
        let mut path = "…".as_bytes().to_vec();
        path.resize(256, b'p');
        let omitted = CapturedPath::new(path, true).unwrap();
        assert_eq!(
            escape(&omitted),
            format!("{}{}…", r"\xe2\x80\xa6", "p".repeat(253))
        );
        let create = Event::CreateDomain(
            CreateDomainEvent::builder()
                .timestamp(timestamp(1))
                .ruleset_id(RulesetId::new(MIN_LANDLOCK_ID + 1).unwrap())
                .ruleset_version(0)
                .domain_id(DomainId::new(MIN_LANDLOCK_ID + 2).unwrap())
                .parent_id(None)
                .creator_tgid(pid(3))
                .creator_comm(captured(b"a b]\\\x1b"))
                .build(),
        );
        assert!(Batch::new().process(&create)[0].contains("creator=a\\x20b\\x5d\\x5c\\x1b[3]"));
    }

    #[test]
    fn blocker_types_are_not_access_masks() {
        let mut batch = Batch::new();
        let topology = batch.process(&fs_type(1, BlockerType::FS_CHANGE_TOPOLOGY, 0, b"/"));
        let unknown = batch.process(&fs_type(2, BlockerType::from_raw(0xfeed), 4, b"/unknown"));
        assert!(topology
            .iter()
            .any(|line| line.contains("blockers=FS:change_topology target=/")));
        assert!(unknown
            .iter()
            .any(|line| line.contains("blockers=FS:request_type=0xfeed,access=0x4")));
        assert_eq!(
            filesystem_blockers(FilesystemBlockers::classify(
                BlockerType::FS_CHANGE_TOPOLOGY,
                FilesystemAccess::from_bits(4),
            )),
            "FS:change_topology,access=0x4"
        );
        assert_eq!(
            network_blockers(BlockerType::from_raw(0xbeef), NetworkAccess::from_bits(2)),
            "Net:request_type=0xbeef,access=0x2"
        );
    }

    #[test]
    fn network_target_direction_comes_from_access_even_for_zero_ports() {
        let mut batch = Batch::new();
        let bind = Event::DenyAccessNet(
            DenyAccessNetEvent::builder()
                .timestamp(timestamp(1))
                .context(context(1, None, 1))
                .blockers_type(BlockerType::NET_ACCESS)
                .blockers_access(NetworkAccess::from_bits(4))
                .source_port(0)
                .destination_port(99)
                .build(),
        );
        assert!(batch.process(&bind)[1].contains("target=sport:0"));

        let connect = Event::DenyAccessNet(
            DenyAccessNetEvent::builder()
                .timestamp(timestamp(2))
                .context(context(1, None, 2))
                .blockers_type(BlockerType::NET_ACCESS)
                .blockers_access(NetworkAccess::from_bits(8))
                .source_port(99)
                .destination_port(0)
                .build(),
        );
        assert!(batch.process(&connect)[0].contains("target=dport:0"));

        let unknown = Event::DenyAccessNet(
            DenyAccessNetEvent::builder()
                .timestamp(timestamp(3))
                .context(context(1, None, 3))
                .blockers_type(BlockerType::NET_ACCESS)
                .blockers_access(NetworkAccess::from_bits(0x8000_0000_0000_0000))
                .source_port(7)
                .destination_port(8)
                .build(),
        );
        assert!(batch.process(&unknown)[0].contains("target=sport:7,dport:8"));
    }

    #[test]
    fn aggregation_updates_count_age_and_latest_flags() {
        let mut batch = Batch::new();
        batch.process(&fs(2, 4, b"/same"));
        let output = batch.process(&fs(67, 4, b"/new-description"));
        assert!(output[0].contains("count=2 age=1m5s same_exec=1 logged=0"));
        assert!(output[0].contains("target=/new-description"));
        assert!(output[1].contains("denials=2 (fs=2"));

        let mut decreasing = Batch::new();
        decreasing.process(&fs(67, 4, b"/same"));
        let output = decreasing.process(&fs(2, 4, b"/same"));
        assert!(output[0].contains("count=2 age=0s same_exec=1 logged=0"));
    }

    #[test]
    fn batch_age_and_records_are_unchanged_across_a_tai_step() {
        let mut batch = Batch::new();
        let event = |seconds, tai_seconds: u64| {
            Event::DenyAccessFs(
                DenyAccessFsEvent::builder()
                    .timestamp(timestamp(seconds).with_tai_nanoseconds(tai_seconds * 1_000_000_000))
                    .context(context(0x10, None, seconds))
                    .blockers_type(BlockerType::FS_ACCESS)
                    .blockers_access(FilesystemAccess::from_bits(4))
                    .device(1)
                    .inode(2)
                    .pathname(captured(b"/tmp/file"))
                    .build(),
            )
        };
        batch.process(&event(2, 1_800_000_120));
        assert_eq!(batch.process(&event(67, 1_800_000_060)), [
            "DENIAL type=FS domain=100000010 blockers=FS:read_file target=/tmp/file count=2 age=1m5s same_exec=1 logged=0",
            "STATS domains=1/1 denials=2 (fs=2 net=0 ptrace=0 signal=0 abstract_unix=0)",
        ]);
    }

    #[test]
    fn irrelevant_events_are_silent_and_stats_use_reconstructed_lifecycle() {
        let mut batch = Batch::new();
        let relational = Event::DenyScopeSignal(
            DenyScopeSignalEvent::builder()
                .timestamp(timestamp(2))
                .context(context(1, None, 1))
                .target_domain(DomainMembership::Sandboxed(
                    DomainId::new(MIN_LANDLOCK_ID + 2).unwrap(),
                ))
                .target_pid(pid(3))
                .target_comm(captured(b"target"))
                .build(),
        );
        let output = batch.process(&relational);
        assert_eq!(
            output,
            [
                "DOMAIN domain=100000001 parent=0 ruleset=? creator=creator[10] no_new_privs=?",
                "DOMAIN domain=100000002 parent=? ruleset=? creator=? no_new_privs=?",
                "DENIAL type=SIGNAL domain=100000001 blockers=Scope:signal target=pid:3:target count=1 age=0s same_exec=1 logged=0 target_domain=100000002",
                "STATS domains=2/2 denials=1 (fs=0 net=0 ptrace=0 signal=1 abstract_unix=0)",
            ]
        );

        let deallocated = batch.process(&Event::FreeDomain(
            FreeDomainEvent::builder()
                .timestamp(timestamp(3))
                .domain_id(DomainId::new(MIN_LANDLOCK_ID + 1).unwrap())
                .denial_count(1)
                .build(),
        ));
        assert_eq!(
            deallocated,
            ["STATS domains=1/2 denials=1 (fs=0 net=0 ptrace=0 signal=1 abstract_unix=0)"]
        );
    }

    struct FlushFailure;

    impl Write for FlushFailure {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            Ok(buffer.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::other("flush failed"))
        }
    }

    #[test]
    fn output_and_flush_errors_are_propagated() {
        let mut batch = Batch::new();
        let error = batch
            .process_and_write(&fs(1, 4, b"/x"), &mut FlushFailure)
            .unwrap_err();
        assert_eq!(error.to_string(), "flush failed");
    }

    #[test]
    fn observed_stats_counters_saturate_independently() {
        let mut stats = Stats {
            total_denials: u64::MAX,
            denials: [u64::MAX, 7, 8, 9, 10],
        };
        stats.observe(DenialKind::Fs);
        assert_eq!(stats.total_denials, u64::MAX);
        assert_eq!(stats.denials, [u64::MAX, 7, 8, 9, 10]);
        stats.observe(DenialKind::Net);
        assert_eq!(stats.denials, [u64::MAX, 8, 8, 9, 10]);
    }
}
