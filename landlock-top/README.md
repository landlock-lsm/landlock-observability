# landlock-top

landlock-top is an interactive and batch monitor for Landlock. It uses the
landlock-observability library to attach the BPF collector,
reconstruct partial domain and ruleset state, and aggregate repeated denials.
The minimum supported Rust version is 1.88.

## Supported Linux versions

landlock-top requires the corrected Landlock tracepoint contract planned for upstream
Linux v7.3-rc5 and later kernels with all required Landlock tracepoints and
BPF/BTF features. Earlier upstream kernels, including the v7.3-rc1 preview
contract, and partial backports are unsupported. Older vendor kernels with a
complete corrected-contract backport may work but are not tested in CI.

> **Pre-release warning:** Until Linux v7.3 is released, its new Landlock
> tracepoint interface may still change. Later release candidates may therefore
> require an update to this project.

> **Memory-use warning:** Interactive and batch modes retain reconstructed
> `State`, which currently has no capacity or eviction policy. Memory can grow
> without a configured bound in a long-running process. Configurable retention
> limits and eviction are planned but are not implemented yet; the bounded
> collector queue and denial aggregator do not bound `State`.

The collector has the runtime requirements documented in the root README.
`landlock-top` minimizes credentials near process entry while still single-threaded,
retains only `CAP_BPF` and `CAP_PERFMON` during synchronous BPF preparation,
and starts its worker only after all capabilities have been removed and
verified. Starting it therefore requires those setup capabilities plus
`CAP_SETPCAP` when the initial capability bounding set is nonempty. The
dependency embeds a separately executing GPL-2.0-only BPF program; landlock-top
itself is available under MIT or Apache-2.0.

## Interactive mode

Run `sudo landlock-top` without arguments to open the terminal interface. Its Domains,
Denials, Rulesets, and Stats tabs preserve selection by semantic object identity
while live observations reorder rows. Selecting a row opens a 40/60 list and
detail split; Enter on a domain follows its known frozen ruleset. Partial
late-start objects and deallocated tombstones remain visible.

Use `1`–`4` or Tab to change tabs, Up/Down to select, `p` to pause collector
polling, Enter to follow, and `q` to quit. Esc first closes details and then
quits. Mouse clicks select tabs and rows, the wheel moves three rows, and the
scrollbar can be dragged. Manual scrolling may move the selection off-screen;
Up/Down selection resumes following it. Mouse setup has no terminal
acknowledgement; its local write and flush result is ignored so keyboard
operation does not depend on mouse setup.

Denials are grouped by domain, blocked access, and semantic target. Groups and
targets prioritize impact and recency. Across the dashboard, the display keeps
structural, aggregate, visibility, identity, recency, and lifecycle information
distinct:

| Row or column | Information class | Meaning |
|---------------|-------------------|---------|
| Domain and blocked-access rows | Structure | Group headings; they do not carry occurrence counts. |
| Count | Aggregate | The saturating local count for this semantic denial target. |
| `🔔` / `🔕` | Audit visibility | `🔔` is audit-visible (`logged=1`); `🔕` is trace-only (`logged=0`). The marker reflects the latest matching denial. |
| Target | Identity | The escaped path, port, process, or peer represented by the row. Wrapped continuations align with this field, with less indent if needed to leave room for the widest escape in the row. |
| Row color and emphasis | Recency | Age of the latest observation, independently of audit visibility. |
| Allocated and deallocated styles | Lifecycle knowledge | The strongest retained allocation or deallocation fact. |

The visibility column reserves two terminal cells. Its `🔔` and `🔕` constants
are default-presentation, two-cell emoji, and tests enforce that width so a
maintainer can safely replace either with a similar marker. Detail panes repeat
the marker before the explicit `audit-visible` or `trace-only` text. Wrapping
uses ratatui's grapheme cell widths, so it does not split a multi-code-point
emoji. Selected-row continuation indentation follows the actual prefix width
when the detail pane narrows the list.

Creation and denial details show local date and time with a numeric UTC offset,
for example `2027-01-15 09:00:12 +0100`. The offset is for the event's date,
so it distinguishes the repeated hour when daylight saving ends. The display
uses UTC (`+0000`) if the local representation is unavailable, including for
historical UTC offsets with sub-minute precision. On narrow panes dates wrap
between components; the creation date will not displace the enforcement warning
or ruleset shortcut.

These times are derived from the event's kernel TAI reading, so they include
suspend and follow wall-clock steps. The monitor reads the kernel's TAI offset
at startup. If that offset changes during a session (for example, at a leap
second), restart the monitor to use the new offset. Samples taken during a
clock update can also be imprecise. `?` means the event time cannot be shown.

Recency styling still uses monotonic kernel time, which excludes suspend, with
bands below 1, 5, and 30 seconds relative to the newest timestamp seen. All
captured strings are escaped before display, and long values wrap at comma-space,
slash, or space boundaries with indented continuations. Creator values and
values containing an escaped literal ellipsis instead fill available columns
without splitting escapes or graphemes.

Domain details show the historical creator command, executable, PID, and UID
in both Domains and Denials. The PID is the recorded TGID, not a link to a
live process. The executable is the saved pathname in the creator's
filesystem context, and the UID is the creator's real UID in the initial
user namespace. Denials can recover creator details when collection starts
after domain creation, without recovering the creation time. `?` means
unknown. `…` means some bytes were omitted during capture or shortened for
display. In a compact pane, the enforcement warning and ruleset shortcut
take priority over creator details.

Raw mode, alternate-screen state, and attempted mouse reporting are owned by an
unwind-safe guard and restored on normal exit, errors, and panic. Mouse rollback
is conservatively armed before the enablement sequence is written.

## Batch mode

Batch mode remains explicit:

```console
sudo landlock-top --batch
```

After the collector has loaded and all programs have attached, landlock-top writes and
flushes an exact `LANDLOCK_TOP_READY` line on standard error. Consumers should ignore
preparation diagnostics and begin the operation they want to observe only after
reading that line.

Standard output is a flushed, line-oriented stream. Changes produced by each
event are emitted immediately and followed by one `STATS` line. Unchanged
lifecycle observations do not repeat an identity; a domain is emitted again when
newly learned facts change its record. Repeated denials emit only a changed
aggregate count. Events that do not affect this protocol are silent. For
example, batch ignores separate creator samples after delivery, but those
samples still share collection capacity with batch-visible events.
Nonterminal malformed-sample and full-output-queue collector errors are warned
about on standard error and collection continues; terminal polling or
worker-stop errors end the process.
The records are:

```text
DOMAIN domain=<hex> parent=<hex|?> ruleset=<hex>.<version>|? creator=<comm>[<tgid>]|? no_new_privs=<0|1|?>
DROP_RULESET ruleset=<hex>.<version>
DENIAL type=<kind> domain=<hex> blockers=<names|hex> target=<summary> count=<n> age=<elapsed> same_exec=<0|1> logged=<0|1> [<tracee_domain|target_domain|peer_domain>=<hex>]
STATS domains=<allocated>/<total> denials=<n> (fs=<n> net=<n> ptrace=<n> signal=<n> abstract_unix=<n>)
```

`DENIAL` types are `FS`, `NET`, `PTRACE`, `SIGNAL`, and `ABSTRACT_UNIX`.
IDs are lowercase hexadecimal without `0x`; ruleset versions and all counters
are decimal. A root domain has `parent=0`, while `?` means the observer did not
learn the value. `no_new_privs=?` means no enforcement has been observed, `1`
means all latest per-observed-TID enforcement values have it set, and `0` means
at least one latest observed value lacks it. This is weakest-wins observed state,
not a live-thread ratio. Missing `no_new_privs` means privilege gain is possible;
landlock-top does not infer a particular capability or claim an escape from a Landlock
domain. `tracee_domain`, `target_domain`, and `peer_domain` occur on ptrace,
signal, and abstract UNIX socket denials respectively; their value is `0` when
the tracee, target, or peer was unsandboxed.

Access masks preserve all 64 bits. Known blockers use kernel semantic names
(`FS:read_file`, `FS:change_topology`, `Net:connect_tcp`, `ptrace`,
`Scope:signal`, or `Scope:abstract_unix_socket`). Unknown access bits are
retained as a lowercase `0x` hexadecimal comma-separated component. Unknown
filesystem or network request types are rendered numerically with their raw
access subset. Every target summary is one token.
Network targets are `sport:<port>` for unambiguous bind access and
`dport:<port>` for unambiguous connect/send access, including when the selected
port is zero. Both are shown as `sport:<port>,dport:<port>` when known access
names do not determine one direction. Filesystem targets are escaped paths,
task targets are `pid:<tgid>:<comm>`, and abstract UNIX socket targets are
`@<name>`, with the structural namespace NUL omitted and all name bytes
(including embedded or trailing NUL) preserved and escaped below.

Every byte in a kernel-captured path, command, or abstract UNIX socket name
that is not an ASCII letter, digit, `_`, `-`, `.`, or `/` is encoded as `\xNN`,
using exactly two lowercase hexadecimal digits. This includes spaces, target
separators captured within a path or command, protocol punctuation, percent and
all non-ASCII bytes, so records cannot be split or terminal control sequences
injected. Fixed protocol punctuation is not escaped.

`count` is the saturating local aggregate count. `age` is the saturating elapsed
kernel monotonic time from the first to latest observation of that aggregate,
rendered as `Ns`, `NmNs`, or `NhNm`. The total and five per-kind denial counters
are independent saturating observed-event counters. Domain allocated/total
values come from reconstructed state. Allocated includes objects whose existence
is inferred only from a valid relationship; total additionally includes observed
deallocations. Collection is partial as described by the root README, so these
values are observations rather than an audit log.

The Domains TUI shows the same weakest-wins fact. Domain details distinguish
unknown, all-latest-observed values set, and the exact warning `WARNING:
missing no_new_privs means privilege gain is possible`; warned allocated-domain
rows and the global status use the same wording. Deallocated-domain details
retain the historical observed fact without presenting a live status warning.

## Testing

Normal workspace test runs exercise formatting and protocol behavior without
loading BPF. The end-to-end `batch_integration` test is explicitly ignored
because it needs the fixed ABI 11 x86_64 guest and BPF privileges. It launches
the Cargo-built `landlock-top --batch` binary without a terminal, waits for
`LANDLOCK_TOP_READY`, and runs a hermetic Landlock scenario:

```console
./landlock-test-tools/x86-run.sh /path/to/bzImage -- \
  env LANDLOCK_CRATE_TEST_ABI=11 /path/to/batch_integration-test \
  --ignored --exact batch_integration --test-threads 1
```

A missing or different ABI value is an error. Running the ignored test directly
on a normal host is not supported. The fixed-kernel workflow builds and locates
the exact test once on the host. Cargo builds `landlock-top` for the integration test
and embeds its exact path, then the workflow invokes the test directly in a
fresh guest through the pinned x86 runner.
