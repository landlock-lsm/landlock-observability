// SPDX-License-Identifier: MIT OR Apache-2.0

use landlock_observability::event::{
    BlockerType, CapturedBytes, CapturedBytesOrigin, FilesystemAccess, FilesystemBlockers,
    KernelTimestamp, NetworkAccess, ScopeAccess,
};
use ratatui::style::Style;
use ratatui::text::Span;

mod wrapping;

pub(super) use wrapping::display_width;
use wrapping::Boundaries;

pub(super) fn escape<K: CapturedBytesOrigin>(value: &CapturedBytes<K>) -> String {
    value.to_string()
}

pub(super) fn escape_creator<K: CapturedBytesOrigin>(value: &CapturedBytes<K>) -> String {
    use std::fmt::Write as _;

    let escaped = escape(value);
    let body = if value.bytes_omitted() {
        escaped.strip_suffix('…').unwrap_or(&escaped)
    } else {
        &escaped
    };
    const EMPTY: &str = "(empty)";
    if body.is_empty() && !value.bytes_omitted() {
        return EMPTY.to_owned();
    }
    // A terminal pads rows with spaces, so trailing whitespace would be
    // indistinguishable from padding (including an entirely blank value).
    // Escape a leading '(' to reserve the empty marker even when a value
    // adds a zero-width code point to one of the marker's graphemes.
    let trailing_start = body.trim_end().len();
    let mut offset = 0_usize;
    let mut visible = String::new();
    for grapheme in Span::raw(body).styled_graphemes(Style::default()) {
        let symbol = grapheme.symbol;
        let invisible = display_width(symbol) == 0;
        for character in symbol.chars() {
            if invisible
                || offset >= trailing_start
                || character == '?'
                || (offset == 0 && character == '(')
            {
                let _ = write!(visible, "\\u{{{:x}}}", u32::from(character));
            } else {
                visible.push(character);
            }
            offset = offset.saturating_add(character.len_utf8());
        }
    }
    if value.bytes_omitted() {
        visible.push('…');
    }
    visible
}

fn access<'a>(names: impl Iterator<Item = &'a str>, unknown: u64) -> String {
    let mut parts = names.map(str::to_owned).collect::<Vec<_>>();
    if unknown != 0 {
        parts.push(format!("0x{unknown:x}"));
    }
    if parts.is_empty() {
        "0x0".to_owned()
    } else {
        parts.join(", ")
    }
}

pub(super) fn filesystem_rights(value: FilesystemAccess) -> String {
    access(
        value.known_names().map(|name| name.as_str()),
        value.unknown_bits(),
    )
}

pub(super) fn network_rights(value: NetworkAccess) -> String {
    access(
        value.known_names().map(|name| name.as_str()),
        value.unknown_bits(),
    )
}

pub(super) fn scope_rights(value: ScopeAccess) -> String {
    access(
        value.known_names().map(|name| name.as_str()),
        value.unknown_bits(),
    )
}

pub(super) fn filesystem(value: FilesystemAccess) -> String {
    format!("FS: {}", filesystem_rights(value))
}

pub(super) fn network(value: NetworkAccess) -> String {
    format!("Net: {}", network_rights(value))
}

pub(super) fn filesystem_blocker(blockers: FilesystemBlockers) -> String {
    match blockers {
        FilesystemBlockers::Access(access) => filesystem(access),
        FilesystemBlockers::ChangeTopology => "FS: change_topology".to_owned(),
        FilesystemBlockers::Other {
            request_type,
            access,
            ..
        } if request_type == BlockerType::FS_CHANGE_TOPOLOGY => {
            format!("FS: change_topology, access=0x{:x}", access.bits())
        }
        FilesystemBlockers::Other {
            request_type,
            access,
            ..
        } => format!(
            "FS: request_type=0x{:x}, access=0x{:x}",
            request_type.raw(),
            access.bits()
        ),
        _ => "FS: unknown".to_owned(),
    }
}

pub(super) fn network_blocker(blockers_type: BlockerType, access: NetworkAccess) -> String {
    if blockers_type == BlockerType::NET_ACCESS {
        network(access)
    } else {
        format!(
            "Net: request_type=0x{:x}, access=0x{:x}",
            blockers_type.raw(),
            access.bits()
        )
    }
}

pub(super) fn scope(value: ScopeAccess) -> String {
    format!("Scope: {}", scope_rights(value))
}

pub(super) fn timestamp(
    anchor: Option<super::clock::ClockAnchor>,
    value: Option<KernelTimestamp>,
) -> String {
    anchor
        .zip(value)
        .and_then(|(anchor, timestamp)| anchor.format(timestamp))
        .unwrap_or_else(|| "?".to_owned())
}

fn wrap_boundaries(text: &str) -> Boundaries {
    const ELLIPSIS_ESCAPE: &str = r"\u{2026}";
    if text.contains(ELLIPSIS_ESCAPE) && wrapping::contains_escape(text, ELLIPSIS_ESCAPE) {
        Boundaries::Escapes
    } else {
        Boundaries::Graphemes
    }
}

pub(super) fn continuation_indent(text: &str, width: usize, indent: usize) -> usize {
    match wrap_boundaries(text) {
        // Indentation must not crowd out an escape that fits in the pane.
        Boundaries::Escapes => indent.min(width.saturating_sub(wrapping::widest_escape_unit(text))),
        Boundaries::Graphemes => indent,
    }
}

pub(super) fn wrap_list(text: &str, width: usize, continuation_width: usize) -> Vec<String> {
    wrapping::wrap(
        text,
        width,
        continuation_width,
        usize::MAX,
        wrap_boundaries(text),
        true,
    )
}

pub(super) fn wrap(text: &str, first_width: usize, continuation_width: usize) -> Vec<String> {
    let boundaries = wrap_boundaries(text);
    wrapping::wrap(
        text,
        first_width,
        continuation_width,
        usize::MAX,
        boundaries,
        matches!(boundaries, Boundaries::Graphemes),
    )
}

pub(super) fn wrap_escaped(
    text: &str,
    first_width: usize,
    continuation_width: usize,
    rows: usize,
) -> Vec<String> {
    wrapping::wrap(
        text,
        first_width,
        continuation_width,
        rows,
        Boundaries::Escapes,
        false,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use landlock_observability::event::CapturedPath;

    #[test]
    fn creator_escaping_stays_intact_across_wraps_and_display_omission() {
        assert_eq!(wrap_escaped(r"/\xff\xff", 4, 5, 3), ["/", r"\xff", r"\xff"]);
        assert_eq!(wrap_escaped(r"/a/\xffbc", 7, 3, 2), [r"/a/\xff", "bc"]);
        assert_eq!(wrap_escaped("/abcdefghijklmn", 8, 8, 1), ["/abcdef…"]);
        assert_eq!(wrap_escaped(r"\u{1b}a", 5, 6, 2), ["", "…"]);
        assert_eq!(wrap_escaped("?", 0, 10, 2), ["", "?"]);
        assert_eq!(wrap_escaped(r"\xff\xff", 8, 8, 1), [r"\xff\xff"]);
        assert_eq!(wrap_escaped(r"\xff\xff", 7, 7, 1), [r"\xff…"]);
        assert_eq!(wrap_escaped(r"\\x", 2, 2, 1), ["…"]);
    }

    #[test]
    fn variation_selector_cannot_partially_clip_an_escape_or_ellipsis() {
        use ratatui::backend::TestBackend;
        use ratatui::widgets::Paragraph;
        use ratatui::Terminal;

        let path =
            landlock_observability::event::CapturedPath::new(b"\x81\xef\xb8\x8fa".to_vec(), false)
                .unwrap();
        let escaped = escape(&path);
        assert_eq!(wrap_escaped(&escaped, 4, 4, 2), ["…"]);
        let shortened = wrap_escaped(&escaped, 5, 5, 1).concat();
        let mut terminal = Terminal::new(TestBackend::new(5, 1)).unwrap();
        terminal
            .draw(|frame| frame.render_widget(Paragraph::new(shortened), frame.area()))
            .unwrap();
        assert_eq!(
            terminal.backend().buffer().cell((0, 0)).unwrap().symbol(),
            "…"
        );
    }

    #[test]
    fn creator_escaping_reserves_markers_and_displays_invisible_bytes() {
        use landlock_observability::event::{CapturedCommand, CapturedPath};

        let command = CapturedCommand::new("\u{301}?".as_bytes().to_vec(), false).unwrap();
        assert_eq!(escape_creator(&command), r"\u{301}\u{3f}");
        for (bytes, expected) in [
            (b"".as_slice(), "(empty)"),
            (b"(empty)", r"\u{28}empty)"),
            (b"(empty) ", r"\u{28}empty)\u{20}"),
            ("(empty)\u{34f}".as_bytes(), "\\u{28}empty)\u{34f}"),
            ("(em\u{34f}pty)".as_bytes(), "\\u{28}em\u{34f}pty)"),
            (b"  ", r"\u{20}\u{20}"),
        ] {
            let command = CapturedCommand::new(bytes.to_vec(), false).unwrap();
            assert_eq!(escape_creator(&command), expected);
        }
        let mut terminal =
            ratatui::Terminal::new(ratatui::backend::TestBackend::new(24, 3)).unwrap();
        let empty = escape_creator(&CapturedCommand::new(Vec::new(), false).unwrap());
        let padded = escape_creator(&CapturedCommand::new(b"(empty) ".to_vec(), false).unwrap());
        let lookalike = escape_creator(
            &CapturedCommand::new("(empty)\u{34f}".as_bytes().to_vec(), false).unwrap(),
        );
        terminal
            .draw(|frame| {
                frame.render_widget(
                    ratatui::widgets::Paragraph::new(vec![
                        empty.into(),
                        padded.into(),
                        lookalike.into(),
                    ]),
                    frame.area(),
                );
            })
            .unwrap();
        let row = |y| {
            (0..24)
                .map(|x| terminal.backend().buffer().cell((x, y)).unwrap().symbol())
                .collect::<String>()
        };
        assert_eq!(row(0).trim_end(), "(empty)");
        assert_eq!(row(1).trim_end(), r"\u{28}empty)\u{20}");
        assert_eq!(row(2).trim_end(), "\\u{28}empty)\u{34f}");
        let literal = CapturedPath::new("/…".as_bytes().to_vec(), false).unwrap();
        assert_eq!(escape_creator(&literal), r"/\u{2026}");
        let omitted = CapturedPath::new(vec![b'x'; 256], true).unwrap();
        assert!(escape_creator(&omitted).ends_with('…'));
    }

    #[test]
    fn prepend_character_cannot_split_a_following_escape() {
        let path =
            landlock_observability::event::CapturedPath::new(b"\xe0\xb5\x8e\xff".to_vec(), false)
                .unwrap();
        let escaped = escape(&path);
        assert_eq!(escaped, "\u{0d4e}\\xff");
        assert_eq!(wrap_escaped(&escaped, 3, 4, 1), ["…"]);
    }

    #[test]
    fn access_rights_support_prefixed_denials_and_unprefixed_fields() {
        let fs_access = FilesystemAccess::from_bits((1 << 2) | 0x8000_0000_0000_0000);
        let net_access = NetworkAccess::from_bits((1 << 1) | 0x8000_0000_0000_0000);
        let scoped = ScopeAccess::from_bits((1 << 1) | 0x8000_0000_0000_0000);

        assert_eq!(
            filesystem_rights(fs_access),
            "read_file, 0x8000000000000000"
        );
        assert_eq!(
            network_rights(net_access),
            "connect_tcp, 0x8000000000000000"
        );
        assert_eq!(scope_rights(scoped), "signal, 0x8000000000000000");
        assert_eq!(filesystem(fs_access), "FS: read_file, 0x8000000000000000");
        assert_eq!(network(net_access), "Net: connect_tcp, 0x8000000000000000");
        assert_eq!(scope(scoped), "Scope: signal, 0x8000000000000000");
        assert_eq!(
            filesystem_blocker(FilesystemBlockers::classify(
                BlockerType::FS_CHANGE_TOPOLOGY,
                FilesystemAccess::from_bits(0),
            )),
            "FS: change_topology"
        );
        assert_eq!(
            filesystem_blocker(FilesystemBlockers::classify(
                BlockerType::FS_CHANGE_TOPOLOGY,
                FilesystemAccess::from_bits(4),
            )),
            "FS: change_topology, access=0x4"
        );
        assert_eq!(
            filesystem_blocker(FilesystemBlockers::classify(
                BlockerType::from_raw(0xfeed),
                fs_access,
            )),
            "FS: request_type=0xfeed, access=0x8000000000000004"
        );
        assert_eq!(
            network_blocker(BlockerType::from_raw(0xbeef), net_access),
            "Net: request_type=0xbeef, access=0x8000000000000002"
        );
    }

    #[test]
    fn escaping_blocks_terminal_control_and_marks_omission() {
        let value = landlock_observability::event::CapturedCommand::new(
            b"a b,\\\n\x1b\xff".to_vec(),
            false,
        )
        .unwrap();
        assert_eq!(escape(&value), "a b,\\\\\\u{a}\\u{1b}\\xff");

        let omitted =
            landlock_observability::event::CapturedPath::new(vec![b'p'; 256], true).unwrap();
        assert!(escape(&omitted).ends_with('…'));
    }

    #[test]
    fn captured_ellipsis_escape_stays_whole_in_narrow_rendered_rows() {
        use landlock_observability::event::{CapturedAbstractUnixSocketName, CapturedPath};
        use ratatui::{backend::TestBackend, widgets::Paragraph, Terminal};

        let path = CapturedPath::new(b"prefix/\xe2\x80\xa6".to_vec(), false).unwrap();
        let path = escape(&path);
        assert_eq!(wrap(&path, 7, 7), ["prefix/", "…"]);
        let name = CapturedAbstractUnixSocketName::new("…".as_bytes().to_vec(), false).unwrap();
        assert_eq!(wrap(&escape(&name), 8, 8), ["@", r"\u{2026}"]);
        assert!(!wrapping::contains_escape(r"\\u{2026}", r"\u{2026}"));
        for (columns, expected) in [(0, ""), (7, "…"), (8, r"\u{2026}"), (9, r"\u{2026}")] {
            assert_eq!(wrap(r"\u{2026}", columns, columns), [expected]);
        }
        // Prepend can join the backslash in the next escape into a grapheme.
        assert_eq!(wrap("\u{0d4e}\\u{2026}", 7, 7), ["…"]);
        assert_eq!(wrap("\u{0d4e}\\u{2026}", 8, 8), ["\u{0d4e}\\u{2026}"]);

        let detail =
            escape(&CapturedPath::new("/abcdefghij…/café".as_bytes().to_vec(), false).unwrap());
        let indent = continuation_indent(&detail, 19, 12);
        assert_eq!(indent, 11);
        assert_eq!(
            wrap(&detail, 11, 19 - indent),
            ["/abcdefghij", r"\u{2026}", "/café"]
        );
        assert_eq!(continuation_indent("ordinary Unicode: café", 19, 12), 12);

        let rows = wrap(&path, 8, 8);
        let mut terminal = Terminal::new(TestBackend::new(8, 2)).unwrap();
        terminal
            .draw(|frame| {
                frame.render_widget(
                    Paragraph::new(
                        rows.into_iter()
                            .map(ratatui::text::Line::from)
                            .collect::<Vec<_>>(),
                    ),
                    frame.area(),
                )
            })
            .unwrap();
        let row = |y| {
            (0..8)
                .map(|x| terminal.backend().buffer().cell((x, y)).unwrap().symbol())
                .collect::<String>()
        };
        assert_eq!(row(0).trim_end(), "prefix/");
        assert_eq!(row(1), r"\u{2026}");
    }

    fn render_rows(width: u16, rows: Vec<String>) -> Vec<Vec<String>> {
        use ratatui::backend::TestBackend;
        use ratatui::text::Line;
        use ratatui::widgets::Paragraph;
        use ratatui::Terminal;

        let height = u16::try_from(rows.len()).unwrap();
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        let lines = rows.into_iter().map(Line::from).collect::<Vec<_>>();
        terminal
            .draw(|frame| frame.render_widget(Paragraph::new(lines), frame.area()))
            .unwrap();
        let buffer = terminal.backend().buffer();
        (0..height)
            .map(|y| {
                (0..width)
                    .map(|x| buffer.cell((x, y)).unwrap().symbol().to_owned())
                    .collect()
            })
            .collect()
    }

    #[test]
    fn wrapping_keeps_multicodepoint_emoji_in_one_cell_symbol() {
        for emoji in ["👍🏽", "❤️", "🇫🇷"] {
            let value = format!("{emoji}X");
            let captured = CapturedPath::new(value.into_bytes(), false).unwrap();
            let escaped = escape(&captured);
            let expected = vec![vec![emoji, " "], vec!["X", " "]];
            assert_eq!(render_rows(2, wrap_list(&escaped, 2, 2)), expected);
            assert_eq!(render_rows(2, wrap_escaped(&escaped, 2, 2, 2)), expected);
        }
    }

    #[test]
    fn last_escaped_row_uses_the_rendered_width() {
        let captured = CapturedPath::new("لا…".as_bytes().to_vec(), false).unwrap();
        let escaped = escape(&captured);
        assert_eq!(
            render_rows(9, wrap_escaped(&escaped, 9, 9, 1)),
            [["ل", "ا", "…", " ", " ", " ", " ", " ", " "],]
        );
        assert_eq!(
            render_rows(10, wrap_escaped(&escaped, 10, 10, 1)),
            [["ل", "ا", "\\", "u", "{", "2", "0", "2", "6", "}"],]
        );
    }

    #[test]
    fn wrapping_prefers_semantic_boundaries_and_is_utf8_safe() {
        assert_eq!(
            wrap("read_file, write_file", 12, 10),
            ["read_file, ", "write_file"]
        );
        assert_eq!(wrap("/long/path/name", 10, 8), ["/long/", "path/", "name"]);
        assert_eq!(wrap("éééé", 2, 2), ["éé", "éé"]);
        assert_eq!(wrap("界界", 2, 2), ["界", "界"]);
        assert_eq!(wrap("界x", 1, 1), ["…", "x"]);
        assert_eq!(wrap("🔕x", 2, 2), ["🔕", "x"]);
        assert_eq!(wrap("🔔x", 2, 2), ["🔔", "x"]);
        assert_eq!(wrap("abcdef", 3, 2), ["abc", "de", "f"]);
    }
}
