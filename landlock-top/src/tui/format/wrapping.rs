// SPDX-License-Identifier: MIT OR Apache-2.0

use ratatui::style::Style;
use ratatui::text::Span;

// The input is the escaped representation produced by CapturedBytes.
fn escape_boundaries(mut text: &str) -> impl Iterator<Item = usize> + '_ {
    let mut end = 0_usize;
    std::iter::from_fn(move || {
        let size = if text.starts_with("\\\\") {
            2
        } else if text.starts_with("\\x") {
            4
        } else if text.starts_with("\\u{") {
            text.find('}')?.checked_add(1)?
        } else {
            text.chars().next()?.len_utf8()
        };
        text = text.get(size..)?;
        end = end.checked_add(size)?;
        Some(end)
    })
}

pub(super) fn contains_escape(text: &str, escape: &str) -> bool {
    let mut start = 0;
    escape_boundaries(text).any(|end| {
        let found = text.get(start..end) == Some(escape);
        start = end;
        found
    })
}

#[derive(Clone, Copy)]
pub(super) enum Boundaries {
    Graphemes,
    Escapes,
}

#[derive(Clone, Copy)]
struct Unit<'a> {
    text: &'a str,
    width: usize,
}

fn graphemes<'a>(span: &'a Span<'a>) -> impl Iterator<Item = Unit<'a>> + 'a {
    span.styled_graphemes(Style::default())
        .map(|grapheme| Unit {
            text: grapheme.symbol,
            // Paragraph advances by the width of each grapheme. Measuring a
            // whole string can assign a different width to script ligatures.
            width: Span::raw(grapheme.symbol).width(),
        })
}

pub(in crate::tui) fn display_width(text: &str) -> usize {
    graphemes(&Span::raw(text))
        .map(|unit| unit.width)
        .fold(0, usize::saturating_add)
}

fn units<'a>(span: &'a Span<'a>, boundaries: Boundaries) -> impl Iterator<Item = Unit<'a>> + 'a {
    let text = span.content.as_ref();
    let mut escapes = match boundaries {
        Boundaries::Graphemes => None,
        Boundaries::Escapes => Some(escape_boundaries(text).peekable()),
    };
    let (mut start, mut end, mut width) = (0_usize, 0_usize, 0_usize);
    graphemes(span).filter_map(move |grapheme| {
        let Some(escapes) = &mut escapes else {
            return Some(grapheme);
        };
        // A grapheme can cross either end of an escape. Allow splits only
        // at byte offsets that are both escape and grapheme boundaries.
        end = end.checked_add(grapheme.text.len())?;
        width = width.saturating_add(grapheme.width);
        while escapes.peek().is_some_and(|offset| *offset < end) {
            escapes.next();
        }
        if escapes.peek() != Some(&end) {
            return None;
        }
        let text = text.get(start..end)?;
        start = end;
        Some(Unit {
            text,
            width: std::mem::take(&mut width),
        })
    })
}

pub(super) fn widest_escape_unit(text: &str) -> usize {
    units(&Span::raw(text), Boundaries::Escapes)
        .map(|unit| unit.width)
        .max()
        .unwrap_or(0)
}

fn fitting_units(units: &[Unit<'_>], mut room: usize) -> usize {
    units
        .iter()
        .take_while(|unit| {
            if let Some(left) = room.checked_sub(unit.width) {
                room = left;
                true
            } else {
                false
            }
        })
        .count()
}

fn separator_break(units: &[Unit<'_>]) -> usize {
    units
        .windows(2)
        .rposition(|pair| matches!(pair, [comma, space] if comma.text == "," && space.text == " "))
        .map(|index| index.saturating_add(2))
        .or_else(|| {
            units
                .iter()
                .rposition(|unit| unit.text == "/")
                .map(|index| index.saturating_add(1))
        })
        .or_else(|| {
            units
                .iter()
                .rposition(|unit| unit.text == " ")
                .map(|index| index.saturating_add(1))
        })
        .unwrap_or(units.len())
}

pub(super) fn wrap(
    text: &str,
    first_width: usize,
    continuation_width: usize,
    rows: usize,
    boundaries: Boundaries,
    preserve_suffix: bool,
) -> Vec<String> {
    if rows == 0 {
        return Vec::new();
    }
    let span = Span::raw(text);
    // Most rows fit as-is. Avoid collecting units unless there is a break
    // to choose, but use the same cell widths for this fast path.
    if graphemes(&span)
        .try_fold(first_width, |room, unit| room.checked_sub(unit.width))
        .is_some()
    {
        return vec![text.to_owned()];
    }
    let units = units(&span, boundaries).collect::<Vec<_>>();
    let mut remaining = units.as_slice();
    let mut output = Vec::new();
    for row in 0..rows {
        let width = if row == 0 {
            first_width
        } else {
            continuation_width
        };
        let fit = fitting_units(remaining, width);
        if fit == remaining.len() {
            output.push(remaining.iter().map(|unit| unit.text).collect());
            break;
        }
        if row.saturating_add(1) == rows {
            let mut last = String::new();
            if let Some(room) = width.checked_sub(1) {
                if let Some(prefix) = remaining.get(..fitting_units(remaining, room)) {
                    last.extend(prefix.iter().map(|unit| unit.text));
                }
                last.push('…');
            }
            output.push(last);
            break;
        }
        if fit == 0 && (row != 0 || width >= continuation_width) {
            output.push(if width == 0 {
                String::new()
            } else {
                "…".to_owned()
            });
            // Lists can carry independent fields after the unfit unit.
            if !preserve_suffix || width == 0 {
                break;
            }
            let Some((_, rest)) = remaining.split_first() else {
                break;
            };
            if rest.is_empty() {
                break;
            }
            remaining = rest;
        } else {
            let count = match boundaries {
                Boundaries::Graphemes => remaining.get(..fit).map_or(fit, separator_break),
                // Breaking early can strand an escape that fits only on
                // the wider first row.
                Boundaries::Escapes => fit,
            };
            let Some((prefix, rest)) = remaining.split_at_checked(count) else {
                break;
            };
            output.push(prefix.iter().map(|unit| unit.text).collect());
            remaining = rest;
        }
    }
    output
}
