//! A line diff of two texts, grouped into hunks with context.
//!
//! Myers' shortest-edit-script search, bounded: the search stops once the
//! edit distance passes `max_edits`, and then answers the hunks of the
//! furthest point it reached (a diff of the leading part of both texts) with
//! `truncated` set. The work and the memory the search needs grow with the
//! square of the edit distance, so the bound the caller passes is the bound on
//! both. A caller also bounds the hunks it keeps. Both numbers come from the
//! caller's signed service item, never from this module.
//!
//! A line is compared with its line terminator, so a text that differs from
//! another only in its final newline differs by that line.

/// What one line of a hunk is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Context,
    Add,
    Remove,
}

/// One line of a hunk, without its terminator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffLine {
    pub op: Op,
    pub text: String,
}

/// A run of changed lines with its context. Starts are 1-based; a hunk that
/// holds no line of a side starts that side at the line before it (0 at the
/// top), as unified diffs write it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hunk {
    pub from_start: usize,
    pub from_lines: usize,
    pub to_start: usize,
    pub to_lines: usize,
    pub lines: Vec<DiffLine>,
}

/// The hunks of a diff, and whether a bound cut it short.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diff {
    pub hunks: Vec<Hunk>,
    pub truncated: bool,
}

/// The lines of `text`, each with its terminator.
pub fn split_lines(text: &str) -> Vec<&str> {
    text.split_inclusive('\n').collect()
}

fn trim_terminator(line: &str) -> &str {
    line.strip_suffix('\n').unwrap_or(line)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Edit {
    Equal(usize, usize),
    Remove(usize),
    Insert(usize),
}

/// The edit script from `a` to `b`, over the leading parts both texts reach
/// within `max_edits` edits. `true` when the search was cut short.
fn script(a: &[&str], b: &[&str], max_edits: usize) -> (Vec<Edit>, bool) {
    let (n, m) = (a.len() as isize, b.len() as isize);
    let max = (n + m) as usize;
    let bound = max.min(max_edits);
    let offset = bound as isize + 1;
    let width = 2 * bound + 3;
    let mut v = vec![0isize; width];
    let mut trace: Vec<Vec<isize>> = Vec::new();
    let mut finished_at: Option<usize> = None;
    let mut best = (0isize, 0isize);
    'search: for d in 0..=bound as isize {
        trace.push(v.clone());
        let mut k = -d;
        while k <= d {
            let idx = (k + offset) as usize;
            let mut x = if k == -d || (k != d && v[idx - 1] < v[idx + 1]) {
                v[idx + 1]
            } else {
                v[idx - 1] + 1
            };
            let mut y = x - k;
            while x < n && y < m && a[x as usize] == b[y as usize] {
                x += 1;
                y += 1;
            }
            v[idx] = x;
            if x + y > best.0 + best.1 {
                best = (x, y);
            }
            if x >= n && y >= m {
                finished_at = Some(d as usize);
                break 'search;
            }
            k += 2;
        }
    }
    let (mut x, mut y, last_d, truncated) = match finished_at {
        Some(d) => (n, m, d as isize, false),
        None => (best.0, best.1, bound as isize, true),
    };
    // Walk back through the saved frontiers to the origin.
    let mut edits = Vec::new();
    let mut d = last_d;
    while d > 0 {
        let frontier = &trace[d as usize];
        let k = x - y;
        let idx = (k + offset) as usize;
        let prev_k = if k == -d || (k != d && frontier[idx - 1] < frontier[idx + 1]) {
            k + 1
        } else {
            k - 1
        };
        let prev_x = frontier[(prev_k + offset) as usize];
        let prev_y = prev_x - prev_k;
        while x > prev_x && y > prev_y {
            x -= 1;
            y -= 1;
            edits.push(Edit::Equal(x as usize, y as usize));
        }
        if x == prev_x {
            y -= 1;
            edits.push(Edit::Insert(y as usize));
        } else {
            x -= 1;
            edits.push(Edit::Remove(x as usize));
        }
        d -= 1;
    }
    while x > 0 && y > 0 {
        x -= 1;
        y -= 1;
        edits.push(Edit::Equal(x as usize, y as usize));
    }
    edits.reverse();
    (edits, truncated)
}

/// Diff `a` against `b` (lines with their terminators), `context` unchanged
/// lines around each change, searching at most `max_edits` edits and keeping
/// at most `max_hunks` hunks.
pub fn diff(a: &[&str], b: &[&str], context: usize, max_edits: usize, max_hunks: usize) -> Diff {
    let (edits, cut_short) = script(a, b, max_edits);
    let changes: Vec<usize> = edits
        .iter()
        .enumerate()
        .filter(|(_, e)| !matches!(e, Edit::Equal(..)))
        .map(|(i, _)| i)
        .collect();
    // Changes closer together than two contexts share one hunk.
    let mut groups: Vec<(usize, usize)> = Vec::new();
    for &i in &changes {
        match groups.last_mut() {
            Some((_, end)) if i - *end <= 2 * context + 1 => *end = i,
            _ => groups.push((i, i)),
        }
    }
    let mut hunks = Vec::new();
    let mut truncated = cut_short;
    for (first, last) in groups {
        if hunks.len() >= max_hunks {
            truncated = true;
            break;
        }
        let start = first.saturating_sub(context);
        let end = (last + context + 1).min(edits.len());
        let mut lines = Vec::new();
        let (mut from_lines, mut to_lines) = (0, 0);
        let (mut from_first, mut to_first) = (None, None);
        for edit in &edits[start..end] {
            match *edit {
                Edit::Equal(i, j) => {
                    from_first.get_or_insert(i);
                    to_first.get_or_insert(j);
                    from_lines += 1;
                    to_lines += 1;
                    lines.push(DiffLine {
                        op: Op::Context,
                        text: trim_terminator(a[i]).to_owned(),
                    });
                }
                Edit::Remove(i) => {
                    from_first.get_or_insert(i);
                    from_lines += 1;
                    lines.push(DiffLine {
                        op: Op::Remove,
                        text: trim_terminator(a[i]).to_owned(),
                    });
                }
                Edit::Insert(j) => {
                    to_first.get_or_insert(j);
                    to_lines += 1;
                    lines.push(DiffLine {
                        op: Op::Add,
                        text: trim_terminator(b[j]).to_owned(),
                    });
                }
            }
        }
        // Where a side holds no line of the hunk, it sits after the last line
        // of that side before the hunk.
        let before_from = edits[..start]
            .iter()
            .filter(|e| matches!(e, Edit::Equal(..) | Edit::Remove(_)))
            .count();
        let before_to = edits[..start]
            .iter()
            .filter(|e| matches!(e, Edit::Equal(..) | Edit::Insert(_)))
            .count();
        hunks.push(Hunk {
            from_start: if from_lines == 0 {
                before_from
            } else {
                from_first.unwrap_or(0) + 1
            },
            from_lines,
            to_start: if to_lines == 0 {
                before_to
            } else {
                to_first.unwrap_or(0) + 1
            },
            to_lines,
            lines,
        });
    }
    Diff { hunks, truncated }
}

#[cfg(test)]
#[path = "line_diff_tests.rs"]
mod tests;
