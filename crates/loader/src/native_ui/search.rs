//! Local search over display metadata. A plugin and its visible settings are one result.

use std::cmp::Reverse;

use unicode_normalization::{UnicodeNormalization, char::is_combining_mark};

use super::{Row, ToggleKind, unescape_markdown};

fn fold(text: &str) -> String {
    text.nfd()
        .filter(|c| !is_combining_mark(*c))
        .flat_map(char::to_lowercase)
        .collect()
}

pub(super) fn compact(text: &str) -> String {
    fold(text)
        .chars()
        .filter(|c| !c.is_whitespace() && !matches!(c, '-' | '_'))
        .collect()
}

// Only one insertion, deletion, substitution or adjacent transposition.
// Walk the common prefix once, then compare the remaining suffixes.
fn near(a: &str, b: &str) -> bool {
    let (mut left, mut right) = (a.chars(), b.chars());
    loop {
        match (left.next(), right.next()) {
            (Some(x), Some(y)) if x == y => continue,
            (Some(x), Some(y)) => {
                return left.as_str() == right.as_str()
                    || left.as_str().strip_prefix(y) == Some(right.as_str())
                    || right.as_str().strip_prefix(x) == Some(left.as_str())
                    || (left.next() == Some(y)
                        && right.next() == Some(x)
                        && left.as_str() == right.as_str());
            }
            _ => return left.as_str().is_empty() && right.as_str().is_empty(),
        }
    }
}

pub(super) struct Search {
    terms: Vec<String>,
    whole: String,
}

impl Search {
    pub(super) fn new(query: &str) -> Self {
        let terms: Vec<_> = query
            .split_whitespace()
            .map(compact)
            .filter(|s| !s.is_empty())
            .collect();
        Self {
            whole: terms.concat(),
            terms,
        }
    }

    fn score(&self, group: &[Row]) -> Option<usize> {
        let (main, settings) = group.split_first()?;
        let name = compact(main.label);
        if name == self.whole {
            return Some(usize::MAX);
        }
        let mut metadata = vec![fold(main.label)];
        if matches!(main.target.kind, ToggleKind::Plugin | ToggleKind::Theme) {
            metadata.push(fold(main.target.id));
        } else if let Some(id) = main.target.id.strip_prefix("catalog-install:") {
            metadata.push(fold(id));
        }
        metadata.extend(main.author.into_iter().map(fold));
        metadata.extend(main.tags.iter().map(|tag| fold(tag)));
        // A setting's description can include its current user-supplied value.
        metadata.extend(settings.iter().map(|row| fold(row.label)));
        let fields: Vec<_> = metadata.iter().map(|field| compact(field)).collect();
        let description = compact(&unescape_markdown(main.description));
        let mut total = 0;
        for term in &self.terms {
            total += if name.starts_with(term) {
                12
            } else if name.contains(term) {
                10
            } else if fields.iter().any(|s| s.contains(term)) {
                6
            } else if description.contains(term) {
                3
            } else if term.chars().count() >= 5
                && (fields.iter().any(|s| near(s, term))
                    || metadata
                        .iter()
                        .flat_map(|s| s.split(|c: char| !c.is_alphanumeric()))
                        .any(|word| near(word, term)))
            {
                1
            } else {
                return None;
            };
        }
        Some(total)
    }

    pub(super) fn ranked<'a, T>(
        &self,
        items: impl IntoIterator<Item = T>,
        rows: impl Fn(&T) -> &'a [Row],
    ) -> Vec<T> {
        if self.terms.is_empty() {
            return items.into_iter().collect();
        }
        let mut ranked: Vec<_> = items
            .into_iter()
            .filter_map(|item| self.score(rows(&item)).map(|score| (Reverse(score), item)))
            .collect();
        // Preserve the existing order for equal scores.
        ranked.sort_by_key(|(score, _)| *score);
        ranked.into_iter().map(|(_, item)| item).collect()
    }
}
