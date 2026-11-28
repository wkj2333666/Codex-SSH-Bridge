use std::collections::BTreeMap;
use std::ops::Range;

use crate::error::BridgeResult;

use super::patch::{MAX_PATCH_HUNKS, invalid_patch, patch_too_large, write_conflict};

#[derive(Debug)]
pub(crate) enum FileEdit {
    Write { content: String, overwrite: bool },
    Replace(Vec<Replacement>),
}

#[derive(Debug)]
pub(crate) struct Replacement {
    pub start_line: usize,
    pub end_line: usize,
    pub target: String,
    pub replacement: String,
    pub allow_multiple: bool,
}

impl FileEdit {
    pub(super) fn payload_bytes(&self) -> usize {
        match self {
            Self::Write { content, .. } => content.len(),
            Self::Replace(chunks) => chunks.iter().fold(0usize, |total, chunk| {
                total
                    .saturating_add(chunk.target.len())
                    .saturating_add(chunk.replacement.len())
            }),
        }
    }

    pub(super) fn apply(&self, base: Option<&[u8]>, limit: usize) -> BridgeResult<Vec<u8>> {
        match self {
            Self::Write { content, overwrite } => {
                if base.is_some() && !overwrite {
                    return Err(write_conflict("TargetFile already exists"));
                }
                if content.len() > limit {
                    return Err(patch_too_large("written file exceeds the output limit"));
                }
                Ok(content.as_bytes().to_vec())
            }
            Self::Replace(chunks) => {
                let base = base.ok_or_else(|| write_conflict("TargetFile does not exist"))?;
                if base.contains(&0) {
                    return Err(invalid_patch("TargetFile contains NUL"));
                }
                let base = std::str::from_utf8(base)
                    .map_err(|_| invalid_patch("TargetFile is not UTF-8"))?;
                apply_replacements(base, chunks, limit)
            }
        }
    }
}

fn apply_replacements(base: &str, chunks: &[Replacement], limit: usize) -> BridgeResult<Vec<u8>> {
    let mut boundaries = BTreeMap::new();
    for chunk in chunks {
        if chunk.start_line == 0 || chunk.end_line < chunk.start_line || chunk.target.is_empty() {
            return Err(invalid_patch("invalid line range or empty TargetContent"));
        }
        boundaries.insert(chunk.start_line - 1, None);
        boundaries.insert(chunk.end_line, None);
    }
    let mut lines = base.split_inclusive('\n');
    let mut line = 0;
    let mut offset = 0;
    for (&boundary, position) in &mut boundaries {
        while line < boundary {
            offset += lines
                .next()
                .ok_or_else(|| write_conflict("edit range is outside TargetFile"))?
                .len();
            line += 1;
        }
        *position = Some(offset);
    }

    let mut matches: Vec<(Range<usize>, &str)> = Vec::new();
    for chunk in chunks {
        let start = boundaries[&(chunk.start_line - 1)].expect("resolved start line");
        let end = boundaries[&chunk.end_line].expect("resolved end line");
        let mut found = base[start..end].match_indices(&chunk.target);
        let first = found
            .next()
            .ok_or_else(|| write_conflict("TargetContent was not found in the specified lines"))?;
        for (index, matched) in std::iter::once(first).chain(found) {
            if !chunk.allow_multiple && index != first.0 {
                return Err(write_conflict(
                    "TargetContent matches more than once in the specified lines",
                ));
            }
            if matches.len() == MAX_PATCH_HUNKS {
                return Err(patch_too_large("too many matching replacements"));
            }
            let offset = start + index;
            matches.push((offset..offset + matched.len(), &chunk.replacement));
        }
    }
    matches.sort_unstable_by_key(|(range, _)| range.start);
    let mut end = 0;
    let mut removed_len = 0usize;
    let mut inserted_len = 0usize;
    for (range, replacement) in &matches {
        if range.start < end {
            return Err(write_conflict("replacement chunks overlap"));
        }
        end = range.end;
        removed_len += range.len();
        inserted_len = inserted_len.saturating_add(replacement.len());
    }
    let output_len = (base.len() - removed_len).saturating_add(inserted_len);
    if output_len > limit {
        return Err(patch_too_large("edited file exceeds the output limit"));
    }
    let mut output = Vec::with_capacity(output_len);
    let mut end = 0;
    for (range, replacement) in matches {
        output.extend_from_slice(&base.as_bytes()[end..range.start]);
        output.extend_from_slice(replacement.as_bytes());
        end = range.end;
    }
    output.extend_from_slice(&base.as_bytes()[end..]);
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunk(line: usize, target: &str, replacement: &str) -> Replacement {
        Replacement {
            start_line: line,
            end_line: line,
            target: target.into(),
            replacement: replacement.into(),
            allow_multiple: false,
        }
    }

    #[test]
    fn replacements_share_original_line_numbers_and_preserve_unedited_bytes() {
        let edits = [chunk(1, "same", "new\nextra"), chunk(3, "same", "last")];
        assert_eq!(
            apply_replacements("same\r\nkeep\r\nsame", &edits, 64).unwrap(),
            b"new\nextra\r\nkeep\r\nlast"
        );
    }

    #[test]
    fn replacement_rejects_wrong_line_ambiguity_overlap_and_output_overflow() {
        assert!(apply_replacements("same\nother", &[chunk(2, "same", "x")], 64).is_err());
        assert!(apply_replacements("same same", &[chunk(1, "same", "x")], 64).is_err());
        assert!(
            apply_replacements("same", &[chunk(1, "same", "x"), chunk(1, "ame", "y")], 64).is_err()
        );
        assert!(apply_replacements("abc", &[chunk(1, "a", "larger")], 3).is_err());
    }
}
