use crate::error::BridgeResult;

use super::patch::{MAX_PATCH_HUNKS, invalid_patch, patch_too_large, write_conflict};

#[derive(Debug)]
pub(crate) struct ClaudeFileEdit {
    pub old_string: String,
    pub new_string: String,
    pub replace_all: bool,
}

impl ClaudeFileEdit {
    pub(super) fn payload_bytes(&self) -> usize {
        self.old_string.len().saturating_add(self.new_string.len())
    }

    pub(super) fn apply(&self, base: Option<&[u8]>, limit: usize) -> BridgeResult<Vec<u8>> {
        let base = base.ok_or_else(|| write_conflict("target file does not exist"))?;
        if base.contains(&0) {
            return Err(invalid_patch("target file contains NUL"));
        }
        let base =
            std::str::from_utf8(base).map_err(|_| invalid_patch("target file is not UTF-8"))?;
        if self.old_string.is_empty() {
            return Err(invalid_patch("old_string must not be empty"));
        }
        if self.old_string == self.new_string {
            return Err(invalid_patch("new_string must differ from old_string"));
        }
        if self.old_string.contains('\0') || self.new_string.contains('\0') {
            return Err(invalid_patch(
                "replacement content must not contain NUL bytes",
            ));
        }

        let matches = base.match_indices(&self.old_string);
        let max_matches = if self.replace_all { MAX_PATCH_HUNKS } else { 1 };
        let count = matches.clone().take(max_matches + 1).count();
        if count == 0 {
            return Err(write_conflict("old_string was not found in target file"));
        }
        if count > max_matches {
            return Err(if self.replace_all {
                patch_too_large("too many matching replacements")
            } else {
                write_conflict("old_string matches multiple times in target file")
            });
        }

        let unchanged_len = base.len() - count * self.old_string.len();
        let output_len = self
            .new_string
            .len()
            .checked_mul(count)
            .and_then(|inserted_len| unchanged_len.checked_add(inserted_len))
            .filter(|&output_len| output_len <= limit)
            .ok_or_else(|| patch_too_large("edited file exceeds the output limit"))?;

        let base = base.as_bytes();
        let mut output = Vec::with_capacity(output_len);
        let mut end = 0;
        for (start, matched) in matches {
            output.extend_from_slice(&base[end..start]);
            output.extend_from_slice(self.new_string.as_bytes());
            end = start + matched.len();
        }
        output.extend_from_slice(&base[end..]);
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorCode;

    fn edit(old_string: &str, new_string: &str, replace_all: bool) -> ClaudeFileEdit {
        ClaudeFileEdit {
            old_string: old_string.into(),
            new_string: new_string.into(),
            replace_all,
        }
    }

    fn assert_error(result: BridgeResult<Vec<u8>>, code: ErrorCode, message: &str) {
        let error = result.unwrap_err();
        assert_eq!(error.code, code);
        assert_eq!(error.message, message);
    }

    #[test]
    fn replaces_one_literal_match_and_counts_payload_bytes() {
        let edit = edit("café.*", "茶", false);
        let base = "λ café.* caféxx";
        let expected = "λ 茶 caféxx";
        assert_eq!(edit.payload_bytes(), 10);
        assert_eq!(
            edit.apply(Some(base.as_bytes()), expected.len()).unwrap(),
            expected.as_bytes()
        );
    }

    #[test]
    fn replaces_all_non_overlapping_matches_in_the_original_file() {
        let edit = edit("aa", "aaa", true);
        assert_eq!(edit.apply(Some(b"aaaaa"), 7).unwrap(), b"aaaaaaa");
    }

    #[test]
    fn preserves_crlf_and_untouched_bytes() {
        let edit = edit("old\r\nline", "new\r\nline", false);
        assert_eq!(
            edit.apply(Some(b"  keep\nold\r\nline\r\n tail \t"), 64)
                .unwrap(),
            b"  keep\nnew\r\nline\r\n tail \t"
        );
    }

    #[test]
    fn empty_new_string_deletes_the_match() {
        let edit = edit("delete", "", false);
        assert_eq!(edit.apply(Some(b"[delete]"), 2).unwrap(), b"[]");
        assert!(edit.apply(Some(b"delete"), 0).unwrap().is_empty());
    }

    #[test]
    fn rejects_missing_and_invalid_base() {
        let edit = edit("old", "new", false);
        assert_error(
            edit.apply(None, 64),
            ErrorCode::WriteConflict,
            "target file does not exist",
        );
        assert_error(
            edit.apply(Some(b"old\0\xff"), 64),
            ErrorCode::InvalidArgument,
            "target file contains NUL",
        );
        assert_error(
            edit.apply(Some(b"old\xff"), 64),
            ErrorCode::InvalidArgument,
            "target file is not UTF-8",
        );
    }

    #[test]
    fn rejects_empty_identical_and_nul_replacements() {
        let base = b"old";
        assert_error(
            edit("", "", false).apply(Some(base), 64),
            ErrorCode::InvalidArgument,
            "old_string must not be empty",
        );
        assert_error(
            edit("old", "old", false).apply(Some(base), 64),
            ErrorCode::InvalidArgument,
            "new_string must differ from old_string",
        );
        for (old_string, new_string) in [("old\0", "new"), ("old", "new\0")] {
            assert_error(
                edit(old_string, new_string, false).apply(Some(base), 64),
                ErrorCode::InvalidArgument,
                "replacement content must not contain NUL bytes",
            );
        }
    }

    #[test]
    fn rejects_missing_and_ambiguous_literal_matches() {
        for replace_all in [false, true] {
            assert_error(
                edit(" old\n", "new", replace_all).apply(Some(b"old\n old\r\n Old\n"), 64),
                ErrorCode::WriteConflict,
                "old_string was not found in target file",
            );
        }
        assert_error(
            edit("old", "new", false).apply(Some(b"old old"), 64),
            ErrorCode::WriteConflict,
            "old_string matches multiple times in target file",
        );
    }

    #[test]
    fn enforces_match_count_limit() {
        let edit = edit("x", "y", true);
        let mut base = vec![b'x'; MAX_PATCH_HUNKS];
        assert_eq!(
            edit.apply(Some(&base), base.len()).unwrap(),
            vec![b'y'; MAX_PATCH_HUNKS]
        );
        base.push(b'x');
        assert_error(
            edit.apply(Some(&base), base.len()),
            ErrorCode::RequestTooLarge,
            "too many matching replacements",
        );
    }

    #[test]
    fn enforces_output_byte_limit_across_all_matches() {
        let edit = edit("x", "é", true);
        assert_eq!(edit.apply(Some(b"x-x"), 5).unwrap(), "é-é".as_bytes());
        assert_error(
            edit.apply(Some(b"x-x"), 4),
            ErrorCode::RequestTooLarge,
            "edited file exceeds the output limit",
        );
    }
}
