#![allow(
    clippy::result_large_err,
    reason = "the crate's public BridgeResult intentionally stores BridgeError inline"
)]

use std::collections::HashSet;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::error::{BridgeError, BridgeResult};
use crate::output::{InternalSpoolOwner, StreamKind};
use crate::ssh::{FixedOperationKind, FixedRunRequest, RootedPathInputs};

use super::protocol::{SpoolCursor, context, parse_u64, protocol_error, read_small_stream};
use super::{RemoteBridge, RemoteContext, attach_fixed_result_context};

const MAX_SKILLS: usize = 512;
const DEFAULT_MAX_SKILLS: usize = 128;
const MAX_SKILL_BYTES: usize = 8192;

const SCAN_SCRIPT: &str = r#"
LC_ALL=C
export LC_ALL
cwd=$1
budget=$2
count=0
if base64 -d </dev/null >/dev/null 2>&1; then decode=-d
elif base64 -D </dev/null >/dev/null 2>&1; then decode=-D
else exit 2
fi

cap_scan() { printf 'CAPPED\000' >&2; exit 0; }
reserve() {
    [ "$1" -le "$budget" ] || cap_scan
    budget=$((budget - $1))
}
warn() {
    reserve "$(( ${#1} + 6 ))"
    printf 'WARN\000%s\000' "$1"
}

scan_root() {
    source=$1
    root=$2
    [ -d "$root" ] || return 0
    for entry in "$root"/* "$root"/.[!.]* "$root"/..?*; do
        [ -e "$entry" ] || [ -L "$entry" ] || continue
        count=$((count + 1))
        [ "$count" -le 512 ] || cap_scan
        if [ -L "$entry" ] && [ ! -e "$entry" ]; then
            warn "broken skill symlink: ${entry##*/}"
            continue
        fi
        skill_md=$entry/SKILL.md
        if [ -e "$skill_md" ] && [ ! -r "$skill_md" ]; then
            warn "unreadable SKILL.md: ${entry##*/}"
            continue
        fi
        [ -f "$skill_md" ] && [ -r "$skill_md" ] || continue
        # Keep the delimiter after pwd so command substitution preserves any
        # trailing newlines in the directory name itself.
        real=$(CDPATH= cd -P -- "$entry" 2>/dev/null && pwd -P && printf '.') ||
            { warn "cannot resolve skill directory: ${entry##*/}"; continue; }
        real=${real%??}
        # Shell variables hold base64 so the bounded snapshot keeps its NULs.
        data=$(
            exec 3>&1
            { head -c 8192 2>/dev/null <"$skill_md" || printf '!' >&3; } |
                { base64 2>/dev/null || printf '!' >&3; } | tr -d '\r\n'
        ) || data='!'
        case "$data" in *'!'*) warn "unreadable SKILL.md: ${entry##*/}"; continue ;; esac
        size=$((${#data} / 4 * 3))
        case "$data" in *==) size=$((size - 2)) ;; *=) size=$((size - 1)) ;; esac
        reserve "$((10 + ${#source} + ${#real} + ${#skill_md} + ${#size} + size))"
        printf 'SKILL\000%s\000%s\000%s\000%s\000' "$source" "$real" "$skill_md" "$size"
        printf '%s' "$data" | base64 "$decode" 2>/dev/null || exit 2
    done
}

if [ -n "$cwd" ]; then
    scan_root project "${cwd%/}/.claude/skills"
    scan_root project "${cwd%/}/.agents/skills"
    scan_root project "${cwd%/}/.codex/skills"
fi
if [ -n "${HOME-}" ]; then
    scan_root user "$HOME/.claude/skills"
    scan_root user "$HOME/.codex/skills"
    scan_root user "$HOME/.gemini/config/skills"
    scan_root user "$HOME/.agents/skills"
    for plugin_root in "$HOME"/.gemini/config/plugins/*/skills; do
        scan_root plugin "$plugin_root"
    done
fi
"#;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteSkillsRequest {
    pub host: String,
    pub cwd: Option<String>,
    pub query: Option<String>,
    pub max_skills: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RemoteSkillEntry {
    pub name: String,
    pub description: String,
    pub path: String,
    pub skill_dir: String,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RemoteSkillsResult {
    pub context: RemoteContext,
    pub host: String,
    pub skills: Vec<RemoteSkillEntry>,
    pub truncated: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

pub(super) async fn list(
    bridge: &RemoteBridge,
    request: RemoteSkillsRequest,
    cancel: CancellationToken,
) -> BridgeResult<RemoteSkillsResult> {
    let config = bridge.runner.config();
    config.require_discovered_alias(&request.host)?;
    let cwd = request.cwd.as_deref();
    if let Some(cwd) = cwd {
        super::validate_path(cwd)?;
        if !cwd.starts_with('/') {
            return Err(super::absolute_path_required());
        }
    }
    let query = request.query.as_deref();
    if query
        .is_some_and(|query| !(1..=256).contains(&query.chars().count()) || query.contains('\0'))
    {
        return Err(BridgeError::invalid_argument(
            "skill query must contain between 1 and 256 characters and exclude NUL",
        ));
    }
    let max_skills = request.max_skills.unwrap_or(DEFAULT_MAX_SKILLS);
    if !(1..=MAX_SKILLS).contains(&max_skills) {
        return Err(BridgeError::invalid_argument(
            "max_skills must be between 1 and 512",
        ));
    }

    bridge.edit_barrier(&request.host, cancel.clone()).await?;
    let limits = config.limits();
    let stdout_limit = limits.max_frame_bytes + 1;
    let owner = InternalSpoolOwner::new();
    let result = bridge
        .execute_readonly_fixed(
            FixedRunRequest {
                kind: FixedOperationKind::ReadOnly,
                host: request.host.clone(),
                script: SCAN_SCRIPT,
                args: vec![cwd.unwrap_or_default().to_owned(), stdout_limit.to_string()],
                stdin: None,
                rooted_paths: RootedPathInputs::default(),
                required_capabilities: &[],
                stdout_limit: stdout_limit as u64,
                stderr_limit: 1024,
                timeout: Duration::from_millis(limits.command_timeout_ms),
                cleanup: owner.registration(),
            },
            cancel,
        )
        .await?;
    let attach = |error| attach_fixed_result_context(error, &request.host, &result);
    let stderr = read_small_stream(&result.output, StreamKind::Stderr, 1024)
        .await
        .map_err(&attach)?;
    let remote_capped = stderr == b"CAPPED\0";
    if !stderr.is_empty() && !remote_capped {
        return Err(attach(protocol_error(
            "skill scan control record is invalid",
        )));
    }
    let stdout = SpoolCursor::new(&result.output, StreamKind::Stdout, stdout_limit)
        .map_err(&attach)?
        .read_to_end(stdout_limit)
        .await
        .map_err(&attach)?;
    let scan = parse_skills(&stdout, query, max_skills, remote_capped).map_err(&attach)?;
    Ok(RemoteSkillsResult {
        context: context(
            request.host.clone(),
            result.capability.physical_root.clone(),
            &result.shell,
            result.helper_mode,
        ),
        host: request.host,
        skills: scan.skills,
        truncated: scan.truncated,
        warnings: scan.warnings,
    })
}

#[derive(Debug)]
struct SkillScan {
    skills: Vec<RemoteSkillEntry>,
    truncated: bool,
    warnings: Vec<String>,
}

fn parse_skills(
    mut bytes: &[u8],
    query: Option<&str>,
    max_skills: usize,
    remote_capped: bool,
) -> BridgeResult<SkillScan> {
    let mut scan = SkillScan {
        skills: Vec::new(),
        truncated: remote_capped,
        warnings: Vec::new(),
    };
    let query = query.map(str::to_lowercase);
    let mut directories = HashSet::new();
    let mut names = HashSet::new();
    let mut records = 0;
    while !bytes.is_empty() {
        records += 1;
        if records > MAX_SKILLS {
            scan.truncated = true;
            break;
        }
        match field(&mut bytes)? {
            b"WARN" => scan
                .warnings
                .push(String::from_utf8_lossy(field(&mut bytes)?).into_owned()),
            b"SKILL" => {
                let source = match field(&mut bytes)? {
                    b"project" => "project",
                    b"user" => "user",
                    b"plugin" => "plugin",
                    _ => return Err(protocol_error("skill scan source is invalid")),
                };
                let raw_dir = field(&mut bytes)?;
                let raw_path = field(&mut bytes)?;
                let size = parse_u64(field(&mut bytes)?)?;
                if size > MAX_SKILL_BYTES as u64 {
                    return Err(protocol_error("skill scan payload is oversized"));
                }
                let (raw, rest) = bytes
                    .split_at_checked(size as usize)
                    .ok_or_else(|| protocol_error("skill scan payload is incomplete"))?;
                bytes = rest;

                let (Ok(skill_dir), Ok(path)) =
                    (std::str::from_utf8(raw_dir), std::str::from_utf8(raw_path))
                else {
                    scan.warnings
                        .push("skill path is not valid UTF-8".to_owned());
                    continue;
                };
                let basename = skill_dir.rsplit('/').next().unwrap_or(skill_dir);
                let (name, description) = skill_metadata(raw, basename);
                if !directories.insert(skill_dir) || !names.insert(name.clone()) {
                    continue;
                }
                if query.as_ref().is_some_and(|query| {
                    !name.to_lowercase().contains(query)
                        && !description.to_lowercase().contains(query)
                }) {
                    continue;
                }
                if scan.skills.len() == max_skills {
                    scan.truncated = true;
                    continue;
                }
                scan.skills.push(RemoteSkillEntry {
                    name,
                    description,
                    path: path.to_owned(),
                    skill_dir: skill_dir.to_owned(),
                    source: source.to_owned(),
                });
            }
            _ => return Err(protocol_error("skill scan record type is invalid")),
        }
    }
    Ok(scan)
}

fn field<'a>(bytes: &mut &'a [u8]) -> BridgeResult<&'a [u8]> {
    let end = memchr::memchr(0, bytes)
        .ok_or_else(|| protocol_error("skill scan field is not NUL terminated"))?;
    let (value, rest) = bytes.split_at(end);
    *bytes = &rest[1..];
    Ok(value)
}

#[derive(Default, Deserialize)]
struct Frontmatter {
    name: Option<String>,
    description: Option<String>,
}

fn skill_metadata(bytes: &[u8], basename: &str) -> (String, String) {
    let text = String::from_utf8_lossy(bytes);
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let mut lines = text.lines();
    let mut metadata = Frontmatter::default();
    if lines.next().is_some_and(|line| line.trim_end() == "---") {
        let mut yaml = String::new();
        for line in lines {
            if matches!(line.trim_end(), "---" | "...") {
                metadata = serde_yaml::from_str::<Frontmatter>(&yaml)
                    .unwrap_or_else(|_| fallback_frontmatter(&yaml));
                break;
            }
            yaml.push_str(line);
            yaml.push('\n');
        }
    }
    let name = metadata.name.unwrap_or_default();
    let name = if name.trim().is_empty() {
        basename
    } else {
        name.trim()
    };
    (name.to_owned(), metadata.description.unwrap_or_default())
}

fn fallback_frontmatter(yaml: &str) -> Frontmatter {
    let mut metadata = Frontmatter::default();
    for line in yaml.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let field = match key {
            "name" => &mut metadata.name,
            "description" => &mut metadata.description,
            _ => continue,
        };
        if field.is_none() {
            let value = value.trim();
            *field =
                Some(serde_yaml::from_str::<String>(value).unwrap_or_else(|_| value.to_owned()));
        }
    }
    metadata
}

#[cfg(test)]
mod tests {
    use super::*;

    fn skill(bytes: &mut Vec<u8>, source: &str, dir: &str, path: &str, content: &[u8]) {
        bytes.extend_from_slice(
            format!("SKILL\0{source}\0{dir}\0{path}\0{}\0", content.len()).as_bytes(),
        );
        bytes.extend_from_slice(content);
    }

    #[test]
    fn parses_bom_crlf_and_multiline_yaml() {
        let text = "\u{feff}---\r\nname: lint\r\ndescription: >-\r\n  Check Rust\r\n  and Python.\r\n---\r\n# Body\r\n";
        assert_eq!(
            skill_metadata(text.as_bytes(), "directory"),
            ("lint".to_owned(), "Check Rust and Python.".to_owned())
        );
        let literal = b"---\nname: lint\ndescription: |\n  First\n  Second\n---\n";
        assert_eq!(skill_metadata(literal, "directory").1, "First\nSecond\n");
    }

    #[test]
    fn falls_back_to_top_level_keys_for_unquoted_colons() {
        let text = b"---\nextra:\n  name: nested\nname: 'lint kit'\ndescription: Use when: reviewing changes\n---\n";
        assert_eq!(
            skill_metadata(text, "directory"),
            (
                "lint kit".to_owned(),
                "Use when: reviewing changes".to_owned()
            )
        );
    }

    #[test]
    fn defaults_missing_or_empty_name_to_directory() {
        for text in [
            b"---\ndescription: Helper\n---\n".as_slice(),
            b"---\nname: '  '\n---\n",
            b"---\nname: \n---\n",
            b"# No frontmatter\nname: body",
            b"---\nname: incomplete\n",
        ] {
            assert_eq!(skill_metadata(text, "directory").0, "directory");
        }
    }

    #[test]
    fn preserves_precedence_across_symlinks_and_duplicate_names() {
        let mut bytes = Vec::new();
        let shared = b"---\nname: shared\n---\n";
        skill(
            &mut bytes,
            "project",
            "/resolved/project",
            "/project/link/SKILL.md",
            shared,
        );
        skill(
            &mut bytes,
            "user",
            "/resolved/project",
            "/home/other-link/SKILL.md",
            shared,
        );
        skill(
            &mut bytes,
            "user",
            "/home/duplicate",
            "/home/duplicate/SKILL.md",
            shared,
        );
        skill(
            &mut bytes,
            "user",
            "/home/user",
            "/home/user/SKILL.md",
            b"---\nname: owned\n---\n",
        );
        skill(
            &mut bytes,
            "plugin",
            "/plugins/user-shadow",
            "/plugins/user-shadow/SKILL.md",
            b"---\nname: owned\n---\n",
        );
        skill(
            &mut bytes,
            "plugin",
            "/plugins/only",
            "/plugins/only/SKILL.md",
            b"",
        );
        let scan = parse_skills(&bytes, None, 128, false).unwrap();
        assert_eq!(
            scan.skills
                .iter()
                .map(|skill| (skill.name.as_str(), skill.source.as_str()))
                .collect::<Vec<_>>(),
            [("shared", "project"), ("owned", "user"), ("only", "plugin")]
        );
        assert_eq!(scan.skills[0].skill_dir, "/resolved/project");
        assert_eq!(scan.skills[0].path, "/project/link/SKILL.md");
    }

    #[test]
    fn warnings_and_binary_payloads_keep_framing() {
        let mut bytes = b"WARN\0broken skill symlink: dangling\0".to_vec();
        skill(
            &mut bytes,
            "user",
            "/binary",
            "/binary/SKILL.md",
            b"bad\0\xffWARN\0data",
        );
        skill(&mut bytes, "plugin", "/after", "/after/SKILL.md", b"");
        let scan = parse_skills(&bytes, None, 128, false).unwrap();
        assert_eq!(scan.skills.len(), 2);
        assert_eq!(scan.skills[1].name, "after");
        assert_eq!(scan.warnings, ["broken skill symlink: dangling"]);
        bytes.pop();
        assert!(parse_skills(&bytes, None, 128, false).is_err());
    }

    #[test]
    fn filters_after_dedup_and_reports_both_truncation_limits() {
        let mut bytes = Vec::new();
        skill(
            &mut bytes,
            "project",
            "/a",
            "/a/SKILL.md",
            b"---\nname: Secret\n---\n",
        );
        skill(
            &mut bytes,
            "user",
            "/b",
            "/b/SKILL.md",
            b"---\nname: Secret\ndescription: Rust\n---\n",
        );
        skill(
            &mut bytes,
            "user",
            "/c",
            "/c/SKILL.md",
            b"---\nname: RuStfmt\n---\n",
        );
        skill(
            &mut bytes,
            "user",
            "/d",
            "/d/SKILL.md",
            b"---\ndescription: RUST analyzer\n---\n",
        );
        let scan = parse_skills(&bytes, Some("rUsT"), 1, false).unwrap();
        assert_eq!(scan.skills[0].name, "RuStfmt");
        assert!(scan.truncated);
        let scan = parse_skills(&bytes, Some("rust"), 2, false).unwrap();
        assert_eq!(scan.skills.len(), 2);
        assert!(!scan.truncated);
        assert!(
            parse_skills(&bytes, Some("absent"), 1, true)
                .unwrap()
                .truncated
        );

        let mut many = Vec::new();
        for index in 0..=MAX_SKILLS {
            let dir = format!("/skill-{index}");
            skill(&mut many, "user", &dir, &format!("{dir}/SKILL.md"), b"");
        }
        let scan = parse_skills(&many, None, MAX_SKILLS, false).unwrap();
        assert_eq!(scan.skills.len(), MAX_SKILLS);
        assert!(scan.truncated);
    }
}
