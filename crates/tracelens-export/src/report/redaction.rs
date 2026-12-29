use std::{
    collections::BTreeSet,
    net::{Ipv4Addr, Ipv6Addr},
    sync::LazyLock,
};

use regex::{Captures, Regex, RegexBuilder};

use super::ReportDocument;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RedactionOptions {
    pub redact_usernames: bool,
    pub redact_paths: bool,
    pub redact_addresses: bool,
    pub redact_command_lines: bool,
    pub include_process_details: bool,
    pub allowed_process_ids: Option<Vec<String>>,
}

impl Default for RedactionOptions {
    fn default() -> Self {
        Self {
            redact_usernames: true,
            redact_paths: true,
            redact_addresses: true,
            redact_command_lines: true,
            include_process_details: true,
            allowed_process_ids: None,
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ReportPrivacy {
    /// Detected categories whose values are hidden or omitted in the snapshot.
    pub redacted: Vec<&'static str>,
    /// Detected categories that may still appear in the snapshot.
    pub retained: Vec<&'static str>,
}

impl ReportPrivacy {
    pub const fn limitations() -> &'static str {
        "Review the report before sharing it. Free-text detection is best-effort and can miss \
        unlabeled usernames, paths, commands, or process information. An evidence reference ID \
        may be obscured when it contains sensitive text."
    }
}

const USERNAME: &str = "Usernames";
const PATH: &str = "File paths";
const ADDRESS: &str = "IP addresses";
const COMMAND: &str = "Command lines";
const PROCESS: &str = "Process identifiers and names";

pub(super) fn sanitize(
    document: &ReportDocument,
    options: &RedactionOptions,
) -> (ReportDocument, ReportPrivacy) {
    let mut document = document.clone();
    let mut sanitizer = Sanitizer {
        options,
        redacted: BTreeSet::new(),
        retained: BTreeSet::new(),
        command_lines: Vec::new(),
        excluded_process_terms: Vec::new(),
    };
    let mut excluded_terms = BTreeSet::new();
    let mut allowed_terms = BTreeSet::new();
    let mut commands = BTreeSet::new();
    for finding in &document.findings {
        if let Some(process) = &finding.process {
            let terms = [&process.name, &process.instance_id];
            if sanitizer.includes_process(&process.instance_id) {
                allowed_terms.extend(terms);
            } else {
                excluded_terms.extend(terms);
            }
            if let Some(command) = &process.command_line
                && !command.trim().is_empty()
            {
                commands.insert(command);
            }
        }
    }
    sanitizer.command_lines = literal_patterns(commands.into_iter().map(String::as_str));
    sanitizer.excluded_process_terms = literal_patterns(
        excluded_terms
            .difference(&allowed_terms)
            .copied()
            .map(String::as_str),
    );

    document.title = sanitizer.text(&document.title);
    for field in document
        .environment
        .iter_mut()
        .chain(&mut document.data_sources)
        .chain(&mut document.uncertainties)
    {
        *field = sanitizer.text(field);
    }
    document.findings.retain_mut(|finding| {
        if let Some(process) = &mut finding.process {
            if !sanitizer.includes_process(&process.instance_id) {
                sanitizer.redacted.insert(PROCESS);
                if process.command_line.is_some() {
                    sanitizer.redacted.insert(COMMAND);
                }
                return false;
            }
            sanitizer.retained.insert(PROCESS);
            process.name = sanitizer.text(&process.name);
            process.instance_id = sanitizer.text(&process.instance_id);
            process.command_line = process.command_line.take().map(|command| {
                if sanitizer.classify(COMMAND, options.redact_command_lines) {
                    "[command line hidden]".to_owned()
                } else {
                    sanitizer.text(&command)
                }
            });
        }
        finding.text = sanitizer.text(&finding.text);
        true
    });
    for item in &mut document.evidence {
        item.source = sanitizer.text(&item.source);
        item.reference_id = sanitizer.text(&item.reference_id);
        item.summary = sanitizer.text(&item.summary);
    }
    (
        document,
        ReportPrivacy {
            redacted: sanitizer.redacted.into_iter().collect(),
            retained: sanitizer.retained.into_iter().collect(),
        },
    )
}

struct Sanitizer<'a> {
    options: &'a RedactionOptions,
    redacted: BTreeSet<&'static str>,
    retained: BTreeSet<&'static str>,
    command_lines: Vec<Regex>,
    excluded_process_terms: Vec<Regex>,
}

impl Sanitizer<'_> {
    fn includes_process(&self, id: &str) -> bool {
        self.options.include_process_details
            && self
                .options
                .allowed_process_ids
                .as_ref()
                .is_none_or(|ids| ids.iter().any(|existing| existing == id))
    }

    fn classify(&mut self, category: &'static str, redact: bool) -> bool {
        if redact {
            self.redacted.insert(category);
        } else {
            self.retained.insert(category);
        }
        redact
    }

    fn text(&mut self, input: &str) -> String {
        let mut output: String = input
            .chars()
            .map(|character| {
                if character.is_control() && !matches!(character, '\r' | '\n' | '\t') {
                    '\u{fffd}'
                } else {
                    character
                }
            })
            .collect();
        let options = self.options;

        let (replaced, matched) = replace_literals(
            &self.command_lines,
            &output,
            options.redact_command_lines,
            "[command line hidden]",
        );
        if matched {
            self.classify(COMMAND, options.redact_command_lines);
            output = replaced;
        }
        output = KNOWN_COMMAND
            .replace_all(&output, |caps: &Captures<'_>| {
                if self.classify(COMMAND, options.redact_command_lines) {
                    "[command line hidden]".to_owned()
                } else {
                    caps[0].to_owned()
                }
            })
            .into_owned();

        output = self.redact_usernames(&output, options.redact_usernames);
        output = self.redact_paths(&output, options.redact_paths);

        output = KNOWN_IPV6
            .replace_all(&output, |caps: &Captures<'_>| {
                let value = &caps[0];
                let candidate = value.trim_end_matches('.');
                let ip = candidate.split('%').next().unwrap_or_default();
                if ip.parse::<Ipv6Addr>().is_ok()
                    && self.classify(ADDRESS, options.redact_addresses)
                {
                    format!("[IP hidden]{}", &value[candidate.len()..])
                } else {
                    value.to_owned()
                }
            })
            .into_owned();
        output = KNOWN_IPV4
            .replace_all(&output, |caps: &Captures<'_>| {
                let value = &caps[0];
                if value.parse::<Ipv4Addr>().is_ok()
                    && self.classify(ADDRESS, options.redact_addresses)
                {
                    "[IP hidden]".to_owned()
                } else {
                    value.to_owned()
                }
            })
            .into_owned();

        let (replaced, matched) = replace_literals(
            &self.excluded_process_terms,
            &output,
            true,
            "[process hidden]",
        );
        if matched {
            self.redacted.insert(PROCESS);
        }
        replaced
    }

    fn redact_usernames(&mut self, input: &str, redact: bool) -> String {
        let output = PATH_USER
            .replace_all(input, |caps: &Captures<'_>| {
                if self.classify(USERNAME, redact) {
                    format!("{}[user hidden]", &caps[1])
                } else {
                    caps[0].to_owned()
                }
            })
            .into_owned();
        LABEL_USER
            .replace_all(&output, |caps: &Captures<'_>| {
                let token = &caps[2];
                let trimmed = token.trim_end_matches([',', ';']);
                let suffix = &token[trimmed.len()..];
                if self.classify(USERNAME, redact) {
                    format!("{}[user hidden]{suffix}", &caps[1])
                } else {
                    caps[0].to_owned()
                }
            })
            .into_owned()
    }

    fn redact_paths(&mut self, input: &str, redact: bool) -> String {
        let bytes = input.as_bytes();
        let mut output = String::with_capacity(input.len());
        let mut copied_until = 0usize;
        let mut index = 0usize;
        while index < bytes.len() {
            if let Some(end) = quoted_path_end(bytes, index) {
                self.classify(PATH, redact);
                if redact {
                    output.push_str(&input[copied_until..index]);
                    output.push_str("[path hidden]");
                    copied_until = end;
                }
                index = end;
                continue;
            }
            if is_path_start(bytes, index)
                && let Some(end) = unquoted_path_end(bytes, index)
                && end > index
            {
                self.classify(PATH, redact);
                if redact {
                    output.push_str(&input[copied_until..index]);
                    output.push_str("[path hidden]");
                    copied_until = end;
                }
                index = end;
                continue;
            }
            index += 1;
        }
        if redact {
            output.push_str(&input[copied_until..]);
            output
        } else {
            input.to_owned()
        }
    }
}

fn literal_patterns<'a>(terms: impl Iterator<Item = &'a str>) -> Vec<Regex> {
    let mut terms: Vec<_> = terms.filter(|term| !term.trim().is_empty()).collect();
    terms.sort_unstable_by_key(|term| std::cmp::Reverse(term.len()));
    terms
        .into_iter()
        .filter_map(|term| {
            let start = if term.starts_with(char::is_alphanumeric) {
                r"\b"
            } else {
                ""
            };
            let end = if term.ends_with(char::is_alphanumeric) {
                r"\b"
            } else {
                ""
            };
            RegexBuilder::new(&format!("{start}{}{end}", regex::escape(term)))
                .case_insensitive(true)
                .build()
                .ok()
        })
        .collect()
}

fn replace_literals(patterns: &[Regex], text: &str, redact: bool, label: &str) -> (String, bool) {
    let mut text = text.to_owned();
    let mut matched = false;
    for pattern in patterns {
        if pattern.is_match(&text) {
            matched = true;
            if redact {
                text = pattern.replace_all(&text, label).into_owned();
            }
        }
    }
    (text, matched)
}

static KNOWN_COMMAND: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?im)\b(?:command[_ -]?line|cmdline|argv)\s*[:=][^\r\n]*|(?:^|\s)("[^"\r\n]+\.exe"|[^\s"\r\n]+\.exe)\s+[-/][^\r\n]*"#)
        .expect("static command line pattern")
});
static PATH_USER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)([\\/](?:users|home)[\\/])("[^"\r\n]+"|'(?:[^'\r\n]|'[^\s,;)\]}"'])*'|[^\\/:*?"<>|\r\n]+)"#,
    )
    .expect("static path username pattern")
});
static LABEL_USER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)((?:^|[\s,;])(?:user[_ -]?name|account|user)\s*[:=]\s*)("[^"\r\n]+"|'(?:[^'\r\n]|'[^\s,;)\]}"'])*'|[^\s<>\[\]"]+)"#,
    )
    .expect("static label username pattern")
});

const POSIX_PATH_ROOTS: [&[u8]; 10] = [
    b"home", b"users", b"var", b"tmp", b"etc", b"mnt", b"opt", b"srv", b"dev", b"usr",
];

/// Locate a quoted path starting at `index` and return the byte after its closing quote.
fn quoted_path_end(bytes: &[u8], index: usize) -> Option<usize> {
    let quote = *bytes.get(index)?;
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    let inner = index + 1;
    if inner >= bytes.len() || !is_quoted_path_prefix(bytes, inner) {
        return None;
    }
    let mut cursor = inner;
    while cursor < bytes.len() {
        let byte = bytes[cursor];
        if byte == quote {
            // A single-quoted Windows path may contain an apostrophe in a
            // component (for example `'C:\Users\O'Brien\data.db'`). Only
            // treat a single quote as the closing delimiter when it ends the
            // token rather than continuing the path.
            let embedded_apostrophe = quote == b'\''
                && bytes.get(cursor + 1).is_some_and(|next| {
                    !next.is_ascii_whitespace()
                        && !matches!(next, b',' | b';' | b')' | b']' | b'}' | b'\'' | b'"')
                });
            if !embedded_apostrophe {
                return Some(cursor + 1);
            }
        }
        if byte == b'\n' || byte == b'\r' || (byte < 0x20 && byte != b'\t') {
            return None;
        }
        cursor += 1;
    }
    None
}

fn is_quoted_path_prefix(bytes: &[u8], index: usize) -> bool {
    bytes.get(index) == Some(&b'/') || drive_or_unc_prefix(bytes, index)
}

fn drive_or_unc_prefix(bytes: &[u8], index: usize) -> bool {
    if bytes.get(index) == Some(&b'\\') && bytes.get(index + 1) == Some(&b'\\') {
        return true;
    }
    drive_prefix(bytes, index)
}

fn drive_prefix(bytes: &[u8], index: usize) -> bool {
    index + 2 < bytes.len()
        && bytes[index].is_ascii_alphabetic()
        && bytes[index + 1] == b':'
        && matches!(bytes[index + 2], b'\\' | b'/')
}

fn matches_posix_prefix(bytes: &[u8], index: usize) -> bool {
    if bytes.get(index) != Some(&b'/') {
        return false;
    }
    let start = index + 1;
    POSIX_PATH_ROOTS.iter().any(|root| {
        let end = start + root.len();
        bytes.len() > end && bytes[start..end].eq_ignore_ascii_case(root) && bytes[end] == b'/'
    })
}

fn is_path_start(bytes: &[u8], index: usize) -> bool {
    let previous = index
        .checked_sub(1)
        .and_then(|position| bytes.get(position));
    let word_boundary =
        previous.is_none_or(|byte| !(byte.is_ascii_alphanumeric() || *byte == b'_'));
    if word_boundary && drive_prefix(bytes, index) {
        return true;
    }
    if word_boundary
        && bytes.get(index) == Some(&b'\\')
        && bytes.get(index + 1) == Some(&b'\\')
        && bytes.get(index + 2).is_some_and(|byte| {
            !byte.is_ascii_whitespace()
                && !matches!(byte, b'\\' | b'"' | b'<' | b'>' | b'|' | b'\r' | b'\n')
        })
    {
        return true;
    }
    let posix_boundary = previous.is_none_or(|byte| {
        byte.is_ascii_whitespace() || matches!(byte, b'=' | b':' | b'(' | b'[' | b',' | b';')
    });
    posix_boundary && matches_posix_prefix(bytes, index)
}

/// Scan an unquoted path, accepting punctuation and spaces that are legal in
/// Windows and POSIX path components while stopping before following prose.
fn unquoted_path_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut index = start;
    let unc_extended = bytes.get(start) == Some(&b'\\') && bytes.get(start + 1) == Some(&b'\\');
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'\n' || byte == b'\r' || (byte < 0x20 && byte != b'\t') {
            break;
        }
        if matches!(byte, b'"' | b'<' | b'>' | b'|' | b'*') {
            break;
        }
        if byte == b'?' {
            if unc_extended && index == start + 2 {
                index += 1;
                continue;
            }
            break;
        }
        if byte == b' ' || byte == b'\t' {
            let prefix_looks_like_file = token_has_file_extension(&bytes[start..index]);
            if path_continues_after_whitespace(bytes, index, true, prefix_looks_like_file) {
                index += 1;
                continue;
            }
            break;
        }
        if byte == b',' || byte == b';' {
            let next = bytes.get(index + 1).copied();
            match next {
                Some(b' ' | b'\t') => {
                    let mut whitespace_end = index + 1;
                    while whitespace_end < bytes.len()
                        && matches!(bytes[whitespace_end], b' ' | b'\t')
                    {
                        whitespace_end += 1;
                    }
                    if path_continues_after_whitespace(bytes, whitespace_end, false, false) {
                        index = whitespace_end;
                        continue;
                    }
                    break;
                }
                Some(b'"' | b'<' | b'>' | b'|' | b'*' | b'?' | b'\r' | b'\n') | None => {
                    break;
                }
                Some(_) => {
                    index += 1;
                    continue;
                }
            }
        }
        index += 1;
    }
    let mut end = index;
    while end > start && matches!(bytes[end - 1], b',' | b';') {
        end -= 1;
    }
    Some(end)
}

fn path_continues_after_whitespace(
    bytes: &[u8],
    start: usize,
    allow_trailing_component: bool,
    prefix_looks_like_file: bool,
) -> bool {
    let limit = bytes.len().min(start.saturating_add(512));
    let mut index = start;
    let mut tokens = 0usize;
    let mut first_token_is_trailing_component = false;
    while index < limit && tokens < 16 {
        while index < limit && matches!(bytes[index], b' ' | b'\t') {
            index += 1;
        }
        if index >= limit {
            break;
        }
        let byte = bytes[index];
        if byte == b'\n'
            || byte == b'\r'
            || byte < 0x20
            || matches!(byte, b'"' | b'<' | b'>' | b'|' | b'*' | b'?')
        {
            break;
        }
        let token_start = index;
        while index < limit {
            let current = bytes[index];
            if current == b' '
                || current == b'\t'
                || current == b'\n'
                || current == b'\r'
                || current < 0x20
                || matches!(current, b'"' | b'<' | b'>' | b'|' | b'*' | b'?')
            {
                break;
            }
            index += 1;
        }
        let token = &bytes[token_start..index];
        if token_is_new_path(token) {
            return false;
        }
        if token.contains(&b'/') || token.contains(&b'\\') || token_has_file_extension(token) {
            return true;
        }
        let token_ends_clause = matches!(token.last(), Some(b',' | b';'));
        if allow_trailing_component
            && tokens == 0
            && prefix_looks_like_file
            && !token.contains(&b'/')
            && !token.contains(&b'\\')
            && !token_has_file_extension(token)
        {
            return false;
        }
        if allow_trailing_component && tokens == 0 {
            first_token_is_trailing_component =
                token_looks_like_trailing_component(trim_trailing_clause(token));
            if token_ends_clause {
                return first_token_is_trailing_component;
            }
        }
        tokens += 1;
        if index >= limit || bytes[index] == b'\n' || bytes[index] == b'\r' {
            break;
        }
        if !matches!(bytes[index], b' ' | b'\t') {
            return false;
        }
        if token_ends_clause {
            break;
        }
    }
    allow_trailing_component && tokens == 1 && first_token_is_trailing_component
}

fn trim_trailing_clause(token: &[u8]) -> &[u8] {
    let mut end = token.len();
    while end > 0 && matches!(token[end - 1], b',' | b';') {
        end -= 1;
    }
    &token[..end]
}

fn token_looks_like_trailing_component(token: &[u8]) -> bool {
    let Some(last) = token.last() else {
        return false;
    };
    if matches!(last, b'.' | b'!' | b'?' | b':' | b'\'' | b'"' | b'`') {
        return false;
    }
    token
        .iter()
        .any(|byte| byte.is_ascii_alphabetic() || *byte >= 0x80)
}

fn token_is_new_path(token: &[u8]) -> bool {
    (token.len() >= 3
        && token[0].is_ascii_alphabetic()
        && token[1] == b':'
        && matches!(token[2], b'\\' | b'/'))
        || (token.len() >= 3
            && token[0] == b'\\'
            && token[1] == b'\\'
            && !token[2].is_ascii_whitespace())
        || matches_posix_prefix(token, 0)
}

fn token_has_file_extension(token: &[u8]) -> bool {
    for (index, byte) in token.iter().enumerate() {
        if *byte != b'.' || index == 0 || index + 1 >= token.len() {
            continue;
        }
        let suffix = &token[index + 1..];
        let mut count = 0usize;
        while count < suffix.len() && count < 8 && suffix[count].is_ascii_alphanumeric() {
            count += 1;
        }
        if count > 0
            && suffix[0].is_ascii_alphabetic()
            && (count == suffix.len() || !suffix[count].is_ascii_alphanumeric())
        {
            return true;
        }
    }
    false
}
static KNOWN_IPV6: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[0-9a-fA-F:.]*:[0-9a-fA-F:.]*(?:%[A-Za-z0-9._-]+)?").expect("static IPv6 pattern")
});
static KNOWN_IPV4: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b").expect("static IPv4 pattern")
});
