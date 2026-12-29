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

        output = KNOWN_USER
            .replace_all(&output, |caps: &Captures<'_>| {
                if self.classify(USERNAME, options.redact_usernames) {
                    format!("{}[user hidden]", &caps[1])
                } else {
                    caps[0].to_owned()
                }
            })
            .into_owned();

        output = KNOWN_PATH
            .replace_all(&output, |caps: &Captures<'_>| {
                if self.classify(PATH, options.redact_paths) {
                    "[path hidden]".to_owned()
                } else {
                    caps[0].to_owned()
                }
            })
            .into_owned();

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
static KNOWN_USER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)([\\/](?:users|home)[\\/]|(?:^|[\s,;])(?:user[_ -]?name|account|user)\s*[:=]\s*)(?:"[^"\r\n]+"|'[^'\r\n]+'|[^\\/\s,;<>\[\]"']+)"#)
        .expect("static username pattern")
});
static KNOWN_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?im)"(?:[a-z]:[\\/]|\\\\|/)[^"\r\n]+"|'(?:[a-z]:[\\/]|\\\\|/)[^'\r\n]+'|(?:\b[a-z]:[\\/]|\\\\)[^<>"'\r\n,;|]*|(?:^|[\s=])/(?:home|users|var|tmp|etc|mnt|opt|srv|dev)/[^\r\n,;<>"'|]*"#)
        .expect("static file path pattern")
});
static KNOWN_IPV6: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[0-9a-fA-F:.]*:[0-9a-fA-F:.]*(?:%[A-Za-z0-9._-]+)?").expect("static IPv6 pattern")
});
static KNOWN_IPV4: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b").expect("static IPv4 pattern")
});
