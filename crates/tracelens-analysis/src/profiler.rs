//! Pure call-stack analysis over real sampled-profile records supplied by a collector.
//!
//! This module neither collects samples nor resolves symbols. Unknown symbols remain
//! module-relative addresses, and all counts are sample counts rather than measured
//! function execution time.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

/// Status of symbol resolution for a sampled profile record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SymbolStatus {
    Resolved,
    Unavailable,
    Partial,
    Failed { message: String },
}

/// An instruction address with only evidence-backed module and symbol metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackFrame {
    pub address: u64,
    pub module: Option<String>,
    pub symbol: Option<String>,
}

/// Completeness state of the stack attached to a sampled-profile event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StackStatus {
    Complete,
    Truncated,
    Missing,
    DecodeFailed,
}

/// Real profile event plus a StackWalk payload matched by timestamp and TID.
/// `qpc_timestamp` remains in the collector's QPC clock domain. It must not be
/// compared with wall-clock timestamps without an explicit clock conversion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CpuProfileSample {
    pub sample_id: String,
    pub qpc_timestamp: i64,
    pub pid: Option<u32>,
    pub tid: u32,
    /// Leave unknown unless lifecycle evidence proves this exact process instance.
    pub process_instance_id: Option<String>,
    pub instruction_pointer: u64,
    pub stack_id: Option<String>,
    pub stack_status: StackStatus,
    /// Kept in the ETW payload order. Analysis receives an explicit order setting.
    pub frames: Vec<StackFrame>,
    pub symbol_status: SymbolStatus,
    pub source: String,
}

/// Compatibility alias for generic call-site analysis.
pub type ProfileSample = CpuProfileSample;

/// Order used by the caller after validating the source's StackWalk convention.
/// Unknown order is deliberately excluded from call-tree and Flame Graph output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StackFrameOrder {
    RootToLeaf,
    LeafToRoot,
    Unknown,
}

/// Parsed body of a classic StackWalk event. The first 16 bytes are QPC timestamp,
/// process ID, and thread ID, followed by pointer-sized instruction addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedStackWalk {
    pub timestamp_ticks: i64,
    pub pid: u32,
    pub tid: u32,
    pub addresses: Vec<u64>,
    pub status: StackStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StackParseError {
    InvalidPointerSize(usize),
    TruncatedHeader { actual_bytes: usize },
    InvalidDepthLimit,
}

impl std::fmt::Display for StackParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPointerSize(size) => {
                write!(f, "unsupported ETW pointer size {size}, expected 4 or 8")
            }
            Self::TruncatedHeader { actual_bytes } => write!(
                f,
                "StackWalk payload header is truncated at {actual_bytes} bytes, expected at least 16"
            ),
            Self::InvalidDepthLimit => f.write_str("stack depth limit must be greater than zero"),
        }
    }
}

impl std::error::Error for StackParseError {}

/// Parse the stable StackWalk payload prefix and bounded frame address array.
/// Partial address words, including a trailing partial word with zero complete
/// addresses, and addresses omitted by `max_depth` mark the result as truncated.
/// A payload with no address words at all is retained as a missing stack.
pub fn parse_stack_walk_payload(
    payload: &[u8],
    pointer_size: usize,
    max_depth: usize,
) -> Result<ParsedStackWalk, StackParseError> {
    if !matches!(pointer_size, 4 | 8) {
        return Err(StackParseError::InvalidPointerSize(pointer_size));
    }
    if payload.len() < 16 {
        return Err(StackParseError::TruncatedHeader {
            actual_bytes: payload.len(),
        });
    }
    if max_depth == 0 {
        return Err(StackParseError::InvalidDepthLimit);
    }

    let timestamp_ticks = i64::from_le_bytes(payload[0..8].try_into().expect("checked header"));
    let pid = u32::from_le_bytes(payload[8..12].try_into().expect("checked header"));
    let tid = u32::from_le_bytes(payload[12..16].try_into().expect("checked header"));
    let raw_frames = &payload[16..];
    let complete_words = raw_frames.len() / pointer_size;
    let depth = complete_words.min(max_depth);
    let addresses = raw_frames[..depth * pointer_size]
        .chunks_exact(pointer_size)
        .map(|bytes| match pointer_size {
            4 => u64::from(u32::from_le_bytes(
                bytes.try_into().expect("four-byte frame"),
            )),
            8 => u64::from_le_bytes(bytes.try_into().expect("eight-byte frame")),
            _ => unreachable!("pointer size checked above"),
        })
        .collect::<Vec<_>>();

    let truncated = complete_words > max_depth || !raw_frames.len().is_multiple_of(pointer_size);
    let status = if truncated {
        StackStatus::Truncated
    } else if addresses.is_empty() {
        StackStatus::Missing
    } else {
        StackStatus::Complete
    };
    Ok(ParsedStackWalk {
        timestamp_ticks,
        pid,
        tid,
        addresses,
        status,
    })
}

/// Optional process, thread and raw-QPC bounds applied before aggregation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProfileFilter {
    pub pid: Option<u32>,
    pub tid: Option<u32>,
    pub start_ticks: Option<i64>,
    pub end_ticks: Option<i64>,
}

impl ProfileFilter {
    fn matches(self, sample: &CpuProfileSample) -> bool {
        self.pid.is_none_or(|pid| sample.pid == Some(pid))
            && self.tid.is_none_or(|tid| tid == sample.tid)
            && self
                .start_ticks
                .is_none_or(|start| sample.qpc_timestamp >= start)
            && self.end_ticks.is_none_or(|end| sample.qpc_timestamp <= end)
    }
}

/// Stable node identity. Unresolved addresses remain visible without invented names.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct FunctionKey {
    pub module_id: Option<String>,
    pub symbol_or_address: String,
}

impl FunctionKey {
    pub fn from_frame(frame: &StackFrame) -> Self {
        let module_id = frame.module.clone();
        let symbol_or_address = frame
            .symbol
            .as_deref()
            .filter(|symbol| !symbol.trim().is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("0x{:x}", frame.address));
        Self {
            module_id,
            symbol_or_address,
        }
    }

    pub fn display_name(&self) -> String {
        match &self.module_id {
            Some(module) => format!("{module}!{}", self.symbol_or_address),
            None => self.symbol_or_address.clone(),
        }
    }
}

/// Call-tree node values are counts of samples that include/exclusively end at a
/// frame. They estimate sampled CPU distribution and are not elapsed execution time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallTreeNode {
    pub key: FunctionKey,
    pub inclusive_samples: u64,
    pub exclusive_samples: u64,
    pub children: Vec<CallTreeNode>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionHotspot {
    pub key: FunctionKey,
    pub inclusive_samples: u64,
    pub exclusive_samples: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleHotspot {
    pub module_id: String,
    /// Count of samples with at least one frame in this module.
    pub samples: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfilerAnalysis {
    pub selected_sample_count: usize,
    pub complete_stack_sample_count: usize,
    pub incomplete_stack_sample_count: usize,
    pub root: CallTreeNode,
    pub function_hotspots: Vec<FunctionHotspot>,
    pub module_hotspots: Vec<ModuleHotspot>,
    pub folded_stacks: Vec<FoldedStack>,
    pub interpretation_note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FoldedStack {
    pub path: String,
    pub samples: u64,
}

/// Analyze already collected samples. Stack direction is mandatory evidence from
/// the provider convention or a validated adapter. Unknown direction preserves
/// records but does not generate misleading trees or folded stacks.
pub fn analyze_profile_samples(
    samples: &[CpuProfileSample],
    filter: ProfileFilter,
    order: StackFrameOrder,
) -> ProfilerAnalysis {
    let selected = samples
        .iter()
        .filter(|sample| filter.matches(sample))
        .collect::<Vec<_>>();
    let complete = selected
        .iter()
        .filter(|sample| sample.stack_status == StackStatus::Complete && !sample.frames.is_empty())
        .count();
    let mut root = CallTreeNode {
        key: FunctionKey {
            module_id: None,
            symbol_or_address: "root".to_owned(),
        },
        inclusive_samples: 0,
        exclusive_samples: 0,
        children: Vec::new(),
    };
    let mut function_counts = BTreeMap::<FunctionKey, (u64, u64)>::new();
    let mut module_counts = BTreeMap::<String, u64>::new();
    let mut folded = BTreeMap::<String, u64>::new();

    for sample in &selected {
        if sample.stack_status != StackStatus::Complete
            || sample.frames.is_empty()
            || order == StackFrameOrder::Unknown
        {
            continue;
        }
        let mut frames = sample.frames.iter().collect::<Vec<_>>();
        if order == StackFrameOrder::LeafToRoot {
            frames.reverse();
        }
        root.inclusive_samples += 1;
        let mut node = &mut root;
        let mut path = Vec::with_capacity(frames.len());
        let mut modules_in_sample = BTreeSet::new();
        let mut functions_in_sample = BTreeSet::new();
        for frame in &frames {
            let key = FunctionKey::from_frame(frame);
            let display = key.display_name();
            path.push(display);
            if let Some(module) = &key.module_id {
                modules_in_sample.insert(module.clone());
            }
            // Inclusive hotspots count each sample at most once per function even
            // when the same function appears multiple times in a recursive stack.
            if functions_in_sample.insert(key.clone()) {
                let counts = function_counts.entry(key.clone()).or_default();
                counts.0 += 1;
            }
            let child_index = node.children.iter().position(|child| child.key == key);
            let index = child_index.unwrap_or_else(|| {
                node.children.push(CallTreeNode {
                    key: key.clone(),
                    inclusive_samples: 0,
                    exclusive_samples: 0,
                    children: Vec::new(),
                });
                node.children.len() - 1
            });
            node = &mut node.children[index];
            node.inclusive_samples += 1;
        }
        node.exclusive_samples += 1;
        if let Some((_, exclusive)) = function_counts.get_mut(&node.key) {
            *exclusive += 1;
        }
        for module in modules_in_sample {
            *module_counts.entry(module).or_default() += 1;
        }
        *folded.entry(path.join(";")).or_default() += 1;
    }

    sort_tree(&mut root);
    let mut function_hotspots = function_counts
        .into_iter()
        .map(
            |(key, (inclusive_samples, exclusive_samples))| FunctionHotspot {
                key,
                inclusive_samples,
                exclusive_samples,
            },
        )
        .collect::<Vec<_>>();
    function_hotspots.sort_by(|left, right| {
        right
            .inclusive_samples
            .cmp(&left.inclusive_samples)
            .then_with(|| left.key.cmp(&right.key))
    });
    let mut module_hotspots = module_counts
        .into_iter()
        .map(|(module_id, samples)| ModuleHotspot { module_id, samples })
        .collect::<Vec<_>>();
    module_hotspots.sort_by(|left, right| {
        right
            .samples
            .cmp(&left.samples)
            .then_with(|| left.module_id.cmp(&right.module_id))
    });
    let folded_stacks = folded
        .into_iter()
        .map(|(path, samples)| FoldedStack { path, samples })
        .collect();

    ProfilerAnalysis {
        selected_sample_count: selected.len(),
        complete_stack_sample_count: if order == StackFrameOrder::Unknown { 0 } else { complete },
        incomplete_stack_sample_count: if order == StackFrameOrder::Unknown {
            selected.len()
        } else {
            selected.len().saturating_sub(complete)
        },
        root,
        function_hotspots,
        module_hotspots,
        folded_stacks,
        interpretation_note: "Counts are sampled observations. They approximate relative CPU activity under the selected sampling configuration and do not equal exact function execution time.".to_owned(),
    }
}

fn sort_tree(node: &mut CallTreeNode) {
    node.children.sort_by(|left, right| {
        right
            .inclusive_samples
            .cmp(&left.inclusive_samples)
            .then_with(|| left.key.cmp(&right.key))
    });
    for child in &mut node.children {
        sort_tree(child);
    }
}

/// Select folded-stack paths containing a case-insensitive symbol/module/address
/// fragment. Returned samples still represent sampled stack observations.
pub fn search_folded_stacks<'a>(stacks: &'a [FoldedStack], query: &str) -> Vec<&'a FoldedStack> {
    let query = query.trim().to_ascii_lowercase();
    if query.is_empty() {
        return stacks.iter().collect();
    }
    stacks
        .iter()
        .filter(|stack| stack.path.to_ascii_lowercase().contains(&query))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(id: u64, timestamp: i64, frames: Vec<StackFrame>) -> ProfileSample {
        ProfileSample {
            sample_id: id.to_string(),
            qpc_timestamp: timestamp,
            pid: Some(10),
            tid: 20,
            process_instance_id: Some("p10@100".to_owned()),
            instruction_pointer: frames.last().map_or(0, |frame| frame.address),
            stack_id: Some(id.to_string()),
            stack_status: StackStatus::Complete,
            frames,
            symbol_status: SymbolStatus::Resolved,
            source: "ETW SampledProfile + StackWalk".to_owned(),
        }
    }

    fn frame(name: &str, address: u64, module: &str) -> StackFrame {
        StackFrame {
            address,
            module: Some(module.to_owned()),
            symbol: Some(name.to_owned()),
        }
    }

    #[test]
    fn parses_64_bit_stack_walk_payload_and_header() {
        let mut payload = Vec::new();
        payload.extend_from_slice(&123_i64.to_le_bytes());
        payload.extend_from_slice(&44_u32.to_le_bytes());
        payload.extend_from_slice(&55_u32.to_le_bytes());
        payload.extend_from_slice(&0x1234_u64.to_le_bytes());
        payload.extend_from_slice(&0x5678_u64.to_le_bytes());
        let parsed = parse_stack_walk_payload(&payload, 8, 32).unwrap();
        assert_eq!(parsed.timestamp_ticks, 123);
        assert_eq!((parsed.pid, parsed.tid), (44, 55));
        assert_eq!(parsed.addresses, vec![0x1234, 0x5678]);
        assert_eq!(parsed.status, StackStatus::Complete);
    }

    #[test]
    fn parses_32_bit_addresses_and_marks_depth_or_word_truncation() {
        let mut payload = Vec::new();
        payload.extend_from_slice(&1_i64.to_le_bytes());
        payload.extend_from_slice(&2_u32.to_le_bytes());
        payload.extend_from_slice(&3_u32.to_le_bytes());
        for address in [0x10_u32, 0x20, 0x30] {
            payload.extend_from_slice(&address.to_le_bytes());
        }
        let parsed = parse_stack_walk_payload(&payload, 4, 2).unwrap();
        assert_eq!(parsed.addresses, vec![0x10, 0x20]);
        assert_eq!(parsed.status, StackStatus::Truncated);

        payload.push(0xff);
        let parsed = parse_stack_walk_payload(&payload, 4, 8).unwrap();
        assert_eq!(parsed.status, StackStatus::Truncated);
    }

    #[test]
    fn rejects_short_header_invalid_pointer_size_and_zero_depth() {
        assert!(matches!(
            parse_stack_walk_payload(&[0; 15], 8, 8),
            Err(StackParseError::TruncatedHeader { .. })
        ));
        assert_eq!(
            parse_stack_walk_payload(&[0; 16], 16, 8),
            Err(StackParseError::InvalidPointerSize(16))
        );
        assert_eq!(
            parse_stack_walk_payload(&[0; 16], 8, 0),
            Err(StackParseError::InvalidDepthLimit)
        );
    }

    #[test]
    fn empty_stack_is_preserved_as_missing() {
        let parsed = parse_stack_walk_payload(&[0; 16], 8, 8).unwrap();
        assert!(parsed.addresses.is_empty());
        assert_eq!(parsed.status, StackStatus::Missing);
    }

    #[test]
    fn call_tree_and_hotspots_count_inclusive_and_exclusive_samples() {
        let samples = vec![
            sample(
                1,
                10,
                vec![
                    frame("main", 0x1100, "app.exe"),
                    frame("work", 0x1200, "app.exe"),
                ],
            ),
            sample(
                2,
                20,
                vec![
                    frame("main", 0x1100, "app.exe"),
                    frame("work", 0x1200, "app.exe"),
                ],
            ),
            sample(
                3,
                30,
                vec![
                    frame("main", 0x1100, "app.exe"),
                    frame("idle", 0x1300, "app.exe"),
                ],
            ),
        ];
        let result = analyze_profile_samples(
            &samples,
            ProfileFilter::default(),
            StackFrameOrder::RootToLeaf,
        );
        assert_eq!(result.complete_stack_sample_count, 3);
        assert_eq!(result.root.inclusive_samples, 3);
        let main = result
            .root
            .children
            .iter()
            .find(|node| node.key.symbol_or_address == "main")
            .unwrap();
        assert_eq!(main.inclusive_samples, 3);
        assert_eq!(main.exclusive_samples, 0);
        let work = main
            .children
            .iter()
            .find(|node| node.key.symbol_or_address == "work")
            .unwrap();
        assert_eq!((work.inclusive_samples, work.exclusive_samples), (2, 2));
        let main_hotspot = result
            .function_hotspots
            .iter()
            .find(|item| item.key.symbol_or_address == "main")
            .unwrap();
        assert_eq!(
            (
                main_hotspot.inclusive_samples,
                main_hotspot.exclusive_samples
            ),
            (3, 0)
        );
        assert_eq!(result.module_hotspots[0].samples, 3);
        assert_eq!(result.folded_stacks.len(), 2);
    }

    #[test]
    fn unknown_symbol_stays_an_address_and_incomplete_stacks_are_excluded() {
        let unknown = StackFrame {
            address: 0x1234,
            module: Some("module.dll".to_owned()),
            symbol: None,
        };
        let mut partial = sample(2, 2, vec![unknown.clone()]);
        partial.stack_status = StackStatus::Truncated;
        let samples = vec![sample(1, 1, vec![unknown]), partial];
        let result = analyze_profile_samples(
            &samples,
            ProfileFilter::default(),
            StackFrameOrder::RootToLeaf,
        );
        assert_eq!(result.complete_stack_sample_count, 1);
        assert_eq!(result.incomplete_stack_sample_count, 1);
        assert_eq!(result.function_hotspots[0].key.symbol_or_address, "0x1234");
        assert_eq!(result.folded_stacks[0].path, "module.dll!0x1234");
    }

    #[test]
    fn filters_process_thread_time_and_flipped_stack_direction() {
        let samples = vec![
            sample(
                1,
                10,
                vec![
                    frame("leaf", 0x1200, "a.dll"),
                    frame("root", 0x1100, "a.dll"),
                ],
            ),
            sample(2, 20, vec![frame("other", 0x1300, "a.dll")]),
        ];
        let result = analyze_profile_samples(
            &samples,
            ProfileFilter {
                pid: Some(10),
                tid: Some(20),
                start_ticks: Some(10),
                end_ticks: Some(10),
            },
            StackFrameOrder::LeafToRoot,
        );
        assert_eq!(result.selected_sample_count, 1);
        assert_eq!(result.root.children[0].key.symbol_or_address, "root");
        assert_eq!(result.folded_stacks[0].path, "a.dll!root;a.dll!leaf");
    }

    #[test]
    fn unknown_frame_order_does_not_publish_a_flame_graph_or_tree_counts() {
        let samples = vec![sample(1, 1, vec![frame("main", 0x1100, "app.exe")])];
        let result =
            analyze_profile_samples(&samples, ProfileFilter::default(), StackFrameOrder::Unknown);
        assert_eq!(result.selected_sample_count, 1);
        assert_eq!(result.complete_stack_sample_count, 0);
        assert_eq!(result.incomplete_stack_sample_count, 1);
        assert!(result.root.children.is_empty());
        assert!(result.folded_stacks.is_empty());
    }

    #[test]
    fn recursive_frames_count_function_inclusive_samples_once_per_sample() {
        let samples = vec![sample(
            1,
            10,
            vec![
                frame("main", 0x1100, "app.exe"),
                frame("fib", 0x1200, "app.exe"),
                frame("fib", 0x1200, "app.exe"),
            ],
        )];
        let result = analyze_profile_samples(
            &samples,
            ProfileFilter::default(),
            StackFrameOrder::RootToLeaf,
        );
        assert_eq!(result.root.inclusive_samples, 1);
        let fib_hotspot = result
            .function_hotspots
            .iter()
            .find(|item| item.key.symbol_or_address == "fib")
            .unwrap();
        assert_eq!(
            (fib_hotspot.inclusive_samples, fib_hotspot.exclusive_samples),
            (1, 1)
        );
        let fib_node = &result.root.children[0].children[0];
        assert_eq!(fib_node.key.symbol_or_address, "fib");
        assert_eq!(fib_node.inclusive_samples, 1);
        assert_eq!(fib_node.children[0].key.symbol_or_address, "fib");
        assert_eq!(fib_node.children[0].exclusive_samples, 1);
    }

    #[test]
    fn partial_trailing_word_without_complete_addresses_is_truncated() {
        let mut header = Vec::new();
        header.extend_from_slice(&1_i64.to_le_bytes());
        header.extend_from_slice(&2_u32.to_le_bytes());
        header.extend_from_slice(&3_u32.to_le_bytes());

        for pointer_size in [4_usize, 8] {
            for extra in 1..pointer_size {
                let mut payload = header.clone();
                payload.extend(std::iter::repeat_n(0xff_u8, extra));
                let parsed = parse_stack_walk_payload(&payload, pointer_size, 8).unwrap();
                assert!(parsed.addresses.is_empty());
                assert_eq!(
                    parsed.status,
                    StackStatus::Truncated,
                    "pointer_size {pointer_size}, extra {extra}"
                );
            }
        }

        let mut complete_word = header.clone();
        complete_word.extend_from_slice(&0x1234_u32.to_le_bytes());
        let parsed = parse_stack_walk_payload(&complete_word, 4, 8).unwrap();
        assert_eq!(parsed.addresses, vec![0x1234]);
        assert_eq!(parsed.status, StackStatus::Complete);
    }

    #[test]
    fn search_is_case_insensitive_and_returns_matching_paths() {
        let stacks = vec![
            FoldedStack {
                path: "app.exe!Main;app.exe!Read".to_owned(),
                samples: 5,
            },
            FoldedStack {
                path: "kernel.dll!Wait".to_owned(),
                samples: 2,
            },
        ];
        let results = search_folded_stacks(&stacks, "read");
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].samples, 5);
        assert_eq!(search_folded_stacks(&stacks, "").len(), 2);
    }
}
