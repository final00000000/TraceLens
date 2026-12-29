# Call-tree and Flame Graph analysis

## Scope and status

`tracelens-analysis::profiler` provides pure analysis over caller-supplied
`CpuProfileSample` records. It builds a tree, ranks functions and modules, and
produces folded stack paths. Collection is owned by the separate P16 ETW path.
SQLite migration 0007 and bounded storage APIs for runs and samples are
connected to a desktop worker that persists real ETW samples. The Advanced
Profiler UI controls collection and provides bounded sample-detail browsing.
The product does not currently provide an interactive Flame Graph because
real StackWalk frame order and completeness have not been validated.

The analysis API requires a declared frame order. The privileged Windows
collector test did not receive data because session start failed with Win32
error 5. It therefore provides no evidence about stack frame order or
completeness. Callers must use `StackFrameOrder::Unknown` until runtime
convention is verified. With unknown order, records remain available for
inspection while call-tree and folded-stack output is withheld.

## Counting semantics

Each accepted sampled stack contributes one sample to each frame on its path.
`inclusive_samples` counts samples that pass through a function.
`exclusive_samples` counts samples whose leaf frame is that function under the
validated frame direction. Module totals count sampled stacks containing a
module. These values estimate relative CPU distribution in the captured
sample population. They are not wall-clock execution duration, instrumented
function timings, or proof of causality.

Unknown addresses display as hexadecimal addresses. Module and function names
are used only when the caller supplies real mapping or symbol evidence.
Truncated, missing, or decode-failed stacks are not represented as complete
paths. Analysis reports selected, complete, and incomplete stack counts.

## Filters and bounded inputs

`ProfileFilter` can constrain PID, TID, and raw QPC timestamp bounds. QPC
bounds must belong to the same profiler session. They cannot be compared with
wall-clock UI filters without explicit clock conversion. The analysis routine
operates only over the sample slice supplied by its caller. It does not query
or load SQLite data. The current desktop page issues a bounded storage query
for sample detail but does not run call-tree aggregation. Any future graph view
must aggregate off the UI thread and retain bounded input.

## Zoom and path navigation

The analysis module emits folded paths with sample counts and stable function
keys that preserve module plus actual symbol-or-address. Search and graphical
zooming are UI responsibilities and are not implemented. Static example data
is not used to imply support.

## Validation

Unit tests cover payload decoding and truncation, missing symbols, address
fallbacks, frame-order handling, inclusive/exclusive sample accounting,
module counts, filters, and empty inputs. They validate only the analysis
algorithm. They do not validate live kernel stack order, real symbol quality,
rendering performance, or end-to-end collector-to-storage-to-UI behavior.

## References

- `docs/architecture/stackwalk.md`
- `docs/architecture/symbol-resolution.md`
