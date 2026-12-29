# AI provider interface

## Interface

`AiProvider` accepts a bounded `CompletionRequest` and `CancellationToken` and
returns a typed provider result. The first concrete implementation,
`ModelProvider`, speaks the OpenAI-compatible chat-completions JSON shape. It
is used for both a local model endpoint and an explicitly authorized external
endpoint. The built-in local evidence summary is a separate no-network path.

Configuration includes provider kind, endpoint, model, temperature, output
token limit, and request timeout. Configuration validation bounds each value.
The local provider requires a literal loopback IP. External requests require
HTTPS, reject URL credentials/query/fragment, reject loopback, and do not follow
redirects. Provider responses are size-limited to 64 KiB and must contain one
non-empty chat choice.

## Assistant response contract

The model must return one JSON `ModelDraft` with exactly `summary`,
`summary_evidence`, `possible_causes`, `further_data`, and `suggestions`.
Possible causes are classified as `evidence_based_inference` or
`unverified_hypothesis`. Every inference and any non-empty-data summary must
cite exact references in the current evidence bundle. The host rejects unknown
references and creates the confirmed-fact list independently from storage
observations. The provider receives no tools or function schemas.

## Cancellation and errors

The HTTP client applies connect and request timeouts, disables redirects,
caps response bodies, and checks cancellation while sending and reading. Error
types intentionally omit API keys, request bodies, and transport debug output.
Connection tests contain no TraceLens observations. Provider configuration is
currently session-local to the desktop UI. Credentials are stored separately
through the Windows platform adapter.

## Extension point

Future provider implementations can implement `AiProvider` without receiving
database access. They must preserve the cancellation contract, bounded
responses, strict report validation, explicit external-data authorization, and
secret redaction. No other remote provider is included in P12.
