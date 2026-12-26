# Executor Result Contract

NITO executors are asynchronous callables registered for an agent. They receive
the selected `Agent` and current `Task`, and return either an
`ExecutionResult` model or a dictionary that can be validated as one.

## Standard fields

- `success`: boolean; defaults to `true`. A false value fails the task.
- `summary`: optional human-readable outcome or failure explanation.
- `output`: structured JSON-compatible output produced by the executor.
- `artifacts`: list of output references. Each artifact has a non-empty
  `name` and `kind`, plus optional `location`, `media_type`, and metadata.
- `metadata`: executor-defined JSON-compatible metadata.

## Compatibility

Additional top-level fields are accepted and preserved. This allows existing
executors to keep returning dictionaries while migrating to the standard fields.
Artifact objects are strict and reject unknown fields to keep their shape
predictable.

The Execution Engine validates every executor response before persisting it.
Malformed responses and responses with `success: false` are recorded as failed
task executions; successful validated responses are stored in task results and
execution history.
