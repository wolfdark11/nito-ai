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


## Execution timeout

The Execution Engine applies a configurable timeout to every executor call.
The default is 60 seconds; tests and controlled deployments can set a shorter
or longer finite positive value when constructing the engine. Timed-out
executor coroutines are cancelled, and the task and execution-history record
are marked failed. The agent runtime status is returned to `idle` by the
engine's normal cleanup path.


## Retry policy

Retries are disabled by default. An engine may be configured with up to ten
retries, a non-negative initial delay, a backoff factor, and a maximum delay.
Only exceptions explicitly raised as `RetryableExecutionError` and executor
timeouts are retried; validation errors and ordinary executor exceptions fail
immediately. Each attempt receives its own execution-history record. Earlier
failed attempts remain visible if a later attempt succeeds, and exhausting the
retry budget marks the task failed.


## Per-agent task concurrency

The SQLite database enforces at most one task in `queued` or `running`
state for a given agent. The constraint is database-backed, so it also applies
when multiple backend processes attempt to dispatch work concurrently.
Pending tasks may exist for the same agent, but only one can become active at
a time. Terminal task states release the agent's active-task slot.

On startup, NITO checks for legacy databases that already contain multiple
queued or running tasks for one agent. It fails initialization with the
conflicting agent IDs rather than silently cancelling or rewriting task
records. An operator must resolve those existing task conflicts before
restarting the backend.
