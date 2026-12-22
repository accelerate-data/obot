# 2026-12-22: Single delivery for logrus logs

- **Status:** Proposed
- **Date:** 2026-12-22
- **Supersedes:** None
- **Superseded by:** None

## Related issues

- [VD-9181](https://linear.app/acceleratedata/issue/VD-9181/local-test-logs-default-live-view-is-filled) — local test logs default live view is filled (duplicate log records in OTLP and container stdout).

## Related ODPs

None.

## Context

Obot emits logs through two paths. Application code logs through `log/slog` (installed by `logger.Setup`), while dependencies (nah, kinm, gorm) and HTTP access logs use `logrus.StandardLogger`.

`SetupLogBridges` silences logrus's direct output and installs `slogHook`, which re-emits every logrus entry through the slog default so dependencies reach container stdout. Separately, `pkg/otel.New` attaches the `otellogrus` hook to the standard logrus logger when an OTel log exporter is installed (for example `OTEL_LOGS_EXPORTER=otlp` or `OTEL_EXPORTER_OTLP_ENDPOINT`). With both paths active, every logrus record is delivered twice: once to OTLP and once to stdout through slog. In Studio, the OTLP copy is shown in the live log view and the stdout copy is collected from the container, so each access or dependency log appears twice.

## Decision

Logrus-derived records have one delivery path:

- When a real OTel log exporter is installed, `pkg/otel.New` attaches the `otellogrus` hook and reports `Otel.LogsExported() == true`. `services.New` then disables the logrus-to-slog mirror (`setLogrusSlogMirrorEnabled(false)`), so those records reach OTLP only and keep their trace context.
- When no OTel log exporter is installed (`exportEnabled` is false or `autoexport.IsNoneLogExporter` reports none), no OTLP hook is attached and the logrus-to-slog mirror stays enabled, so records continue to reach stdout.
- Application `slog` records are unaffected: they always go to stdout and are never mirrored into OTLP.
- Mirror gating only controls delivery. It does not filter by level; trace and debug records remain available for callers and downstream UI filtering.

## Rationale

Disabling the stdout mirror when OTLP export is active removes the duplicate while preserving trace/log correlation on the single OTLP record. Keeping the mirror as the default fallback preserves stdout logging for deployments without OTLP log export and for early startup before `services.New` runs. Filtering logrus at the source by level would hide trace/debug records that a backend such as Studio may choose to display.

## Consequences

- With OTel log export active, logrus-derived records (including HTTP access logs and dependency logs) are absent from container stdout; operators reading stdout directly see only application slog records plus OTLP-export failures.
- OTel captures logrus records only through the `otellogrus` hook while `logsExported` is true. If export configuration is absent, OTLP has no logrus records.
- The mirror flag is process-wide and set once during service construction; tests must save and restore both the slog default and the flag.

## References

- `pkg/otel/otel.go` — `newLoggerProvider`, `Otel.LogsExported`, conditional `otellogrus` hook attachment
- `pkg/services/logging.go` — `SetupLogBridges`, `slogHook.Fire`, mirror flag
- `pkg/services/config.go` — `services.New` toggles the mirror after `otel.New`
- `pkg/otel/otel_test.go`, `pkg/services/logging_test.go`
