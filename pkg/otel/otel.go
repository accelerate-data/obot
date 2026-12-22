package otel

import (
	"context"
	"errors"
	"os"
	"strings"

	"github.com/obot-platform/obot/pkg/version"
	"github.com/sirupsen/logrus"
	"go.opentelemetry.io/contrib/bridges/otellogrus"
	"go.opentelemetry.io/contrib/exporters/autoexport"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/log"
	"go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	"go.opentelemetry.io/otel/sdk/trace"
)

type Otel struct {
	shutdown     []func(context.Context) error
	logsExported bool
}

func (s *Otel) Shutdown(ctx context.Context) error {
	var err error
	for _, fn := range s.shutdown {
		err = errors.Join(err, fn(ctx))
	}
	return err
}

// LogsExported reports whether a real OTel log exporter is installed. When it
// is, logrus records go to OTLP and must not also be mirrored to stdout.
func (s *Otel) LogsExported() bool {
	return s.logsExported
}

// NewOtel bootstraps the OpenTelemetry pipeline using the autoexport package.
// All configuration is driven by standard OTEL environment variables
// (e.g. OTEL_EXPORTER_OTLP_ENDPOINT, OTEL_EXPORTER_OTLP_PROTOCOL,
// OTEL_TRACES_SAMPLER, OTEL_TRACES_SAMPLER_ARG, etc.).
// If it does not return an error, make sure to call Shutdown for proper cleanup.
func New(ctx context.Context) (o *Otel, err error) {
	resource, err := resource.New(ctx, resource.WithAttributes(
		attribute.Key("service.name").String("obot"),
		attribute.Key("service.version").String(version.Get().String()),
	))
	if err != nil {
		return nil, err
	}

	o = new(Otel)
	defer func() {
		if err != nil {
			err = errors.Join(err, o.Shutdown(context.Background()))
		}
	}()

	exportEnabled := otelExportEnabled()

	// Set up propagator.
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))

	// Set up trace provider.
	tracerProvider, err := newTracerProvider(ctx, resource, exportEnabled)
	if err != nil {
		return
	}
	o.shutdown = append(o.shutdown, tracerProvider.Shutdown)
	otel.SetTracerProvider(tracerProvider)

	// Set up meter provider.
	meterProvider, err := newMeterProvider(ctx, resource, exportEnabled)
	if err != nil {
		return
	}
	o.shutdown = append(o.shutdown, meterProvider.Shutdown)
	otel.SetMeterProvider(meterProvider)

	// Set up logger provider.
	loggerProvider, logsExported, err := newLoggerProvider(ctx, resource, exportEnabled)
	if err != nil {
		return
	}
	o.shutdown = append(o.shutdown, loggerProvider.Shutdown)
	o.logsExported = logsExported
	otel.SetLoggerProvider(loggerProvider)

	// Bridge logrus into the provider only when a real exporter is installed. A
	// LoggerProvider on its own exports nothing: without a hook the process
	// emits zero OTLP log records even with OTEL_LOGS_EXPORTER=otlp set.
	// Application logs use slog (see logger/log.go), not logrus; logrus carries
	// dependency logs (nah, kinm, gorm) and HTTP access logs. Entries logged
	// with a context carry that context's span, so trace/log correlation works
	// for request-scoped logs. When no exporter is installed, services leaves
	// the logrus-to-slog mirror on so these records keep reaching stdout.
	if logsExported {
		logrus.AddHook(otellogrus.NewHook(
			"github.com/obot-platform/obot",
			otellogrus.WithLoggerProvider(loggerProvider),
		))
	}

	return
}

// otelExportEnabled returns true if any standard OTEL environment variable
// that implies exporting is set.
func otelExportEnabled() bool {
	for _, k := range []string{
		"OTEL_TRACES_EXPORTER",
		"OTEL_METRICS_EXPORTER",
		"OTEL_LOGS_EXPORTER",
		"OTEL_EXPORTER_OTLP_ENDPOINT",
		"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
		"OTEL_EXPORTER_OTLP_METRICS_ENDPOINT",
		"OTEL_EXPORTER_OTLP_LOGS_ENDPOINT",
	} {
		if strings.TrimSpace(os.Getenv(k)) != "" {
			return true
		}
	}
	return false
}

func newTracerProvider(ctx context.Context, resource *resource.Resource, exportEnabled bool) (*trace.TracerProvider, error) {
	providerOpts := []trace.TracerProviderOption{trace.WithResource(resource)}

	if !exportEnabled {
		return trace.NewTracerProvider(providerOpts...), nil
	}

	exporter, err := autoexport.NewSpanExporter(ctx)
	if err != nil {
		return nil, err
	}
	if autoexport.IsNoneSpanExporter(exporter) {
		return trace.NewTracerProvider(providerOpts...), nil
	}

	providerOpts = append(providerOpts, trace.WithBatcher(exporter))
	return trace.NewTracerProvider(providerOpts...), nil
}

func newMeterProvider(ctx context.Context, resource *resource.Resource, exportEnabled bool) (*metric.MeterProvider, error) {
	providerOpts := []metric.Option{metric.WithResource(resource)}

	if !exportEnabled {
		return metric.NewMeterProvider(providerOpts...), nil
	}

	reader, err := autoexport.NewMetricReader(ctx)
	if err != nil {
		return nil, err
	}
	if autoexport.IsNoneMetricReader(reader) {
		return metric.NewMeterProvider(providerOpts...), nil
	}

	providerOpts = append(providerOpts, metric.WithReader(reader))
	return metric.NewMeterProvider(providerOpts...), nil
}

func newLoggerProvider(ctx context.Context, resource *resource.Resource, exportEnabled bool) (*log.LoggerProvider, bool, error) {
	providerOpts := []log.LoggerProviderOption{log.WithResource(resource)}

	if !exportEnabled {
		return log.NewLoggerProvider(providerOpts...), false, nil
	}

	exporter, err := autoexport.NewLogExporter(ctx)
	if err != nil {
		return nil, false, err
	}
	if autoexport.IsNoneLogExporter(exporter) {
		return log.NewLoggerProvider(providerOpts...), false, nil
	}

	providerOpts = append(providerOpts, log.WithProcessor(log.NewBatchProcessor(exporter)))
	return log.NewLoggerProvider(providerOpts...), true, nil
}
