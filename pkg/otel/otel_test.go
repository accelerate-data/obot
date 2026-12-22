package otel

import (
	"context"
	"testing"

	"go.opentelemetry.io/otel/sdk/resource"
)

func TestNewLoggerProviderReportsWhetherRealExporterIsInstalled(t *testing.T) {
	tests := []struct {
		name           string
		exportEnabled  bool
		env            map[string]string
		wantLogsExport bool
	}{
		{
			name:           "export disabled",
			exportEnabled:  false,
			wantLogsExport: false,
		},
		{
			name:          "logs exporter set to none",
			exportEnabled: true,
			env: map[string]string{
				"OTEL_EXPORTER_OTLP_ENDPOINT": "http://localhost:4318",
				"OTEL_LOGS_EXPORTER":          "none",
			},
			wantLogsExport: false,
		},
		{
			name:          "logs exporter set to otlp",
			exportEnabled: true,
			env: map[string]string{
				"OTEL_EXPORTER_OTLP_ENDPOINT": "http://localhost:4318",
				"OTEL_LOGS_EXPORTER":          "otlp",
			},
			wantLogsExport: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for k, v := range tt.env {
				t.Setenv(k, v)
			}

			provider, logsExported, err := newLoggerProvider(context.Background(), resource.Empty(), tt.exportEnabled)
			if err != nil {
				t.Fatalf("newLoggerProvider() error = %v", err)
			}
			t.Cleanup(func() {
				if err := provider.Shutdown(context.Background()); err != nil {
					t.Errorf("provider.Shutdown() error = %v", err)
				}
			})

			if logsExported != tt.wantLogsExport {
				t.Fatalf("newLoggerProvider() logsExported = %v, want %v", logsExported, tt.wantLogsExport)
			}
		})
	}
}
