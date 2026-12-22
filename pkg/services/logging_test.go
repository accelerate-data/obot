package services

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
)

func TestSlogHookMirrorGating(t *testing.T) {
	tests := []struct {
		name        string
		mirrorOn    bool
		level       logrus.Level
		wantContain string
		wantEmpty   bool
	}{
		{
			name:        "info is mirrored when enabled",
			mirrorOn:    true,
			level:       logrus.InfoLevel,
			wantContain: "http request completed",
		},
		{
			name:      "info is dropped when disabled",
			mirrorOn:  false,
			level:     logrus.InfoLevel,
			wantEmpty: true,
		},
		{
			name:      "trace stays filtered by slog level when enabled",
			mirrorOn:  true,
			level:     logrus.TraceLevel,
			wantEmpty: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			originalLogger := slog.Default()
			originalMirror := logrusSlogMirrorEnabled.Swap(tt.mirrorOn)
			t.Cleanup(func() {
				slog.SetDefault(originalLogger)
				logrusSlogMirrorEnabled.Store(originalMirror)
			})

			handler := slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo})
			slog.SetDefault(slog.New(handler))

			entry := &logrus.Entry{
				Logger:  logrus.New(),
				Time:    time.Now(),
				Level:   tt.level,
				Message: "http request completed",
			}
			if err := (slogHook{}).Fire(entry); err != nil {
				t.Fatalf("Fire() error = %v", err)
			}

			out := buf.String()
			if tt.wantEmpty {
				if out != "" {
					t.Fatalf("expected no output, got %q", out)
				}
				return
			}
			if !strings.Contains(out, tt.wantContain) {
				t.Fatalf("expected output to contain %q, got %q", tt.wantContain, out)
			}
		})
	}
}
