package logger

import (
	"bytes"
	"strings"
	"testing"
)

func TestNewLogger(t *testing.T) {
	t.Run("json format and debug level", func(t *testing.T) {
		var buf bytes.Buffer
		l, err := New(Config{
			Level:     "debug",
			Format:    "json",
			AddSource: true,
			Output:    &buf,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		l.Debug("hello", "k", "v")
		out := buf.String()
		if !strings.Contains(out, `"msg":"hello"`) || !strings.Contains(out, `"source"`) {
			t.Fatalf("unexpected log output: %s", out)
		}
	})

	t.Run("text format and warning alias", func(t *testing.T) {
		var buf bytes.Buffer
		l, err := New(Config{
			Level:  "warning",
			Format: "text",
			Output: &buf,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		l.Info("should be filtered")
		l.Warn("should appear")
		out := buf.String()
		if strings.Contains(out, "should be filtered") {
			t.Fatalf("expected info log to be filtered, got: %s", out)
		}
		if !strings.Contains(out, "should appear") {
			t.Fatalf("expected warn log, got: %s", out)
		}
	})

	t.Run("invalid level and format", func(t *testing.T) {
		if _, err := New(Config{Level: "verbose"}); err == nil {
			t.Fatal("expected error for invalid level")
		}
		if _, err := New(Config{Level: "info", Format: "xml"}); err == nil {
			t.Fatal("expected error for invalid format")
		}
	})
}
