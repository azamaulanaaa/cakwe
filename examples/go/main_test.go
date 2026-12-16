package main

import (
	"bytes"
	"errors"
	"testing"
)

func TestRun(t *testing.T) {
	var buf bytes.Buffer
	if err := run(&buf); err != nil {
		t.Fatalf("run() error = %v", err)
	}

	want := "Hello, cakwe from Go!\nwords in greeting: 4\n"
	if got := buf.String(); got != want {
		t.Errorf("run() wrote %q, want %q", got, want)
	}
}

var errWriteFailed = errors.New("write failed")

func TestRunReportsWriteError(t *testing.T) {
	if err := run(errorWriter{}); !errors.Is(err, errWriteFailed) {
		t.Fatalf("run() error = %v, want %v", err, errWriteFailed)
	}
}

// errorWriter fails every write.
type errorWriter struct{}

func (errorWriter) Write([]byte) (int, error) {
	return 0, errWriteFailed
}
