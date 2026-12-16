package greeting_test

import (
	"testing"

	"github.com/azamaulanaaa/cakwe/examples/go/greeting"
)

func TestText(t *testing.T) {
	if got, want := greeting.Text("cakwe"), "Hello, cakwe from Go!"; got != want {
		t.Errorf("Text(%q) = %q, want %q", "cakwe", got, want)
	}
}

func TestCountWords(t *testing.T) {
	tests := []struct {
		name string
		text string
		want int
	}{
		{name: "empty", text: "", want: 0},
		{name: "separators only", text: " ,.- ", want: 0},
		{name: "one word", text: "go", want: 1},
		{name: "spaces", text: "hello from go", want: 3},
		{name: "punctuation separates", text: "a, b!", want: 2},
		{name: "digits are words", text: "0.14.1", want: 3},
		{name: "mixed", text: "go 1.24 rocks!", want: 4},
		{name: "newlines", text: "first\nsecond\tthird", want: 3},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := greeting.CountWords(tt.text); got != tt.want {
				t.Errorf("CountWords(%q) = %d, want %d", tt.text, got, tt.want)
			}
		})
	}
}
