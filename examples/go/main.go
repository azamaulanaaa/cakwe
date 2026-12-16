// Command cakwe-go-example prints a greeting and counts its words.
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/azamaulanaaa/cakwe/examples/go/greeting"
)

func main() {
	if err := run(os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "cakwe-go-example:", err)
		os.Exit(1)
	}
}

// run writes the greeting and its word count to w.
func run(w io.Writer) error {
	text := greeting.Text("cakwe")
	_, err := fmt.Fprintf(w, "%s\nwords in greeting: %d\n", text, greeting.CountWords(text))
	if err != nil {
		return fmt.Errorf("write greeting: %w", err)
	}
	return nil
}
