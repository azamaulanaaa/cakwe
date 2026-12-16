// Package greeting formats the cakwe Go example greeting and counts
// its words.
package greeting

import "fmt"

// Text returns the greeting for name.
func Text(name string) string {
	return fmt.Sprintf("Hello, %s from Go!", name)
}

// CountWords returns the number of words in text.
//
// A word is a continuous run of ASCII letters and digits. Every other
// byte (spaces, punctuation, newlines) separates words.
//
// For example, "a, b!" has two words and "0.14.1" has three.
func CountWords(text string) int {
	count := 0
	inWord := false
	for i := 0; i < len(text); i++ {
		word := isWordByte(text[i])
		if word && !inWord {
			count++
		}
		inWord = word
	}
	return count
}

// isWordByte reports whether b can be part of a word.
func isWordByte(b byte) bool {
	return '0' <= b && b <= '9' ||
		'a' <= b && b <= 'z' ||
		'A' <= b && b <= 'Z'
}
