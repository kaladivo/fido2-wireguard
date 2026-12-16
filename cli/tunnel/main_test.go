package main

import (
	"testing"
	"time"
)

func TestDeadline(t *testing.T) {
	now := time.Unix(1000, 0)
	for _, tc := range []struct {
		raw   string
		valid bool
	}{
		{"1300", true}, {"1301", false}, {"1000", false}, {"oops", false}, {"1001", true},
	} {
		_, err := deadline(tc.raw, now)
		if (err == nil) != tc.valid {
			t.Errorf("deadline(%q) error %v", tc.raw, err)
		}
	}
}
