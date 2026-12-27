package main

import "testing"

func TestProbeRejectsArbitraryInput(t *testing.T) {
	for _, args := range [][]string{nil, {"sh"}, {"memory", "99999"}, {"memory", "1"}, {"processes", "99999"}, {"processes", "0"}, {"hold", "extra"}, {"serve", "80"}, {"serve", "99999"}} {
		if run(args) == nil {
			t.Fatalf("accepted unsafe fixture args %q", args)
		}
	}
}
