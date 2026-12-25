package main

import (
	"fmt"
	"io"
	"strings"
)

type level string

const (
	ok   level = "ok"
	fix  level = "FIX"  // the verifier refuses this
	note level = "note" // works now, but needed later or worth knowing
)

type finding struct {
	level level
	text  string
}

// report collects findings. It must never contain a token, a key or a person's name, so that it can be shared.
type report struct{ findings []finding }

func (r *report) add(l level, format string, args ...any) {
	r.findings = append(r.findings, finding{l, fmt.Sprintf(format, args...)})
}

// check records good if the condition holds and otherwise how to fix it.
func (r *report) check(condition bool, good, bad string, args ...any) bool {
	if condition {
		r.add(ok, "%s", good)
	} else {
		r.add(fix, bad, args...)
	}
	return condition
}

func (r *report) fixes() int {
	n := 0
	for _, f := range r.findings {
		if f.level == fix {
			n++
		}
	}
	return n
}

func (r *report) print(w io.Writer) {
	for _, f := range r.findings {
		fmt.Fprintf(w, "  %-4s  %s\n", f.level, strings.ReplaceAll(f.text, "\n", "\n        "))
	}
}
