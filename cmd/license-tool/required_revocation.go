package main

import (
	"flag"
	"strconv"
	"strings"

	"github.com/soulteary/grantseal/v2/pkg/license"
)

type listRequirement struct {
	id        string
	min       uint64
	statePath string
	initState bool
	readOnly  bool
}

// These flags are client settings. Reject repeated or conflicting selections.
func listFlags(fs *flag.FlagSet) *listRequirement {
	r := listRequirement{readOnly: fs.Name() == "migrate-check"}
	stateFlag := func(initialize bool) func(string) error {
		return func(path string) error {
			if r.statePath != "" || strings.TrimSpace(path) == "" {
				return usageErrorf("choose one non-empty revocation state path")
			}
			r.statePath, r.initState = path, initialize
			return nil
		}
	}
	if r.readOnly {
		fs.Func("revocation-state", "compare with a saved signed list without modifying it", stateFlag(false))
	} else {
		fs.Func("init-revocation-state", "create a new replay checkpoint from the verified list (once)", stateFlag(true))
		fs.Func("revocation-state", "require and advance an existing signed list checkpoint", stateFlag(false))
	}
	requirement := " (required with a checkpoint)"
	if r.readOnly {
		requirement = " (required)"
	}
	fs.Func("revocation-list-id", "expected list ID paired with -min-revocation-sequence"+requirement, func(s string) error {
		if r.id != "" || s == "" || strings.TrimSpace(s) != s {
			return usageErrorf("expected one non-empty list ID without surrounding whitespace")
		}
		r.id = s
		return nil
	})
	fs.Func("min-revocation-sequence", "positive decimal sequence floor paired with -revocation-list-id"+requirement, func(s string) error {
		n, err := strconv.ParseUint(s, 10, 64)
		if r.min != 0 || err != nil || n == 0 {
			return usageErrorf("expected one positive decimal sequence")
		}
		r.min = n
		return nil
	})
	return &r
}

func (r listRequirement) policy(path string) (license.RevocationPolicy, error) {
	p := license.RevocationPolicy{RequireFresh: true}
	if !r.readOnly && r.statePath == "" && r.id == "" && r.min == 0 {
		return p, nil
	}
	if path == "" || r.id == "" || r.min == 0 {
		return p, usageErrorf("supply -revocation, -revocation-list-id and -min-revocation-sequence together")
	}
	return p.WithList(r.id, r.min), nil
}
