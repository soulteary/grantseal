package main

import (
	"flag"
	"strconv"
	"strings"

	"github.com/soulteary/grantseal/pkg/license"
)

type listRequirement struct {
	id  string
	min uint64
}

// Both flags are client settings. A duplicate cannot replace a stronger floor.
func listFlags(fs *flag.FlagSet) *listRequirement {
	var r listRequirement
	fs.Func("revocation-list-id", "expected signed list ID (pair with -min-revocation-sequence)", func(s string) error {
		if r.id != "" || s == "" || strings.TrimSpace(s) != s {
			return usageErrorf("expected one non-empty list ID without surrounding whitespace")
		}
		r.id = s
		return nil
	})
	fs.Func("min-revocation-sequence", "minimum trusted decimal list sequence (positive)", func(s string) error {
		n, err := strconv.ParseUint(s, 10, 64)
		if r.min != 0 || err != nil || n == 0 {
			return usageErrorf("expected one positive decimal sequence")
		}
		r.min = n
		return nil
	})
	return &r
}

func (r listRequirement) policy(path string, required bool) (license.RevocationPolicy, error) {
	p := license.RevocationPolicy{RequireFresh: true}
	if !required && r.id == "" && r.min == 0 {
		return p, nil
	}
	if path == "" || r.id == "" || r.min == 0 {
		return p, usageErrorf("supply -revocation, -revocation-list-id and -min-revocation-sequence together")
	}
	return p.WithList(r.id, r.min), nil
}
