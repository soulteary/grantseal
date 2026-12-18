package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/soulteary/grantseal/v2/pkg/license"
)

func TestClientDefaults(t *testing.T) {
	t.Setenv("PUBKEY", "")
	for _, tc := range []struct {
		name string
		want int
	}{{"ml-dsa-65", 0}, {"hybrid", 0}, {"ed25519", 1}} {
		t.Run(tc.name, func(t *testing.T) {
			var v struct {
				KeyID     string    `json:"key_id"`
				PublicKey string    `json:"public_key"`
				Now       time.Time `json:"verification_time"`
				Product   string    `json:"product_id"`
				License   struct {
					Envelope json.RawMessage `json:"envelope"`
				} `json:"license"`
			}
			data, err := os.ReadFile(filepath.Join("..", "..", "pkg", "license", "testdata", "v3", tc.name+".json"))
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(data, &v); err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(t.TempDir(), "test.lic")
			if err := os.WriteFile(file, v.License.Envelope, 0o600); err != nil {
				t.Fatal(err)
			}
			args := []string{"-license", file, "-key-id", v.KeyID, "-product", v.Product}
			clock := license.FixedClock{T: v.Now}
			check := func(want int, extra ...string) {
				t.Helper()
				if got := run(append(args, extra...), clock); got != want {
					t.Fatalf("exit %d, want %d", got, want)
				}
			}
			check(2)
			check(2, "-pubkey", "invalid")
			check(tc.want, "-pubkey", v.PublicKey)
			t.Setenv("PUBKEY", v.PublicKey)
			check(tc.want)
			check(1, "-product", "wrong")
			check(0, "-help")
			check(2, "-unknown")
		})
	}
}
