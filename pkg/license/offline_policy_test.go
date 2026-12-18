package license_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/soulteary/grantseal/v2/pkg/license"
)

// Both public fixtures contain the same order as the historical v2 license.
// Their signed revocation lists deliberately revoke it. Neither a successful
// signature check nor a matching replacement should restore access.
func TestOfflinePolicyDocumentation(t *testing.T) {
	for _, lang := range []string{"enUS", "zhCN"} {
		t.Run(lang, func(t *testing.T) {
			doc, err := os.ReadFile(filepath.Join("..", "..", "docs", lang, "offline-policy.md"))
			requirePQ(t, err)
			_, rest, found := strings.Cut(strings.ReplaceAll(string(doc), "\r\n", "\n"), "```json\n")
			raw, _, closed := strings.Cut(rest, "```")
			if !found || !closed {
				t.Fatal("missing policy example")
			}
			policy, err := license.ParseSignaturePolicyJSON([]byte(raw))
			requirePQ(t, err)
			old := readInteropPair(t, "ed25519")
			for _, name := range []string{"ml-dsa-65", "hybrid"} {
				next := readInteropPair(t, name)
				keys := trustedRing(t, old)
				requirePQ(t, keys.AddEncodedKey(license.KeyEntry{KeyID: next.KeyID, Enabled: true}, next.PublicKey))
				listKeys := trustedRing(t, next)
				const listID, floor = "fixture-revocations", 7
				rp := license.RevocationPolicy{StateStore: license.NewMemRevocationStateStore()}.WithList(listID, floor)
				provider, err := license.LoadRevocationListWithSignaturePolicy(listKeys, next.Revocation.Envelope, next.Now, rp, policy)
				requirePQ(t, err)
				m := license.NewManager(keys, license.WithClock(license.FixedClock{T: next.Now}),
					license.WithSignaturePolicy(policy), license.WithRevocation(provider),
					license.WithRequiredRevocation(listID, floor))
				ctx := license.ValidationContext{ProductID: old.ProductID}
				if _, err := m.CheckMigration(old.License.Envelope, next.License.Envelope, ctx); !errors.Is(err, license.ErrRevoked) {
					t.Fatalf("%s migration: %v", name, err)
				}
				if result, err := m.Validate(next.License.Envelope, ctx); result.Valid() || !errors.Is(err, license.ErrRevoked) {
					t.Fatalf("%s authorization: %v", name, err)
				}
			}
		})
	}
}
