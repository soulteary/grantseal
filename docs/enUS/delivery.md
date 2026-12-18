# Offline license delivery

[中文文档](../zhCN/delivery.md) · [CLI guide](./README.md) · [Example manifest](../../examples/batch.json)

Run the following from a fresh checkout on an issuer workstation. Use a test
ML-DSA-65 key for the examples. If the candidate quick start already created
that key, skip key generation. Keep Ed25519 keys in a separate directory.
`renew` keeps the original suite. Specify `-algorithm` for any suite other than ML-DSA-65 and choose a policy that accepts it.
For example, use `-algorithm ed25519 -policy legacy-only` for a legacy subscription.
To move an active Ed25519 license to v3, follow the [migration guide](migration.md).
Set your own commercial terms and dates before issuing real licenses.

## Check the order

```bash
go build -o ./license-tool ./cmd/license-tool
./license-tool lint -json -config examples/issue-config.json
./license-tool keygen -key-id k1 -out-dir ./_keys
```

`lint` and `issue` use the same preflight. Lint needs no key and emits no
license. Both accept `-covered-max-version` and `-request`. Version bounds
use three-part SemVer. Inverted ranges and a post-maintenance ceiling below
the minimum are errors. Redundant settings such as a ceiling without a
maintenance date produce lint warnings. Unknown fields are rejected.

## Bind a device

In a deployed client, call `fingerprint.NewDeviceRequest(productID, namespace)`
and save its JSON. Send only this file to the issuer. The example below uses
one workstation for both roles. Only the issuer holds the private key. A
machine without sufficient stable fingerprint inputs cannot generate this request.

```bash
./license-tool request -product acme-app -out device.request
./license-tool lint -json -config examples/issue-config.json -request device.request
./license-tool issue -config examples/issue-config.json -request device.request \
  -key ./_keys/k1-private.key -out bound.lic
./license-tool verify -json -license bound.lic -pubkey ./_keys/k1-public.key \
  -product acme-app -version 1.4.0 \
  -device "$(./license-tool fingerprint -namespace acme-app)"
```

Request format v1 contains `schema_version`, `product_id`, `product_namespace`
and a complete versioned `fingerprint`. Treat the request as unsigned customer
input and review it against the order. Keep it private. Entitlements come
from the issuer configuration. A different product, a short support code or
an existing binding causes rejection. A request creates a single-device
binding. Use the same namespace during verification, defaulting to product ID.
The default signed license uses a v3 envelope with schema 2 claims.

## Issue a batch

```bash
mkdir -p examples/out
./license-tool batch -json -manifest examples/batch.json \
  -key ./_keys/k1-private.key -out-dir examples/out/delivery
```

Each item names a `config`, an optional `request` and a unique `out` filename.
Resolve inputs relative to the manifest directory. For a bound item use, for
example, `{"config":"issue-config.json","request":"station.request","out":"station.lic"}`.
Keep the manifest and its inputs together. A batch uses a single key ID,
allows up to 1,000 items and has a 1 MiB manifest limit. Omit `license_id`
to generate one per order. Explicit IDs must be unique within the batch.

Use a fresh output directory under an existing parent. All orders are checked
before the key is read. Files are staged in a sibling directory and published
by rename. If a directory sync or summary write fails after publication,
check the destination before retrying.

## Extend a subscription and compare changes

```bash
./license-tool renew -license examples/out/delivery/subscription.lic \
  -pubkey ./_keys/k1-public.key -key ./_keys/k1-private.key -key-id k1 \
  -expires-at 2100-01-01T00:00:00Z -out examples/out/renewed.lic
./license-tool diff -json -old examples/out/delivery/subscription.lic \
  -new examples/out/renewed.lic -pubkey ./_keys/k1-public.key
./license-tool verify -json -license examples/out/renewed.lic \
  -pubkey ./_keys/k1-public.key -product acme-app -version 1.4.0
```

Renewal accepts active and expired subscriptions. The new expiry must be
later than both now and the old expiry. The command verifies the source
signature, retains the license ID, serial, customer, device, limits, features
and version terms, and updates issuance and expiry. An elapsed `not_before`
is cleared. Future activation dates are kept. Extending a subscription leaves
its maintenance date untouched. The same revocation ID applies to both copies.
Review the order and revocation records before renewing.

To rotate keys, supply the original public key to `renew` and sign with the
new `-key` and `-key-id`. Pass the new public key to `diff -new-pubkey`.
Each change contains `field`, `old` and `new`, sorted by top-level field.
A missing value is `null`. Both an empty diff and a non-empty diff exit 0.
Diff checks signatures and static structure. Use `verify` to decide whether
an installed product may use the license.

## JSON and exit status

Use `./license-tool algorithms -json` to read `default_algorithm` and `default_policy`.
Pass `-json` first to commands such as `version`, `verify`, `lint`, `batch` or `diff` to get
one JSON object on stdout. Diagnostics go to stderr. The existing plain text
remains the default. A valid or grace result has `code=LICENSE_OK`.
In verified results `remaining_days` is 0 after expiry in grace and -1 for
lifetime licenses. Errors use `status=invalid` and a stable `LICENSE_*` code
where available, otherwise `CLI_USAGE` or `CLI_ERROR`. Exit 2 covers invalid
arguments and issuer input. Exit 1 covers I/O, signing and license rejection.
Help and success exit 0.

## Single-key Go integrations

Import `github.com/soulteary/grantseal/v2/pkg/license`. Pass the trusted
public key text, including its v3 suite tag. Supply `DeviceFingerprint` for bound licenses.
This example checks an unbound license for product version `1.4.0` without a revocation list.
For mandatory revocation checks, [configure a manager with `WithRequiredRevocation`](offline-policy.md).

```go
func authorize(path, publicKey string) error {
    result, err := license.VerifyFile(path, license.Config{
        ProductID: "acme-app", Version: "1.4.0",
        KeyID: "k1", PublicKey: publicKey,
        EditionFeatures: map[license.Edition][]string{
            license.EditionProfessional: {"core", "robot_control"},
        },
    })
    if err != nil {
        return err
    }
    return result.RequireFeature("robot_control")
}
```

For a long-lived manager, pass the same map to `license.WithEditionFeatures`.
A configured edition replaces its built-in baseline. An empty list clears
that baseline. Unspecified editions retain their defaults. Explicit signed
features are always added. Configure this map from trusted application
settings. The option takes a snapshot. Use `result.Features()` to display
the effective list. The CLI uses the built-in defaults.
