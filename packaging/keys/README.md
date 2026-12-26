# Release publisher keys

Use public keys from an independently authenticated source tag. The
[release guide](../../docs/release.md#verify-the-release-tag) explains
how to verify that tag and build the release verifier.

| Public file | Purpose |
| --- | --- |
| `kernel-publisher.pub` | Authenticate signed kernel bundles for the `cpu` and `gpu` kernel configurations. |
| `image-publisher.pub` | Authenticate the signed `debian` image. |
| `release-publisher.pub` | Authenticate `SHA256SUMS.sig` before installing any release asset. |

Each key contains Ed25519 and ML-DSA-65 public keys. Release sources carry
all three public key files. Development sources can lack these files.
A local source install can sign its own artifacts.

The maintainer keeps the private keys offline and separate. The SSH key that
authenticates the source tag serves a different purpose.
