# Verify a release

Use this guide to check a download before you install it. To build Scuro yourself, follow the [source installation](getting-started.md#quick-start-from-source).

There are two ways. Both start from the maintainer's SSH key.

| Way | What it needs | What it confirms |
|---|---|---|
| [Check the download](#check-the-download) | OpenSSH | The maintainer signed the list of files, and your file matches it. |
| [Verify the release tag](#verify-the-release-tag) | Git, OpenSSH, Make and Go | The same, with a verifier that you build from the signed source. It also requires both the Ed25519 and the ML-DSA-65 signature of the list. |

## Get the signing key

One SSH key signs the release tags and the list of checksums. [Release signing key](https://scuro.io/#guides-key)
on Scuro.io shows the public key and its fingerprint. The website and the downloads are in
different places, so a change to one of them does not change the other.

Save the public key as `scuro-tag-signing.pub` in the directory of your downloads. Then show
its fingerprint:

```sh
ssh-keygen -lf scuro-tag-signing.pub
```

Continue only if it is the fingerprint on Scuro.io.

## Check the download

Keep your package or archive and `SHA256SUMS` in the same directory with their
original file names. Download the signature for the check you plan to run.

- For the OpenSSH check below, download `SHA256SUMS.sshsig`.
- For the [verifier built from the signed tag](#verify-the-release-tag), download
  `SHA256SUMS.sig`.

Run the OpenSSH check in the download directory.

```sh
printf 'frizzoot %s\n' "$(cat scuro-tag-signing.pub)" > scuro-signers &&
ssh-keygen -Y verify -f scuro-signers -I frizzoot -n scuro-release \
  -s SHA256SUMS.sshsig < SHA256SUMS &&
sha256sum -c --ignore-missing SHA256SUMS
```

A good result prints `Good "scuro-release" signature` and `OK` for each downloaded file. If it
prints anything else, do not install the file. Download it again from the release page.

Then install the [package](getting-started.md#quick-start-from-a-package) or the
[archive](getting-started.md#quick-start-from-the-archive).

## Verify the release tag

This way checks the source first, then builds the verifier from it. Start in the directory of your
downloads, which holds `scuro-tag-signing.pub`. Use the tag of the release that you downloaded in
place of the example tag. The commands make a source checkout in that directory and verify the tag
before they check out the code:

```sh
tag=v0.1.0-alpha.4 &&
download_dir=$(pwd -P) &&
tag_signers="$download_dir/scuro-signers" &&
printf 'frizzoot %s\n' "$(cat "$download_dir/scuro-tag-signing.pub")" > "$tag_signers" &&
git clone --no-checkout https://github.com/frizzoot/Scuro.git "$download_dir/Scuro" &&
git -C "$download_dir/Scuro" -c gpg.format=ssh \
  -c gpg.ssh.allowedSignersFile="$tag_signers" verify-tag "refs/tags/$tag" &&
git -C "$download_dir/Scuro" checkout --detach "refs/tags/$tag" &&
make -C "$download_dir/Scuro" bin/scuro &&
SCURO_VERIFIER="$download_dir/Scuro/bin/scuro" &&
SCURO_RELEASE_PUB="$download_dir/Scuro/packaging/keys/release-publisher.pub" &&
test -s "$SCURO_RELEASE_PUB"
```

The verified tag authenticates the source of the verifier and the release publisher key. In the same
terminal, check the file that you downloaded. This needs `SHA256SUMS.sig` from the release:

```sh
"$SCURO_VERIFIER" release verify -key "$SCURO_RELEASE_PUB" \
  -sums SHA256SUMS -signature SHA256SUMS.sig 'REPLACE_WITH_EXACT_DOWNLOADED_FILENAME'
```
