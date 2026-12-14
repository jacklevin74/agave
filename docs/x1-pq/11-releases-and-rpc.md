# Releases and RPC transport (SIGAUDIT NC9, phase 16)

Status: **implemented** (signed release manifests, `agave-install` verification under an option) and **design**
(PQ-hybrid TLS in front of RPC). No feature gate: both are local, operator-side choices, and nothing changes unless
the operator passes the option.

## 1. What is open

* `agave-install` downloads releases over HTTPS with web PKI (classical certificates), with no hash on the semver
  path (`install/src/command.rs`). An attacker who can forge the certificate chain of the download host, or who
  controls that host, can serve a binary to every operator who uses `agave-install`.
* JSON-RPC and PubSub are plain HTTP and WebSocket (`rpc/src/rpc_service.rs`, `rpc/src/rpc_pubsub_service.rs`).
* Metrics (InfluxDB) and RPC clients use web PKI.

## 2. ML-DSA-signed release manifests

The release key is an ML-DSA key (any level; ML-DSA-65 or ML-DSA-87 recommended for a long-lived key), separate from
the governance key and from any validator key. `tools/mldsa-cli/src/release.rs`:

* **Manifest** (`mldsa-cli release manifest --release <name> --out <file> FILES...`): plain text, one line per file:

  ```text
  x1-release-manifest v1
  release v4.1.0-x1
  file <sha256 hex> <size> solana-release-x86_64-unknown-linux-gnu.tar.bz2
  ```

* **Signature** (`mldsa-cli release sign --key <release key> --manifest <file>`, written to `<manifest>.sig`): pure
  ML-DSA over the manifest bytes with context `x1-release-manifest-v1`. The context is reserved
  (`RESERVED_SIGNING_CONTEXTS`, the CLI and the JS SDK): `mldsa-cli sign` and the SDK's signing APIs refuse it, so a
  key that also signs arbitrary messages cannot be made to sign a manifest. The file carries the level, the public key
  and the signature, in hex.
* **Key id** (`mldsa-cli release key-id --key <file>`): hex SHA-256 of `x1-release-key-v1 || level || public key`.
  This is what installers pin; publish it out of band (release notes signed by the previous key, the X1 website, and
  the operators' channel).
* **Verify** (`mldsa-cli release verify --manifest <file> --key-id <id> FILES...`): the signature is by the pinned key
  over the manifest, and each file's SHA-256 and size are the listed ones.

### agave-install

`agave-install init --mldsa-release-key <key id> --mldsa-release-url <https base URL> <release>` stores the key id
and the base URL in the install config (`x1_release_key`, `x1_release_url`, written only when set, so existing config
files are unchanged). From then on, `init` and `update` download, next to each release archive `<url>`, the files
`<url>.x1-manifest` and `<url>.x1-manifest.sig`, and install the archive only if:

* the signature verifies (`x1_mldsa_verify`, the validator's verify entry point) with context
  `x1-release-manifest-v1`, by a key whose id is the pinned one;
* the manifest lists the archive's file name with its SHA-256 and size;
* on the semver path, the manifest's `release` line is `v<requested version>` (Review 16 S18: every release's archive
  has the same file name, so without it an older archive with its genuine manifest would pass).

Otherwise nothing is extracted and the command fails. Without the options, `agave-install` behaves as upstream.

* **Where releases come from** (Review 16 S17). The upstream hosts (`github.com/anza-xyz/agave` releases and
  `release.anza.xyz`) carry no X1 manifests, so a pin without `--mldsa-release-url` fails on every path. With it,
  semver releases come from `<base>/v<version>/solana-release-<target>.tar.bz2` and channels from
  `<base>/<channel>/solana-release-<target>.{yml,tar.bz2}`. An X1 host has no release listing: `update` on the semver
  path only re-checks the pinned version; move to a new one with `init <new version>`.
* **Cached releases** (Review 16 S19, Review 17 S3). A verified extraction leaves a marker
  `<data dir>/x1-verified/<release dir name>.<key id>`. The marker is kept outside the extracted tree, so an archive
  installed without a pin cannot ship it, and outside the releases directory, whose directories `gc` takes for
  releases. A release's markers are removed before each extraction, pinned or not. Under a pin, a release directory
  without the marker of the pinned key (left by an unpinned install, or by another key) is treated as absent and
  downloaded and verified again, and nothing without it is activated.
* **The channel path: residual.** The channel's `version.yml` (unsigned) picks the release id, and the manifest is not
  bound to it: a host that can serve files can roll a channel back to an older genuinely signed release. Use the
  semver path for validators; a signed, monotonic channel sequence kept in the config is not built.
* `init` without `--mldsa-release-key` keeps a pinned key and URL (Review 16 nit 4); remove them by editing the
  config file. `init --mldsa-release-key <new id>` without `--mldsa-release-url` keeps the stored URL (Review 17 nit
  1). Manifests and signatures are read up to 1 MiB (nit 5).

Publishing a release: build the archives, `mldsa-cli release manifest` over them, sign it on the machine that holds
the release key, upload `<archive>.x1-manifest` and `<archive>.x1-manifest.sig` next to each archive (one manifest
can list every archive of the release: upload the same two files under each archive's name).

Not covered: the `agave-install` binary itself (bootstrap it from a verified release, or check it with `mldsa-cli
release verify`), and key rotation (pin the new key id with `agave-install init` again).

Tests: `x1-mldsa-cli` `release::tests::signed_manifest_round_trip` (sign, verify, another key, an edited manifest,
another file, the reserved context); `agave-install` `x1_release::tests::verifies_mldsa_cli_release_manifests`
(manifests from `mldsa-cli` verify in the installer; another archive, name, size, key id, an edited manifest and a
signature by another key are refused; Review 16: a manifest of another release is refused when the version is
requested); `command::x1_tests::x1_release_urls_and_verified_cache` (URLs under the base, a cached release used under a
pin only with its key's marker, which a file inside the release tree does not replace, and markers dropped before a
release is extracted again); `config::test::test_save` (config files without the key are unchanged).

## 3. RPC behind a PQ-hybrid TLS terminator

The validator's RPC and PubSub stay plain HTTP / WebSocket. Expose them only through a TLS terminator that offers the
hybrid key exchange `X25519MLKEM768` (the same group the QUIC endpoints use, doc 08):

* bind RPC to loopback or a private interface (`--rpc-bind-address 127.0.0.1`; PubSub follows the RPC address);
* run a terminator on the public interface that forwards HTTPS to the RPC port and WSS to the PubSub port.
  Terminators that offer `X25519MLKEM768`:
  * **nginx or HAProxy built against OpenSSL 3.5 or later**: `X25519MLKEM768` is in OpenSSL's default group list.
    Set it explicitly (`ssl_ecdh_curve X25519MLKEM768:X25519;` in nginx) so that a package built against an older
    OpenSSL fails to start instead of silently falling back;
  * **Caddy, or any Go 1.24+ server**: `X25519MLKEM768` is on by default;
  * **a rustls server with the aws-lc-rs provider**: the prefer-post-quantum provider offers it;
* check the handshake: `openssl s_client -connect <host>:443 -groups X25519MLKEM768` must report
  `Negotiated TLS1.3 group: X25519MLKEM768`;
* to refuse classical-only clients, list only `X25519MLKEM768`. This breaks clients without ML-KEM support, so
  offer it on a separate endpoint first.

What this buys: confidentiality of RPC traffic against harvest-now-decrypt-later. What it does not: the certificate
(web PKI, ECDSA or RSA) still authenticates the server classically, so an attacker who can forge it can impersonate
the endpoint. RPC answers are not signed. A client that needs PQ-authenticated state checks it against ML-DSA
finality (doc 01: RPC `finalized` stops at the latest PQ-final checkpoint) through a node it runs or trusts.
Metrics (InfluxDB) are unchanged: point them at a terminator configured the same way.
