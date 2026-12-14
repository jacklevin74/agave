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

`agave-install init --mldsa-release-key <key id> <release>` stores the key id in the install config
(`x1_release_key`, written only when set, so existing config files are unchanged). From then on, `init` and `update`
download, next to each release archive `<url>`, the files `<url>.x1-manifest` and `<url>.x1-manifest.sig`, and
install the archive only if:

* the signature verifies (`x1_mldsa_verify`, the validator's verify entry point) with context
  `x1-release-manifest-v1`, by a key whose id is the pinned one;
* the manifest lists the archive's file name with its SHA-256 and size.

Otherwise nothing is extracted and the command fails. On the channel path, the channel's `version.yml` only picks the
release id; the archive it points to is checked as above. Without the option, `agave-install` behaves as upstream.

Publishing a release: build the archives, `mldsa-cli release manifest` over them, sign it on the machine that holds
the release key, upload `<archive>.x1-manifest` and `<archive>.x1-manifest.sig` next to each archive (one manifest
can list every archive of the release: upload the same two files under each archive's name).

Not covered: the `agave-install` binary itself (bootstrap it from a verified release, or check it with `mldsa-cli
release verify`), and key rotation (pin the new key id with `agave-install init` again).

Tests: `x1-mldsa-cli` `release::tests::signed_manifest_round_trip` (sign, verify, another key, an edited manifest,
another file, the reserved context); `agave-install` `x1_release::tests::verifies_mldsa_cli_release_manifests`
(manifests from `mldsa-cli` verify in the installer; another archive, name, size, key id, an edited manifest and a
signature by another key are refused); `config::test::test_save` (config files without the key are unchanged).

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
