//! X1 SIGAUDIT NC9: verify a release archive against an ML-DSA-signed
//! release manifest (`mldsa-cli release`, format in
//! `tools/mldsa-cli/src/release.rs`) before it is installed.
//!
//! With `agave-install init --mldsa-release-key <key id>` every archive
//! downloaded from `<url>` must come with `<url>.x1-manifest` and
//! `<url>.x1-manifest.sig`: the signature must be by the pinned key (its id
//! is SHA-256 of `x1-release-key-v1 || level || public key`, as
//! `mldsa-cli release key-id` prints it) over the manifest, and the manifest
//! must list the archive's file name with its SHA-256 and size. Otherwise
//! nothing is installed. Without the option nothing changes.

use solana_sha256_hasher::hashv;

const RELEASE_CONTEXT: &[u8] = b"x1-release-manifest-v1";
const MANIFEST_HEADER: &str = "x1-release-manifest v1";
const SIGNATURE_HEADER: &str = "x1-release-signature v1";
const KEY_ID_DOMAIN: &[u8] = b"x1-release-key-v1";

/// The manifest and signature URLs of the archive at `url`.
pub fn manifest_urls(url: &str) -> (String, String) {
    (
        format!("{url}.x1-manifest"),
        format!("{url}.x1-manifest.sig"),
    )
}

fn hex_decode(hex: &str) -> Result<Vec<u8>, String> {
    if !hex.len().is_multiple_of(2) {
        return Err("odd hex length".to_string());
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| {
            hex.get(i..i.saturating_add(2))
                .and_then(|byte| u8::from_str_radix(byte, 16).ok())
                .ok_or_else(|| "bad hex".to_string())
        })
        .collect()
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Whether `key_id` looks like a key id (64 hex digits).
pub fn is_key_id(key_id: &str) -> bool {
    key_id.len() == 64 && hex_decode(key_id).is_ok()
}

/// Check `signature` (by the key `key_id`) over `manifest`, and that the
/// manifest lists `archive_name` with SHA-256 `archive_sha256` and size
/// `archive_size`, and (Review 16 S18) is of release `expected_release` when
/// given (archive names are the same for every release).
pub fn verify(
    key_id: &str,
    manifest: &[u8],
    signature: &[u8],
    archive_name: &str,
    archive_sha256: &[u8; 32],
    archive_size: u64,
    expected_release: Option<&str>,
) -> Result<(), String> {
    let signature = std::str::from_utf8(signature).map_err(|_| "signature: not UTF-8")?;
    let mut lines = signature.lines();
    if lines.next() != Some(SIGNATURE_HEADER) {
        return Err("not an X1 release signature".to_string());
    }
    let mut field = |name: &str| {
        lines
            .next()
            .and_then(|line| line.strip_prefix(name))
            .and_then(|value| value.strip_prefix(' '))
            .ok_or_else(|| format!("signature: no {name} line"))
    };
    let level: u8 = field("level")?
        .parse()
        .map_err(|_| "signature: bad level".to_string())?;
    let public_key = hex_decode(field("public-key")?)?;
    let signature = hex_decode(field("signature")?)?;
    let id = hex_encode(hashv(&[KEY_ID_DOMAIN, &[level], &public_key]).as_ref());
    if id != key_id.to_ascii_lowercase() {
        return Err(format!(
            "release signed by another key ({id}, not {key_id})"
        ));
    }
    let level = x1_mldsa_verify::Level::from_u8(level).ok_or("signature: unknown level")?;
    x1_mldsa_verify::verify(level, &public_key, manifest, RELEASE_CONTEXT, &signature)
        .map_err(|err| format!("release manifest signature: {err}"))?;

    let manifest = std::str::from_utf8(manifest).map_err(|_| "manifest: not UTF-8")?;
    let mut lines = manifest.lines();
    if lines.next() != Some(MANIFEST_HEADER) {
        return Err("not an X1 release manifest".to_string());
    }
    let Some(release) = lines.next().and_then(|line| line.strip_prefix("release ")) else {
        return Err("not an X1 release manifest".to_string());
    };
    if let Some(expected) = expected_release
        && release != expected
    {
        return Err(format!(
            "the signed release manifest is of release {release}, not {expected}"
        ));
    }
    let sha256 = hex_encode(archive_sha256);
    let size = archive_size.to_string();
    let listed = lines.any(|line| {
        let fields: Vec<&str> = line.split(' ').collect();
        fields[..] == ["file", sha256.as_str(), size.as_str(), archive_name]
    });
    if !listed {
        return Err(format!(
            "{archive_name} (sha256 {sha256}, {size} bytes) is not in the signed release manifest"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        x1_mldsa_cli::{MlDsaKeypair, MlDsaParameterSet, release},
    };

    /// Manifests signed by `mldsa-cli release` verify here; another key,
    /// another archive or an edited manifest do not.
    #[test]
    fn verifies_mldsa_cli_release_manifests() {
        let key = MlDsaKeypair::from_seed(MlDsaParameterSet::MlDsa44, [11; 32]);
        let key_id = release::key_id(44, &key.public_key());
        assert!(is_key_id(&key_id));
        let name = "solana-release-x86_64-unknown-linux-gnu.tar.bz2";
        let archive = b"archive bytes".as_slice();
        let manifest = release::manifest("v4.1.0-x1", [(name, archive)]).unwrap();
        let signature = release::sign(&key, &manifest).unwrap();
        let sha256 = hashv(&[archive]).to_bytes();
        let size = archive.len() as u64;
        verify(
            &key_id,
            manifest.as_bytes(),
            signature.as_bytes(),
            name,
            &sha256,
            size,
            Some("v4.1.0-x1"),
        )
        .unwrap();
        // Review 16 S18: a manifest of another release is refused when the
        // version is requested.
        assert!(
            verify(
                &key_id,
                manifest.as_bytes(),
                signature.as_bytes(),
                name,
                &sha256,
                size,
                Some("v4.2.0-x1"),
            )
            .unwrap_err()
            .contains("not v4.2.0-x1")
        );
        // Another archive (hash), name or size.
        let other = hashv(&[b"other"]).to_bytes();
        assert!(
            verify(
                &key_id,
                manifest.as_bytes(),
                signature.as_bytes(),
                name,
                &other,
                size,
                None
            )
            .is_err()
        );
        assert!(
            verify(
                &key_id,
                manifest.as_bytes(),
                signature.as_bytes(),
                "x.tar.bz2",
                &sha256,
                size,
                None
            )
            .is_err()
        );
        assert!(
            verify(
                &key_id,
                manifest.as_bytes(),
                signature.as_bytes(),
                name,
                &sha256,
                size + 1,
                None
            )
            .is_err()
        );
        // Another key id, an edited manifest.
        let other_key = MlDsaKeypair::from_seed(MlDsaParameterSet::MlDsa44, [12; 32]);
        let other_id = release::key_id(44, &other_key.public_key());
        assert!(
            verify(
                &other_id,
                manifest.as_bytes(),
                signature.as_bytes(),
                name,
                &sha256,
                size,
                None
            )
            .is_err()
        );
        let edited = manifest.replace("v4.1.0-x1", "v4.1.1-x1");
        assert!(
            verify(
                &key_id,
                edited.as_bytes(),
                signature.as_bytes(),
                name,
                &sha256,
                size,
                None
            )
            .is_err()
        );
        // Signed by the other key, pinned to it, but over another archive.
        let forged = release::sign(&other_key, &manifest).unwrap();
        assert!(
            verify(
                &key_id,
                manifest.as_bytes(),
                forged.as_bytes(),
                name,
                &sha256,
                size,
                None
            )
            .is_err()
        );
    }
}
