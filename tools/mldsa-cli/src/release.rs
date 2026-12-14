//! SIGAUDIT NC9: ML-DSA-signed release manifests.
//!
//! A release manifest lists the release's files by SHA-256; the release key
//! signs the manifest bytes (pure ML-DSA, context [`RELEASE_CONTEXT`]); an
//! installer pins the key by its id ([`key_id`]) and checks the signature and
//! the hash of what it downloaded (`agave-install init --mldsa-release-key`).
//! Both files are plain text, so they can be read and diffed:
//!
//! ```text
//! x1-release-manifest v1
//! release <name>
//! file <sha256 hex> <size> <file name>
//! ...
//! ```
//!
//! ```text
//! x1-release-signature v1
//! level <44 | 65 | 87>
//! public-key <hex>
//! signature <hex>
//! ```

use {
    crate::{MlDsaKeypair, key},
    anyhow::{Result, anyhow, bail},
    sha2::{Digest, Sha256},
    x1_mldsa_program::MlDsaParameterSet,
};

/// The signing context of release manifests (reserved: `mldsa-cli sign`
/// refuses it).
pub const RELEASE_CONTEXT: &[u8] = b"x1-release-manifest-v1";
pub const MANIFEST_HEADER: &str = "x1-release-manifest v1";
pub const SIGNATURE_HEADER: &str = "x1-release-signature v1";
/// Domain of [`key_id`].
pub const KEY_ID_DOMAIN: &[u8] = b"x1-release-key-v1";

/// The id an installer pins: hex SHA-256 of the domain, the level and the
/// public key.
pub fn key_id(level: u8, public_key: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(KEY_ID_DOMAIN);
    hasher.update([level]);
    hasher.update(public_key);
    hex::encode(hasher.finalize())
}

/// A manifest of `files` (name, contents) for `release`.
pub fn manifest<'a>(
    release: &str,
    files: impl IntoIterator<Item = (&'a str, &'a [u8])>,
) -> Result<String> {
    check_field(release)?;
    let mut out = format!("{MANIFEST_HEADER}\nrelease {release}\n");
    for (name, contents) in files {
        check_field(name)?;
        out.push_str(&format!(
            "file {} {} {name}\n",
            hex::encode(Sha256::digest(contents)),
            contents.len()
        ));
    }
    parse_manifest(&out)?;
    Ok(out)
}

fn check_field(value: &str) -> Result<()> {
    if value.is_empty() || value.contains(char::is_whitespace) {
        bail!("release and file names must be non-empty and without whitespace: {value:?}");
    }
    Ok(())
}

/// Sign `manifest` with `key`: the signature file's text.
pub fn sign(key: &MlDsaKeypair, manifest: &str) -> Result<String> {
    parse_manifest(manifest)?;
    let signature = key.sign_any_context(manifest.as_bytes(), RELEASE_CONTEXT)?;
    Ok(format!(
        "{SIGNATURE_HEADER}\nlevel {}\npublic-key {}\nsignature {}\n",
        u8::from(key.parameter_set()),
        hex::encode(key.public_key()),
        hex::encode(signature)
    ))
}

/// A manifest entry: (sha256 hex, size, file name).
pub type ManifestFile = (String, u64, String);

/// The release name and the files a manifest lists.
pub fn parse_manifest(manifest: &str) -> Result<(String, Vec<ManifestFile>)> {
    let mut lines = manifest.lines();
    if lines.next() != Some(MANIFEST_HEADER) {
        bail!("not an X1 release manifest");
    }
    let release = lines
        .next()
        .and_then(|line| line.strip_prefix("release "))
        .ok_or_else(|| anyhow!("manifest: no release line"))?
        .to_string();
    // Review 16 nit 6: one token, and each file listed once.
    check_field(&release)?;
    let mut files: Vec<ManifestFile> = Vec::new();
    for line in lines {
        let fields: Vec<&str> = line.split(' ').collect();
        let ["file", sha256, size, name] = fields[..] else {
            bail!("manifest: bad line {line:?}");
        };
        if sha256.len() != 64 || hex::decode(sha256).is_err() {
            bail!("manifest: bad sha256 {sha256:?}");
        }
        check_field(name)?;
        if files.iter().any(|(_, _, listed)| listed == name) {
            bail!("manifest: {name} listed twice");
        }
        files.push((sha256.to_string(), size.parse()?, name.to_string()));
    }
    if !manifest.ends_with('\n') {
        bail!("manifest: no final newline");
    }
    Ok((release, files))
}

/// Check `signature` over `manifest` and that its key's id is `key_id`.
pub fn verify(key_id_pin: &str, manifest: &str, signature: &str) -> Result<()> {
    let mut lines = signature.lines();
    if lines.next() != Some(SIGNATURE_HEADER) {
        bail!("not an X1 release signature");
    }
    let mut field = |name: &str| {
        lines
            .next()
            .and_then(|line| line.strip_prefix(name))
            .and_then(|value| value.strip_prefix(' '))
            .ok_or_else(|| anyhow!("signature: no {name} line"))
    };
    let level: u8 = field("level")?.parse()?;
    let public_key = hex::decode(field("public-key")?)?;
    let signature = hex::decode(field("signature")?)?;
    let parameter_set = MlDsaParameterSet::from_u8(level)
        .ok_or_else(|| anyhow!("signature: unknown level {level}"))?;
    if key_id(level, &public_key) != key_id_pin.to_ascii_lowercase() {
        bail!("release signed by another key (not {key_id_pin})");
    }
    parse_manifest(manifest)?;
    if !key::verify(
        parameter_set,
        &public_key,
        manifest.as_bytes(),
        RELEASE_CONTEXT,
        &signature,
    ) {
        bail!("invalid release signature");
    }
    Ok(())
}

/// Check that `manifest` lists `name` with exactly `contents`.
pub fn check_file(manifest: &str, name: &str, contents: &[u8]) -> Result<()> {
    let (_, files) = parse_manifest(manifest)?;
    let sha256 = hex::encode(Sha256::digest(contents));
    match files.iter().find(|(_, _, listed)| listed == name) {
        Some((listed, size, _)) if *listed == sha256 && *size == contents.len() as u64 => Ok(()),
        Some(_) => bail!("{name}: hash or size differs from the signed manifest"),
        None => bail!("{name}: not in the signed manifest"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_manifest_round_trip() {
        let key = MlDsaKeypair::from_seed(MlDsaParameterSet::MlDsa44, [11; 32]);
        let id = key_id(44, &key.public_key());
        let archive = b"release archive bytes".as_slice();
        let manifest = manifest(
            "v4.1.0-x1",
            [("solana-release-x86_64-unknown-linux-gnu.tar.bz2", archive)],
        )
        .unwrap();
        let signature = sign(&key, &manifest).unwrap();
        verify(&id, &manifest, &signature).unwrap();
        check_file(
            &manifest,
            "solana-release-x86_64-unknown-linux-gnu.tar.bz2",
            archive,
        )
        .unwrap();
        // Another archive, another name, another key, an edited manifest.
        assert!(
            check_file(
                &manifest,
                "solana-release-x86_64-unknown-linux-gnu.tar.bz2",
                b"other"
            )
            .is_err()
        );
        assert!(check_file(&manifest, "other.tar.bz2", archive).is_err());
        let other = MlDsaKeypair::from_seed(MlDsaParameterSet::MlDsa44, [12; 32]);
        assert!(verify(&key_id(44, &other.public_key()), &manifest, &signature).is_err());
        let edited = manifest.replace("v4.1.0-x1", "v4.1.1-x1");
        assert!(verify(&id, &edited, &signature).is_err());
        // The context is reserved: `mldsa-cli sign` cannot be used to forge.
        assert!(key::is_reserved_signing_context(RELEASE_CONTEXT));
        assert!(super::manifest("v 1", [("a", archive)]).is_err());
        // Review 16 nit 6: a release name with a space, a file listed twice.
        let spaced = manifest.replace("release v4.1.0-x1", "release v4.1.0 x1");
        assert!(parse_manifest(&spaced).is_err());
        let line = manifest.lines().nth(2).unwrap();
        let twice = format!("{manifest}{line}\n");
        assert!(parse_manifest(&twice).is_err());
        assert!(super::manifest("v1", [("a", archive), ("a", archive)]).is_err());
    }
}
