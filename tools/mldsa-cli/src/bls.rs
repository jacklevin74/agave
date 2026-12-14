//! X1 SIGAUDIT GD8 / NC6: standalone BLS voting keys. Without
//! `--authorized-voter-bls-keypair` a validator derives its BLS key from its
//! Ed25519 voter key, so a forger of the Ed25519 key also has the BLS key.
//! `bls keygen` writes a random BLS keypair file (mode 0600; the secret is
//! never printed) for that flag, and `vote authorize-bls` registers it with
//! its proof of possession (`VoteAuthorize::VoterWithBLS`).

use {
    anyhow::{Result, anyhow, ensure},
    solana_bls_signatures::{VerifiableProofOfPossession, keypair::Keypair as BlsKeypair},
    solana_pubkey::Pubkey,
    std::path::Path,
};

/// What the proof of possession signs (with the BLS public key appended by
/// the BLS crate): `"ALPENGLOW" || vote account`, as the vote program's
/// `generate_pop_message`.
pub fn pop_message(vote_account: &Pubkey) -> [u8; 41] {
    let mut message = [0u8; 41];
    message[..9].copy_from_slice(b"ALPENGLOW");
    message[9..].copy_from_slice(vote_account.as_ref());
    message
}

/// Write a new random BLS keypair to `out` (mode 0600) and return its
/// compressed public key.
pub fn keygen(out: &Path, force: bool) -> Result<[u8; 48]> {
    ensure!(
        force || !out.exists(),
        "{} exists (use --force to overwrite)",
        out.display()
    );
    let keypair = BlsKeypair::new();
    keypair
        .write_json_file_secret(out)
        .map_err(|e| anyhow!("writing {}: {e}", out.display()))?;
    Ok(keypair.public.to_bytes_compressed())
}

pub fn read(path: &Path) -> Result<BlsKeypair> {
    BlsKeypair::read_json_file(path)
        .map_err(|e| anyhow!("reading BLS keypair {}: {e}", path.display()))
}

/// The compressed public key and proof of possession that register the
/// BLS keypair in `path` for `vote_account`.
pub fn registration(path: &Path, vote_account: &Pubkey) -> Result<([u8; 48], [u8; 96])> {
    Ok(registration_for(&read(path)?, vote_account))
}

pub fn registration_for(keypair: &BlsKeypair, vote_account: &Pubkey) -> ([u8; 48], [u8; 96]) {
    let message = pop_message(vote_account);
    (
        keypair.public.to_bytes_compressed(),
        keypair
            .proof_of_possession(Some(&message))
            .to_bytes_compressed(),
    )
}

/// Whether `proof` proves possession of `bls_pubkey` for `vote_account`
/// (the vote program's check).
pub fn verify_registration(vote_account: &Pubkey, bls_pubkey: &[u8; 48], proof: &[u8; 96]) -> bool {
    proof
        .verify(bls_pubkey, Some(&pop_message(vote_account)))
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keygen_and_registration() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bls.json");
        let public = keygen(&path, false).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        // No silent overwrite.
        assert!(keygen(&path, false).is_err());
        let keypair = read(&path).unwrap();
        assert_eq!(keypair.public.to_bytes_compressed(), public);
        let vote = Pubkey::new_unique();
        let (pubkey, proof) = registration(&path, &vote).unwrap();
        assert_eq!(pubkey, public);
        assert!(verify_registration(&vote, &pubkey, &proof));
        // Bound to the vote account.
        assert!(!verify_registration(&Pubkey::new_unique(), &pubkey, &proof));
        // A different (random) key each time.
        let other = dir.path().join("other.json");
        assert_ne!(keygen(&other, false).unwrap(), public);
    }
}
