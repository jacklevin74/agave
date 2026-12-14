//! SIGAUDIT NC3: bootstrap pinned to known validators' ML-DSA identity keys.
//!
//! Upstream, a booting node picks the snapshot its known validators
//! advertise in gossip SnapshotHashes, which only Ed25519 authenticates: a
//! quantum attacker forges SnapshotHashes for every known validator and a
//! ContactInfo pointing at itself, and the node loads (and later reports as
//! `finalized`) a state the attacker chose.
//!
//! With `--known-validator-mldsa IDENTITY:VOTE_ACCOUNT:COMMITMENT` pins (a
//! local opt-in: nothing changes without them):
//!
//! * the bootstrap gossip node accepts ML-DSA identity bindings and CRDS
//!   attestations (gap A and gap 7 chunk values) without a bank;
//! * a known validator's SnapshotHashes count only if its gossip binding
//!   opens the pinned commitment (`identity_anchor::commitment` of level,
//!   public key, identity and vote account, the value its vote account
//!   anchors on chain) and an ML-DSA attestation by that key, within the
//!   attestation age bound, attests exactly that SnapshotHashes value
//!   ([`pinned_snapshot_hashes`]); known validators without a pin no longer
//!   count;
//! * after the snapshot download, the RPC node's latest PQ-final checkpoint
//!   certificate (`x1_pq_finality::CERTIFICATE_DOWNLOAD_PATH`) is verified
//!   against the pinned keys: more than half of the pins signed it, every
//!   pinned signature verifies, and its checkpoint is at or after the
//!   snapshot slot ([`verify_boot_certificate`]). It is left in the ledger
//!   (`x1_pq_finality::BOOT_CERTIFICATE_FILE`) for the checkpoint service,
//!   which verifies it again against the full committee and halts PQ
//!   finality if the node's rooted chain does not reach its checkpoint.
//!   With `--require-pq-checkpoint-certificate` a missing certificate fails
//!   the RPC node; without it only an invalid one does.
//!
//! The pins need `--expected-genesis-hash` (attestations and certificates
//! sign it, and the bootstrap runs before the genesis download).

use {
    solana_gossip::{
        cluster_info::ClusterInfo, crds_data::CrdsData, mldsa_crds_attestation::attested_value_hash,
    },
    solana_hash::Hash,
    solana_pubkey::Pubkey,
    std::{collections::HashMap, str::FromStr},
    x1_mldsa_identity::{Level, MlDsaIdentityBinding},
    x1_mldsa_pq::{
        attestation::{CrdsAttestation, CrdsKind},
        finality::{CheckpointCertificate, CheckpointDomain},
    },
};

/// One `--known-validator-mldsa` pin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MlDsaPin {
    pub identity: Pubkey,
    pub vote_account: Pubkey,
    /// `identity_anchor::commitment(level, public_key, identity, vote_account)`,
    /// as anchored in the vote account (`mldsa-cli` prints it).
    pub commitment: [u8; 32],
}

impl FromStr for MlDsaPin {
    type Err = String;

    /// `IDENTITY:VOTE_ACCOUNT:COMMITMENT`, the commitment as 64 hex digits
    /// or base58.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut parts = s.split(':');
        let (Some(identity), Some(vote_account), Some(commitment), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err("expected IDENTITY:VOTE_ACCOUNT:COMMITMENT".to_string());
        };
        let identity =
            Pubkey::from_str(identity).map_err(|err| format!("identity {identity}: {err}"))?;
        let vote_account = Pubkey::from_str(vote_account)
            .map_err(|err| format!("vote account {vote_account}: {err}"))?;
        let commitment = parse_commitment(commitment)
            .ok_or_else(|| format!("commitment {commitment}: not 32 bytes of hex or base58"))?;
        Ok(Self {
            identity,
            vote_account,
            commitment,
        })
    }
}

fn parse_commitment(s: &str) -> Option<[u8; 32]> {
    if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut out = [0u8; 32];
        let (pairs, _) = s.as_bytes().as_chunks::<2>();
        for (byte, pair) in out.iter_mut().zip(pairs) {
            *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
        }
        return Some(out);
    }
    Hash::from_str(s).ok().map(|hash| hash.to_bytes())
}

/// Turn on the ML-DSA chunk values the pin checks read (the bootstrap
/// gossip node has no bank to read the gates from).
pub fn enable_pinned_gossip(cluster_info: &ClusterInfo) {
    cluster_info.set_mldsa_identity_binding_active(true);
    cluster_info.set_mldsa_crds_attestation_active(true);
}

/// The ML-DSA key of `pin`'s identity: its gossip binding, valid and
/// opening the pinned commitment.
pub fn pinned_key(cluster_info: &ClusterInfo, pin: &MlDsaPin) -> Result<(Level, Vec<u8>), String> {
    let chunks = cluster_info.get_mldsa_identity_binding_chunks(&pin.identity);
    let encoded = x1_mldsa_identity::chunks::assemble(&chunks)
        .ok_or_else(|| format!("no complete ML-DSA identity binding of {}", pin.identity))?;
    let binding = MlDsaIdentityBinding::decode(&encoded)
        .map_err(|err| format!("binding of {}: {err:?}", pin.identity))?;
    if binding.identity != pin.identity {
        return Err(format!(
            "binding relayed for {} names another identity",
            pin.identity
        ));
    }
    binding
        .verify()
        .map_err(|err| format!("binding of {}: {err:?}", pin.identity))?;
    let commitment = x1_mldsa_program::identity_anchor::commitment(
        binding.level.as_u8(),
        &binding.public_key,
        &pin.identity,
        &pin.vote_account,
    );
    if commitment != pin.commitment {
        return Err(format!(
            "the ML-DSA key {} binds in gossip does not open its pinned commitment",
            pin.identity
        ));
    }
    Ok((binding.level, binding.public_key))
}

/// `pin`'s SnapshotHashes in gossip, only if its pinned key attests exactly
/// that value (within the attestation age bound at `now` ms).
pub fn pinned_snapshot_hashes(
    cluster_info: &ClusterInfo,
    pin: &MlDsaPin,
    genesis_hash: &Hash,
    now: u64,
) -> Result<solana_gossip::crds_data::SnapshotHashes, String> {
    let (level, public_key) = pinned_key(cluster_info, pin)?;
    let hashes = cluster_info
        .get_snapshot_hashes_for_node(&pin.identity)
        .ok_or_else(|| format!("no SnapshotHashes of {}", pin.identity))?;
    let chunks =
        cluster_info.get_mldsa_crds_attestation_chunks(&pin.identity, CrdsKind::SnapshotHashes);
    let encoded = x1_mldsa_identity::chunks::assemble(&chunks)
        .ok_or_else(|| format!("no complete SnapshotHashes attestation of {}", pin.identity))?;
    let attestation = CrdsAttestation::decode(&encoded)
        .map_err(|err| format!("attestation of {}: {err:?}", pin.identity))?;
    if attestation.origin != pin.identity || attestation.kind != CrdsKind::SnapshotHashes {
        return Err(format!(
            "attestation relayed for {} names another origin or kind",
            pin.identity
        ));
    }
    let max_age = solana_core::mldsa_identity_service::MAX_CRDS_ATTESTATION_AGE_MS;
    if attestation.wallclock.saturating_add(max_age) < now
        || attestation.wallclock > now.saturating_add(MAX_ATTESTATION_FUTURE_MS)
    {
        return Err(format!(
            "attestation of {} too old or future-dated",
            pin.identity
        ));
    }
    attestation
        .verify_signature(&genesis_hash.to_bytes(), level, &public_key)
        .map_err(|err| format!("attestation of {}: {err:?}", pin.identity))?;
    let attested =
        attested_value_hash(&CrdsData::SnapshotHashes(hashes.clone())).map(|(_, hash)| hash);
    if attested != Some(attestation.value_hash) {
        return Err(format!(
            "the SnapshotHashes of {} in gossip are not the ones its ML-DSA key attests",
            pin.identity
        ));
    }
    Ok(hashes)
}

/// Attestations dated more than this ahead are refused (external audit L5).
const MAX_ATTESTATION_FUTURE_MS: u64 = 60_000;

/// The keys of the pins whose gossip binding opens their commitment.
pub fn pinned_keys(
    cluster_info: &ClusterInfo,
    pins: &[MlDsaPin],
) -> HashMap<Pubkey, (Level, Vec<u8>)> {
    pins.iter()
        .filter_map(|pin| Some((pin.identity, pinned_key(cluster_info, pin).ok()?)))
        .collect()
}

/// Verify the RPC node's checkpoint certificate against the pinned keys
/// (see the module docs). `intervals`: the checkpoint intervals the cluster
/// may use (the default and the consensus one).
pub fn verify_boot_certificate(
    encoded: &[u8],
    pins: &[MlDsaPin],
    keys: &HashMap<Pubkey, (Level, Vec<u8>)>,
    genesis_hash: &Hash,
    shred_version: u16,
    intervals: &[u64],
    snapshot_slot: u64,
) -> Result<CheckpointCertificate, String> {
    let certificate = CheckpointCertificate::decode(encoded)
        .map_err(|err| format!("checkpoint certificate: {err:?}"))?;
    if certificate.checkpoint.slot < snapshot_slot {
        return Err(format!(
            "the checkpoint certificate (slot {}) is below the snapshot (slot {snapshot_slot})",
            certificate.checkpoint.slot
        ));
    }
    let mut last_err = String::from("no checkpoint interval");
    for interval in intervals {
        let domain = CheckpointDomain {
            genesis_hash: genesis_hash.to_bytes(),
            shred_version,
            interval: *interval,
        };
        if !certificate.checkpoint.is_valid_for(*interval) {
            continue;
        }
        match certificate.verify_pinned(&domain, keys) {
            Ok(signers) if signers.len().saturating_mul(2) > pins.len() => return Ok(certificate),
            Ok(signers) => {
                last_err = format!(
                    "{} of {} pinned validators signed the checkpoint certificate, more than half \
                     needed",
                    signers.len(),
                    pins.len()
                )
            }
            Err(err) => last_err = format!("checkpoint certificate: {err:?}"),
        }
    }
    Err(last_err)
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use {
        super::*,
        solana_gossip::contact_info::ContactInfo,
        solana_keypair::Keypair,
        solana_net_utils::SocketAddrSpace,
        solana_signer::Signer,
        solana_time_utils::timestamp,
        std::sync::Arc,
        x1_mldsa_identity::MlDsaIdentityKeypair,
        x1_mldsa_pq::finality::{Checkpoint, CheckpointVote},
    };

    const GENESIS: Hash = Hash::new_from_array([7; 32]);

    struct Known {
        cluster_info: ClusterInfo,
        key: MlDsaIdentityKeypair,
        pin: MlDsaPin,
    }

    /// A known validator's own gossip node, with its binding pushed.
    fn known(seed: u8) -> Known {
        let keypair = Arc::new(Keypair::new());
        let identity = keypair.pubkey();
        let cluster_info = ClusterInfo::new(
            ContactInfo::new_localhost(&identity, timestamp()),
            keypair,
            SocketAddrSpace::Unspecified,
        );
        enable_pinned_gossip(&cluster_info);
        let key = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[seed; 32]).unwrap();
        let binding = MlDsaIdentityBinding::new(identity, &key, timestamp());
        assert!(
            cluster_info
                .push_mldsa_identity_binding(&binding.encode())
                .unwrap()
                > 0
        );
        cluster_info.flush_push_queue();
        let vote_account = Pubkey::new_unique();
        let pin = MlDsaPin {
            identity,
            vote_account,
            commitment: x1_mldsa_program::identity_anchor::commitment(
                44,
                key.public_key(),
                &identity,
                &vote_account,
            ),
        };
        Known {
            cluster_info,
            key,
            pin,
        }
    }

    /// Push SnapshotHashes and (with `attest`) the key's attestation of them.
    fn advertise(known: &Known, slot: u64, attest: bool) {
        // A newer gossip wallclock than the value it replaces.
        std::thread::sleep(std::time::Duration::from_millis(2));
        known
            .cluster_info
            .push_snapshot_hashes((slot, Hash::new_from_array([slot as u8; 32])), vec![])
            .unwrap();
        known.cluster_info.flush_push_queue();
        if attest {
            let content = known
                .cluster_info
                .own_mldsa_attested_content(CrdsKind::SnapshotHashes)
                .unwrap();
            let attestation = CrdsAttestation::sign(
                &known.key,
                &GENESIS.to_bytes(),
                known.pin.identity,
                CrdsKind::SnapshotHashes,
                timestamp(),
                &content,
            );
            known
                .cluster_info
                .push_mldsa_crds_attestation(CrdsKind::SnapshotHashes, &attestation.encode())
                .unwrap();
        }
        known.cluster_info.flush_push_queue();
    }

    #[test]
    fn pin_parses() {
        let identity = Pubkey::new_unique();
        let vote = Pubkey::new_unique();
        let hex = "ab".repeat(32);
        let pin: MlDsaPin = format!("{identity}:{vote}:{hex}").parse().unwrap();
        assert_eq!(
            pin,
            MlDsaPin {
                identity,
                vote_account: vote,
                commitment: [0xab; 32]
            }
        );
        let b58 = Hash::new_from_array([3; 32]).to_string();
        let pin: MlDsaPin = format!("{identity}:{vote}:{b58}").parse().unwrap();
        assert_eq!(pin.commitment, [3; 32]);
        assert!(format!("{identity}:{hex}").parse::<MlDsaPin>().is_err());
        assert!(
            format!("{identity}:{vote}:abcd")
                .parse::<MlDsaPin>()
                .is_err()
        );
        assert!(
            format!("{identity}:{vote}:{hex}:x")
                .parse::<MlDsaPin>()
                .is_err()
        );
    }

    /// SnapshotHashes count only with a binding that opens the pin and an
    /// attestation of exactly that value; a re-signed (forged Ed25519)
    /// value with other hashes, another key or another genesis fails.
    #[test]
    fn snapshot_hashes_need_the_pinned_key() {
        let now = timestamp;
        let a = known(1);
        advertise(&a, 100, true);
        let hashes = pinned_snapshot_hashes(&a.cluster_info, &a.pin, &GENESIS, now()).unwrap();
        assert_eq!(hashes.full.0, 100);
        // Another genesis.
        assert!(pinned_snapshot_hashes(&a.cluster_info, &a.pin, &Hash::default(), now()).is_err());
        // A pin with another commitment (another key or vote account).
        let other = MlDsaPin {
            commitment: [0; 32],
            ..a.pin
        };
        assert!(pinned_snapshot_hashes(&a.cluster_info, &other, &GENESIS, now()).is_err());
        // Newer SnapshotHashes nobody attested (what an Ed25519 forger can
        // push): refused.
        advertise(&a, 200, false);
        assert!(pinned_snapshot_hashes(&a.cluster_info, &a.pin, &GENESIS, now()).is_err());
        // Attested once more: accepted.
        advertise(&a, 300, true);
        assert_eq!(
            pinned_snapshot_hashes(&a.cluster_info, &a.pin, &GENESIS, now())
                .unwrap()
                .full
                .0,
            300
        );
        // An attestation too old for the bound.
        let max_age = solana_core::mldsa_identity_service::MAX_CRDS_ATTESTATION_AGE_MS;
        assert!(
            pinned_snapshot_hashes(&a.cluster_info, &a.pin, &GENESIS, now() + max_age + 60_000)
                .is_err()
        );
        // No binding at all.
        let b = known(2);
        let unbound = MlDsaPin {
            identity: Pubkey::new_unique(),
            ..b.pin
        };
        assert!(pinned_snapshot_hashes(&b.cluster_info, &unbound, &GENESIS, now()).is_err());
    }

    /// The boot certificate: more than half of the pins, valid signatures,
    /// the right domain, at or after the snapshot slot.
    #[test]
    fn boot_certificate_against_pins() {
        let validators: Vec<_> = (1..=4).map(known).collect();
        let pins: Vec<_> = validators.iter().map(|v| v.pin).collect();
        let keys: HashMap<_, _> = validators
            .iter()
            .map(|v| (v.pin.identity, pinned_key(&v.cluster_info, &v.pin).unwrap()))
            .collect();
        let interval = 900;
        let checkpoint = Checkpoint {
            interval_index: 2,
            slot: 1_805,
            block_id: [1; 32],
            bank_hash: [2; 32],
        };
        let domain = CheckpointDomain {
            genesis_hash: GENESIS.to_bytes(),
            shred_version: 5,
            interval,
        };
        let certificate = |signers: &[usize]| {
            CheckpointCertificate::from_votes(signers.iter().map(|i| {
                let v = &validators[*i];
                CheckpointVote::sign(&v.key, &domain, checkpoint, v.pin.identity)
            }))
            .unwrap()
            .encode()
        };
        let verify = |encoded: &[u8], shred_version, snapshot_slot| {
            verify_boot_certificate(
                encoded,
                &pins,
                &keys,
                &GENESIS,
                shred_version,
                &[interval, 64],
                snapshot_slot,
            )
        };
        assert!(verify(&certificate(&[0, 1, 2]), 5, 1_800).is_ok());
        // Half the pins is not enough.
        assert!(verify(&certificate(&[0, 1]), 5, 1_800).is_err());
        // Another restart (shred version), or a snapshot past the checkpoint.
        assert!(verify(&certificate(&[0, 1, 2]), 6, 1_800).is_err());
        assert!(verify(&certificate(&[0, 1, 2]), 5, 1_806).is_err());
        // A forged pinned signature.
        let mut forged = CheckpointCertificate::decode(&certificate(&[0, 1, 2])).unwrap();
        forged.signatures[0].2[50] ^= 1;
        assert!(verify(&forged.encode(), 5, 1_800).is_err());
        assert!(verify(b"junk", 5, 1_800).is_err());
    }
}
