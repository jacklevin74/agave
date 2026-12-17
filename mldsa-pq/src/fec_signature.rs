//! X1 gap 6 step 2 (`enable_mldsa_fec_signatures`): a leader's ML-DSA
//! signature over the merkle root of one shred FEC set.
//!
//! Every merkle shred carries its FEC set's merkle root, signed with
//! Ed25519 by the leader, and the chained merkle root of the FEC set before
//! it (covered by the merkle proof). The leader also signs every FEC set's
//! root with its anchored ML-DSA identity key. The signature is larger than
//! a shred, so it travels next to the shreds on the shred path (phase 4,
//! [`shred_path`]): in packets of at most 1,232 bytes sent to the TVU port
//! and relayed down the turbine tree like shreds. A node that verified it
//! knows the leader's root for that FEC set, and through the chained roots
//! for the FEC sets before it, and drops any shred of those sets with
//! another root at ingest (`solana_ledger::mldsa_fec_roots`).
//!
//! The signed message is `version || genesis hash || slot || FEC set index
//! || merkle root || leader`, context [`PQ_FEC_ROOT_CONTEXT`]: bound to the
//! cluster, the position in the block and the leader the schedule names.

use {
    crate::committee::Committee,
    solana_pubkey::Pubkey,
    x1_mldsa_identity::{
        Level, MlDsaIdentityKeypair, PQ_FEC_ROOT_CONTEXT, identity_level, verify_protocol_message,
    },
};

pub const FEC_SIGNATURE_VERSION: u8 = 1;
/// `version || slot || FEC set index || merkle root || leader || level`.
const HEADER_SIZE: usize = 1 + 8 + 4 + 32 + 32 + 1;
const MESSAGE_SIZE: usize = 1 + 32 + 8 + 4 + 32 + 32;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FecSignatureError {
    Malformed(&'static str),
    /// The leader has no anchored key in the committee.
    UnknownLeader(Pubkey),
    LevelMismatch(Pubkey),
    InvalidSignature(Pubkey),
}

/// A leader's ML-DSA signature over one FEC set's merkle root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FecSetSignature {
    pub slot: u64,
    pub fec_set_index: u32,
    pub merkle_root: [u8; 32],
    pub leader: Pubkey,
    pub level: Level,
    pub signature: Vec<u8>,
}

impl FecSetSignature {
    pub fn message(
        genesis_hash: &[u8; 32],
        slot: u64,
        fec_set_index: u32,
        merkle_root: &[u8; 32],
        leader: &Pubkey,
    ) -> [u8; MESSAGE_SIZE] {
        let mut out = [0u8; MESSAGE_SIZE];
        out[0] = FEC_SIGNATURE_VERSION;
        out[1..33].copy_from_slice(genesis_hash);
        out[33..41].copy_from_slice(&slot.to_le_bytes());
        out[41..45].copy_from_slice(&fec_set_index.to_le_bytes());
        out[45..77].copy_from_slice(merkle_root);
        out[77..109].copy_from_slice(leader.as_ref());
        out
    }

    pub fn sign(
        key: &MlDsaIdentityKeypair,
        genesis_hash: &[u8; 32],
        slot: u64,
        fec_set_index: u32,
        merkle_root: [u8; 32],
        leader: Pubkey,
    ) -> Self {
        let message = Self::message(genesis_hash, slot, fec_set_index, &merkle_root, &leader);
        let signature = key
            .sign_protocol_message(&message, PQ_FEC_ROOT_CONTEXT)
            .expect("the FEC root context is a protocol context");
        Self {
            slot,
            fec_set_index,
            merkle_root,
            leader,
            level: key.level(),
            signature,
        }
    }

    /// 2,498 bytes at ML-DSA-44, 4,705 at ML-DSA-87.
    pub const fn encoded_len(level: Level) -> usize {
        HEADER_SIZE.saturating_add(level.signature_size())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::encoded_len(self.level));
        out.push(FEC_SIGNATURE_VERSION);
        out.extend_from_slice(&self.slot.to_le_bytes());
        out.extend_from_slice(&self.fec_set_index.to_le_bytes());
        out.extend_from_slice(&self.merkle_root);
        out.extend_from_slice(self.leader.as_ref());
        out.push(self.level.as_u8());
        out.extend_from_slice(&self.signature);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, FecSignatureError> {
        if bytes.first() != Some(&FEC_SIGNATURE_VERSION) || bytes.len() < HEADER_SIZE {
            return Err(FecSignatureError::Malformed("header"));
        }
        let level =
            identity_level(bytes[HEADER_SIZE - 1]).ok_or(FecSignatureError::Malformed("level"))?;
        if bytes.len() != Self::encoded_len(level) {
            return Err(FecSignatureError::Malformed("length"));
        }
        let field = |range: std::ops::Range<usize>| -> &[u8] { &bytes[range] };
        Ok(Self {
            slot: u64::from_le_bytes(field(1..9).try_into().unwrap()),
            fec_set_index: u32::from_le_bytes(field(9..13).try_into().unwrap()),
            merkle_root: field(13..45).try_into().unwrap(),
            leader: Pubkey::try_from(field(45..77))
                .map_err(|_| FecSignatureError::Malformed("leader"))?,
            level,
            signature: bytes[HEADER_SIZE..].to_vec(),
        })
    }

    /// Verify against the leader's anchored key in `committee`.
    pub fn verify(
        &self,
        genesis_hash: &[u8; 32],
        committee: &Committee,
    ) -> Result<(), FecSignatureError> {
        let member = committee
            .get(&self.leader)
            .ok_or(FecSignatureError::UnknownLeader(self.leader))?;
        if member.level != self.level {
            return Err(FecSignatureError::LevelMismatch(self.leader));
        }
        let message = Self::message(
            genesis_hash,
            self.slot,
            self.fec_set_index,
            &self.merkle_root,
            &self.leader,
        );
        if !verify_protocol_message(
            self.level,
            &member.public_key,
            &message,
            PQ_FEC_ROOT_CONTEXT,
            &self.signature,
        ) {
            return Err(FecSignatureError::InvalidSignature(self.leader));
        }
        Ok(())
    }
}

/// Phase 4: FEC set signatures on the shred path. A signature is split into
/// packets of at most [`PACKET_MTU`](crate::fragment::PACKET_MTU) bytes that
/// a leader sends to the TVU port of the root of the FEC set's turbine tree
/// and that every node relays to its children in that tree after verifying
/// the signature, as it retransmits shreds. Each signature goes down two
/// trees ([`TREE_DATA`], [`TREE_CODE`]: those of the data and of the coding
/// shred id at the FEC set index) so that one missing relay does not cut a
/// subtree off; the signature of a slot's last FEC set, which no later
/// set's chained root covers, also goes down [`TREE_DATA_NEXT`] and
/// [`TREE_CODE_NEXT`] (the shred ids at the FEC set index + 1). See
/// [`tree_shred`].
///
/// Layout (offsets in bytes):
///
/// | offset | field |
/// |---|---|
/// | 0..4 | magic `X1FS` |
/// | 4 | packet version |
/// | 5 | tree |
/// | 6, 7 | chunk index, chunk count (at most [`MAX_CHUNKS`]) |
/// | 8..16, 16..20 | slot, FEC set index (little endian) |
/// | 20..52 | the FEC set's merkle root |
/// | 52..64 | zero |
/// | 64 | 0: never a shred variant, so nodes that do not know these packets drop them as malformed shreds |
/// | 65..145 | the 16-byte hash of every chunk ([`MAX_CHUNKS`] slots) |
/// | 145.. | this chunk of [`FecSetSignature::encode`] |
///
/// Every chunk is checked against its hash in the header, and the
/// reassembly key includes the hash of the hash list, so fragments from a
/// third party cannot corrupt the reassembly of an honest signature: they
/// either fail their hash or belong to another key.
pub mod shred_path {
    use {super::FecSetSignature, crate::fragment::PACKET_MTU, solana_sha256_hasher::hashv};

    pub const MAGIC: [u8; 4] = *b"X1FS";
    pub const PACKET_VERSION: u8 = 1;
    /// The turbine tree of the data shred id at the FEC set index.
    pub const TREE_DATA: u8 = 0;
    /// The turbine tree of the coding shred id at the FEC set index.
    pub const TREE_CODE: u8 = 1;
    /// The turbine tree of the data shred id at the FEC set index + 1.
    pub const TREE_DATA_NEXT: u8 = 2;
    /// The turbine tree of the coding shred id at the FEC set index + 1.
    pub const TREE_CODE_NEXT: u8 = 3;

    /// The shred id whose turbine tree `tree` is: (index offset from the FEC
    /// set index, coding).
    pub fn tree_shred(tree: u8) -> Option<(u32, bool)> {
        match tree {
            TREE_DATA => Some((0, false)),
            TREE_CODE => Some((0, true)),
            TREE_DATA_NEXT => Some((1, false)),
            TREE_CODE_NEXT => Some((1, true)),
            _ => None,
        }
    }
    pub const MAX_CHUNKS: usize = 5;
    const CHUNK_HASH_LEN: usize = 16;
    /// Where a shred has its variant byte.
    pub const VARIANT_OFFSET: usize = 64;
    const HASHES_OFFSET: usize = VARIANT_OFFSET + 1;
    pub const CHUNK_OFFSET: usize = HASHES_OFFSET + MAX_CHUNKS * CHUNK_HASH_LEN;
    pub const MAX_CHUNK_LEN: usize = PACKET_MTU - CHUNK_OFFSET;

    /// One packet, parsed and its chunk checked against its hash.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Packet<'a> {
        pub tree: u8,
        pub index: u8,
        pub count: u8,
        pub slot: u64,
        pub fec_set_index: u32,
        pub merkle_root: [u8; 32],
        /// The hash of the chunk hash list: with slot, FEC set index, root
        /// and tree, the reassembly key.
        pub digest: [u8; 32],
        pub chunk: &'a [u8],
    }

    fn chunk_hash(chunk: &[u8]) -> [u8; CHUNK_HASH_LEN] {
        let hash = hashv(&[b"x1-fec-sig-chunk-v1", chunk]).to_bytes();
        hash[..CHUNK_HASH_LEN].try_into().unwrap()
    }

    /// Cheap test on the shred path: the magic and the zero variant byte.
    pub fn is_packet(bytes: &[u8]) -> bool {
        bytes.len() > CHUNK_OFFSET
            && bytes.len() <= PACKET_MTU
            && bytes[..4] == MAGIC
            && bytes[VARIANT_OFFSET] == 0
    }

    /// Where a packet goes (slot, FEC set index, tree), read without
    /// checking its chunk (the retransmit stage only relays packets shred
    /// sigverify checked).
    pub fn route(bytes: &[u8]) -> Option<(u64, u32, u8)> {
        if !is_packet(bytes) || tree_shred(bytes[5]).is_none() {
            return None;
        }
        Some((
            u64::from_le_bytes(bytes[8..16].try_into().ok()?),
            u32::from_le_bytes(bytes[16..20].try_into().ok()?),
            bytes[5],
        ))
    }

    /// The slot, FEC set index, merkle root and tree a packet names, read
    /// without hashing anything (external audit L11): for the cheap checks
    /// an ingest runs before [`parse`] hashes the chunk and the hash list.
    /// Unauthenticated, like everything in the header.
    pub fn peek(bytes: &[u8]) -> Option<(u64, u32, [u8; 32], u8)> {
        let (slot, fec_set_index, tree) = route(bytes)?;
        Some((slot, fec_set_index, bytes[20..52].try_into().ok()?, tree))
    }

    /// The packets of `signature` for `tree`.
    pub fn packets(signature: &FecSetSignature, tree: u8) -> Vec<Vec<u8>> {
        let message = signature.encode();
        let chunks: Vec<&[u8]> = message.chunks(MAX_CHUNK_LEN).collect();
        assert!(
            chunks.len() <= MAX_CHUNKS,
            "a FEC set signature fits {MAX_CHUNKS} chunks"
        );
        let mut header = [0u8; CHUNK_OFFSET];
        header[..4].copy_from_slice(&MAGIC);
        header[4] = PACKET_VERSION;
        header[5] = tree;
        header[7] = chunks.len() as u8;
        header[8..16].copy_from_slice(&signature.slot.to_le_bytes());
        header[16..20].copy_from_slice(&signature.fec_set_index.to_le_bytes());
        header[20..52].copy_from_slice(&signature.merkle_root);
        for (i, chunk) in chunks.iter().enumerate() {
            let at = HASHES_OFFSET.saturating_add(i.saturating_mul(CHUNK_HASH_LEN));
            header[at..at.saturating_add(CHUNK_HASH_LEN)].copy_from_slice(&chunk_hash(chunk));
        }
        chunks
            .iter()
            .enumerate()
            .map(|(i, chunk)| {
                let mut packet = Vec::with_capacity(CHUNK_OFFSET.saturating_add(chunk.len()));
                packet.extend_from_slice(&header);
                packet[6] = i as u8;
                packet.extend_from_slice(chunk);
                packet
            })
            .collect()
    }

    /// Parse a packet and check its chunk against the header.
    pub fn parse(bytes: &[u8]) -> Option<Packet<'_>> {
        if !is_packet(bytes) || bytes[4] != PACKET_VERSION || bytes[52..64] != [0; 12] {
            return None;
        }
        let (tree, index, count) = (bytes[5], bytes[6], bytes[7]);
        if tree_shred(tree).is_none()
            || count == 0
            || usize::from(count) > MAX_CHUNKS
            || index >= count
        {
            return None;
        }
        let hashes_end =
            HASHES_OFFSET.saturating_add(usize::from(count).saturating_mul(CHUNK_HASH_LEN));
        let hashes = &bytes[HASHES_OFFSET..hashes_end];
        let unused = &bytes[hashes_end..CHUNK_OFFSET];
        if unused.iter().any(|b| *b != 0) {
            return None;
        }
        let chunk = &bytes[CHUNK_OFFSET..];
        let at = usize::from(index).saturating_mul(CHUNK_HASH_LEN);
        if chunk_hash(chunk) != hashes[at..at.saturating_add(CHUNK_HASH_LEN)] {
            return None;
        }
        Some(Packet {
            tree,
            index,
            count,
            slot: u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
            fec_set_index: u32::from_le_bytes(bytes[16..20].try_into().unwrap()),
            merkle_root: bytes[20..52].try_into().unwrap(),
            digest: hashv(&[b"x1-fec-sig-chunks-v1", hashes]).to_bytes(),
            chunk,
        })
    }

    /// The signature from all chunks of one key, in order; `None` unless it
    /// decodes and names the slot, FEC set and root of the packets.
    pub fn assemble(first: &Packet<'_>, chunks: &[&[u8]]) -> Option<FecSetSignature> {
        if chunks.len() != usize::from(first.count) {
            return None;
        }
        assemble_chunks(first.slot, first.fec_set_index, &first.merkle_root, chunks).ok()
    }

    /// Why chunks do not make the signature their packets name (section 3
    /// per-reason counters).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum AssembleError {
        /// The bytes do not decode into a signature.
        Malformed,
        /// They decode, but into a signature of another slot, FEC set or
        /// root than the packet headers name.
        Mismatch,
    }

    /// [`assemble`] for chunks whose packets [`parse`] already checked
    /// (section 3 item 18: the ingest hashes each packet once, when it
    /// arrives), with the reason when they do not make a signature of
    /// `slot`, `fec_set_index` and `merkle_root`.
    pub fn assemble_chunks(
        slot: u64,
        fec_set_index: u32,
        merkle_root: &[u8; 32],
        chunks: &[&[u8]],
    ) -> Result<FecSetSignature, AssembleError> {
        let signature =
            FecSetSignature::decode(&chunks.concat()).map_err(|_| AssembleError::Malformed)?;
        if signature.slot != slot
            || signature.fec_set_index != fec_set_index
            || signature.merkle_root != *merkle_root
        {
            return Err(AssembleError::Mismatch);
        }
        Ok(signature)
    }

    /// The chunk of a packet, read without checking its hash (section 3
    /// item 18): only for a packet [`parse`] accepted before.
    pub fn chunk(bytes: &[u8]) -> Option<&[u8]> {
        is_packet(bytes).then(|| &bytes[CHUNK_OFFSET..])
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*, crate::fragment::PACKET_MTU, std::sync::Arc,
        x1_mldsa_identity::cache::AnchoredKey,
    };

    const GENESIS: [u8; 32] = [7; 32];

    fn committee_of(leader: Pubkey, vote: Pubkey, key: &MlDsaIdentityKeypair) -> Committee {
        let mut committee = Committee::new(100);
        let anchor = AnchoredKey {
            vote_account: vote,
            level: key.level().as_u8(),
            commitment: x1_mldsa_program::identity_anchor::commitment(
                key.level().as_u8(),
                key.public_key(),
                &leader,
                &vote,
            ),
        };
        committee
            .insert_anchored(
                leader,
                100,
                &anchor,
                key.level(),
                Arc::new(key.public_key().to_vec()),
            )
            .unwrap();
        committee
    }

    /// Phase 4: shred-path packets. 3 (ML-DSA-44) or 5 (ML-DSA-87) packets
    /// of at most 1,232 bytes whose variant byte is no shred variant;
    /// parsed, checked and reassembled; a chunk from a third party with an
    /// honest header fails its hash, and one with its own hash list is
    /// another key.
    #[test]
    fn shred_path_packets() {
        use shred_path::*;
        let leader = Pubkey::new_unique();
        // Packets and bytes per tree: the per-FEC-set cost of
        // `docs/x1-pq/06-shreds.md` (the 64 shreds of a FEC set are 77,792
        // bytes).
        for (level, count, bytes) in [(Level::MlDsa44, 3, 2_933), (Level::MlDsa87, 5, 5_430)] {
            let key = MlDsaIdentityKeypair::from_seed(level, &[3; 32]).unwrap();
            let signature = FecSetSignature::sign(&key, &GENESIS, 42, 96, [5; 32], leader);
            for tree in [TREE_DATA, TREE_CODE, TREE_DATA_NEXT, TREE_CODE_NEXT] {
                let packets = packets(&signature, tree);
                assert_eq!(packets.len(), count, "{level:?}");
                assert_eq!(packets.iter().map(Vec::len).sum::<usize>(), bytes);
                let parsed: Vec<_> = packets.iter().map(|p| parse(p).unwrap()).collect();
                for (i, (bytes, packet)) in packets.iter().zip(&parsed).enumerate() {
                    assert!(bytes.len() <= PACKET_MTU);
                    assert!(is_packet(bytes));
                    assert_eq!(bytes[VARIANT_OFFSET], 0);
                    assert_eq!(
                        (packet.tree, packet.index, packet.count),
                        (tree, i as u8, count as u8)
                    );
                    assert_eq!((packet.slot, packet.fec_set_index), (42, 96));
                    assert_eq!(packet.merkle_root, [5; 32]);
                    // External audit L11: the cheap header read agrees.
                    assert_eq!(peek(bytes), Some((42, 96, [5; 32], tree)));
                    assert_eq!(packet.digest, parsed[0].digest);
                }
                let chunks: Vec<&[u8]> = parsed.iter().map(|p| p.chunk).collect();
                assert_eq!(assemble(&parsed[0], &chunks), Some(signature.clone()));
                assert_eq!(assemble(&parsed[0], &chunks[1..]), None);
                // A tampered chunk fails its hash.
                let mut tampered = packets[1].clone();
                *tampered.last_mut().unwrap() ^= 1;
                assert_eq!(parse(&tampered), None);
                // Another version, tree or a non-zero variant byte: not ours.
                for (at, value) in [(4, 2), (5, 4), (VARIANT_OFFSET, 0x5a), (0, b'Y')] {
                    let mut other = packets[0].clone();
                    other[at] = value;
                    assert_eq!(parse(&other), None, "{at}");
                }
            }
            // Packets of another signature (another root) have another key.
            let other = FecSetSignature::sign(&key, &GENESIS, 42, 96, [6; 32], leader);
            let a = packets(&signature, TREE_DATA);
            let b = packets(&other, TREE_DATA);
            assert_ne!(parse(&a[0]).unwrap().digest, parse(&b[0]).unwrap().digest);
            // A signature whose header names another root is refused.
            let mut lying = parse(&b[0]).unwrap();
            lying.merkle_root = [5; 32];
            let chunks: Vec<Vec<u8>> = b.iter().map(|p| parse(p).unwrap().chunk.to_vec()).collect();
            let chunks: Vec<&[u8]> = chunks.iter().map(Vec::as_slice).collect();
            assert_eq!(assemble(&lying, &chunks), None);
            // Section 3: the reason, and the chunks read back without hashing.
            assert_eq!(
                assemble_chunks(42, 96, &[5; 32], &chunks),
                Err(AssembleError::Mismatch)
            );
            assert_eq!(
                assemble_chunks(42, 96, &[6; 32], &chunks),
                Ok(other.clone())
            );
            assert_eq!(
                assemble_chunks(42, 96, &[6; 32], &chunks[1..]),
                Err(AssembleError::Malformed)
            );
            for (packet, chunk) in b.iter().zip(&chunks) {
                assert_eq!(shred_path::chunk(packet), Some(*chunk));
            }
            assert_eq!(shred_path::chunk(&[0u8; 1_200]), None);
        }
        // Not a packet: a real shred-sized buffer without the magic.
        assert!(!is_packet(&[0u8; 1_200]));
    }

    /// Review 4 S3: signatures and verifications per second (with the
    /// shred-path packets and their reassembly), for doc 06 §7. Run in a
    /// release build: `cargo test -p x1-mldsa-pq --release -- --ignored
    /// fec_signature_rate --nocapture`.
    #[test]
    #[ignore]
    fn fec_signature_rate() {
        use shred_path::*;
        const N: u32 = 2_000;
        let leader = Pubkey::new_unique();
        let vote = Pubkey::new_unique();
        for level in [Level::MlDsa44, Level::MlDsa87] {
            let key = MlDsaIdentityKeypair::from_seed(level, &[3; 32]).unwrap();
            let committee = committee_of(leader, vote, &key);
            let start = std::time::Instant::now();
            let signed: Vec<_> = (0..N)
                .map(|i| {
                    let signature =
                        FecSetSignature::sign(&key, &GENESIS, 42, i * 32, [5; 32], leader);
                    let packets: Vec<_> = [TREE_DATA, TREE_CODE]
                        .into_iter()
                        .flat_map(|tree| packets(&signature, tree))
                        .collect();
                    packets
                })
                .collect();
            let sign = start.elapsed();
            let start = std::time::Instant::now();
            for packets in &signed {
                let count = packets.len() / 2;
                let parsed: Vec<_> = packets[..count].iter().map(|p| parse(p).unwrap()).collect();
                let chunks: Vec<&[u8]> = parsed.iter().map(|p| p.chunk).collect();
                let signature = assemble(&parsed[0], &chunks).unwrap();
                assert_eq!(signature.verify(&GENESIS, &committee), Ok(()));
            }
            let verify = start.elapsed();
            println!(
                "{level:?}: sign + packets {:.1} us ({:.0}/s), parse + verify {:.1} us ({:.0}/s)",
                sign.as_secs_f64() * 1e6 / f64::from(N),
                f64::from(N) / sign.as_secs_f64(),
                verify.as_secs_f64() * 1e6 / f64::from(N),
                f64::from(N) / verify.as_secs_f64(),
            );
        }
    }

    #[test]
    fn sign_verify_encode_and_fit_fragments() {
        let leader = Pubkey::new_unique();
        let vote = Pubkey::new_unique();
        for (level, len, fragments) in [(Level::MlDsa44, 2_498, 3), (Level::MlDsa87, 4_705, 5)] {
            let key = MlDsaIdentityKeypair::from_seed(level, &[3; 32]).unwrap();
            let committee = committee_of(leader, vote, &key);
            let signature = FecSetSignature::sign(&key, &GENESIS, 42, 96, [5; 32], leader);
            assert_eq!(signature.verify(&GENESIS, &committee), Ok(()));
            let bytes = signature.encode();
            assert_eq!(bytes.len(), len);
            assert_eq!(FecSetSignature::encoded_len(level), len);
            assert_eq!(FecSetSignature::decode(&bytes).unwrap(), signature);
            // On the shred path, in packets under the MTU.
            let packets = shred_path::packets(&signature, shred_path::TREE_DATA);
            assert_eq!(packets.len(), fragments, "{level:?}");
            assert!(packets.iter().all(|p| p.len() <= PACKET_MTU));

            // Bound to the cluster, the slot, the FEC set, the root and the
            // leader.
            assert!(signature.verify(&[8; 32], &committee).is_err());
            for tampered in [
                FecSetSignature {
                    slot: 43,
                    ..signature.clone()
                },
                FecSetSignature {
                    fec_set_index: 128,
                    ..signature.clone()
                },
                FecSetSignature {
                    merkle_root: [6; 32],
                    ..signature.clone()
                },
            ] {
                assert_eq!(
                    tampered.verify(&GENESIS, &committee),
                    Err(FecSignatureError::InvalidSignature(leader))
                );
            }
            let other = Pubkey::new_unique();
            assert_eq!(
                FecSetSignature {
                    leader: other,
                    ..signature.clone()
                }
                .verify(&GENESIS, &committee),
                Err(FecSignatureError::UnknownLeader(other))
            );
            // Another key for the same leader is not the anchored one.
            let forger = MlDsaIdentityKeypair::from_seed(level, &[4; 32]).unwrap();
            assert_eq!(
                FecSetSignature::sign(&forger, &GENESIS, 42, 96, [5; 32], leader)
                    .verify(&GENESIS, &committee),
                Err(FecSignatureError::InvalidSignature(leader))
            );
            assert!(FecSetSignature::decode(&bytes[..bytes.len() - 1]).is_err());
        }
    }
}
