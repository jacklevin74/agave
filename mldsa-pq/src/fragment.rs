//! Carrying an ML-DSA-signed object larger than one packet.
//!
//! An ML-DSA-44 signature alone (2,420 bytes) is larger than a 1,232-byte
//! packet, a 1,228-byte shred payload, the ~1,188-byte gossip value budget
//! and the 1,280-byte Votor datagram. The fragments below are not signed
//! themselves: they carry pieces of one object whose SHA-256 names it (the
//! first 16 bytes are the fragment's message id), and the object is used
//! only once it is whole, its hash is right and its own ML-DSA signature
//! verifies. A forged fragment can therefore only make an object fail to
//! assemble (the same as dropping a packet), never change it.
//!
//! **Per-source bound (wiring requirement).** A [`Reassembler`] evicts its
//! oldest incomplete object when full, so one shared reassembler lets any
//! sender flood it with first fragments and evict everybody's partial
//! objects. A receiver keeps one reassembler per source: per staked identity
//! (the sender of a gossip value or a QUIC/UDP peer known by its contact
//! info), and one capped pool, keyed by IP address with a global cap on
//! addresses, for unstaked senders. A source can then only evict its own
//! partial objects. The prototype leaves this bookkeeping to the caller.
//!
//! ```text
//! magic "XF" || version (1) || message id (16) || index (u8) || count (u8)
//! || total length (u32 LE) || payload
//! ```

use {
    solana_sha256_hasher::hashv,
    std::collections::{HashMap, VecDeque},
};

/// The packet size of Solana's UDP protocols (`PACKET_DATA_SIZE`).
pub const PACKET_MTU: usize = 1_232;
/// The largest fragment sent as one Votor QUIC datagram. Votor pins the
/// QUIC path MTU to 1,280 bytes (`agave-votor-transport`), and a datagram
/// frame carries less than that after the QUIC short header, packet number,
/// AEAD tag and frame header; 1,200 bytes leaves room for all of them and is
/// below [`PACKET_MTU`].
pub const VOTOR_FRAGMENT_MTU: usize = 1_200;
/// Fragment header size.
pub const HEADER_SIZE: usize = 2 + 1 + 16 + 1 + 1 + 4;
const MAGIC: [u8; 2] = *b"XF";
const VERSION: u8 = 1;
/// At most this many fragments per object (16 x 1,207 = 19,312 bytes at
/// the packet MTU: an ML-DSA-87 binding or four checkpoint votes).
pub const MAX_FRAGMENTS: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FragmentError {
    /// MTU not larger than the header.
    MtuTooSmall,
    /// The object needs more than [`MAX_FRAGMENTS`] fragments.
    TooLarge,
    Malformed(&'static str),
    /// The fragments disagree with each other.
    Inconsistent,
    /// The assembled bytes do not hash to the message id.
    HashMismatch,
}

/// Whether `packet` starts like a fragment (magic and version), so a
/// receiver can route it before parsing anything else. Votor messages start
/// with their wire version byte (1), never with the magic.
pub fn is_fragment(packet: &[u8]) -> bool {
    packet.len() >= HEADER_SIZE && packet[0..2] == MAGIC && packet[2] == VERSION
}

fn message_id(message: &[u8]) -> [u8; 16] {
    let hash = hashv(&[b"x1-pq-fragment-v1", message]);
    let mut id = [0u8; 16];
    id.copy_from_slice(&hash.as_ref()[..16]);
    id
}

/// Split `message` into packets of at most `mtu` bytes.
pub fn fragment(message: &[u8], mtu: usize) -> Result<Vec<Vec<u8>>, FragmentError> {
    let chunk = mtu
        .checked_sub(HEADER_SIZE)
        .filter(|c| *c > 0)
        .ok_or(FragmentError::MtuTooSmall)?;
    let count = message.len().div_ceil(chunk).max(1);
    if count > MAX_FRAGMENTS {
        return Err(FragmentError::TooLarge);
    }
    let total = u32::try_from(message.len()).map_err(|_| FragmentError::TooLarge)?;
    let id = message_id(message);
    let pieces: Vec<&[u8]> = if message.is_empty() {
        vec![&[]]
    } else {
        message.chunks(chunk).collect()
    };
    Ok(pieces
        .into_iter()
        .enumerate()
        .map(|(index, piece)| {
            let mut out = Vec::with_capacity(HEADER_SIZE.saturating_add(piece.len()));
            out.extend_from_slice(&MAGIC);
            out.push(VERSION);
            out.extend_from_slice(&id);
            out.push(index as u8);
            out.push(count as u8);
            out.extend_from_slice(&total.to_le_bytes());
            out.extend_from_slice(piece);
            out
        })
        .collect())
}

struct Partial {
    count: u8,
    total: u32,
    pieces: Vec<Option<Vec<u8>>>,
}

/// Reassembles fragmented objects; keeps at most `max_pending` incomplete
/// objects (the oldest is dropped first).
pub struct Reassembler {
    max_pending: usize,
    pending: HashMap<[u8; 16], Partial>,
    order: VecDeque<[u8; 16]>,
}

impl Reassembler {
    pub fn new(max_pending: usize) -> Self {
        Self {
            max_pending: max_pending.max(1),
            pending: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    /// Add one packet; returns the whole object once every fragment is in
    /// and its hash matches.
    pub fn insert(&mut self, packet: &[u8]) -> Result<Option<Vec<u8>>, FragmentError> {
        if packet.len() < HEADER_SIZE || packet[0..2] != MAGIC || packet[2] != VERSION {
            return Err(FragmentError::Malformed("header"));
        }
        let mut id = [0u8; 16];
        id.copy_from_slice(&packet[3..19]);
        let index = packet[19];
        let count = packet[20];
        let total = u32::from_le_bytes(packet[21..25].try_into().unwrap());
        if count == 0 || usize::from(count) > MAX_FRAGMENTS || index >= count {
            return Err(FragmentError::Malformed("index"));
        }
        // X1 Review 20 nit 1: a one-fragment message is complete at once;
        // it never evicts another message's pending fragments.
        if count == 1 && !self.pending.contains_key(&id) {
            let message = packet[HEADER_SIZE..].to_vec();
            if message.len() != total as usize || message_id(&message) != id {
                return Err(FragmentError::HashMismatch);
            }
            return Ok(Some(message));
        }
        if !self.pending.contains_key(&id) {
            if self.pending.len() >= self.max_pending
                && let Some(oldest) = self.order.pop_front()
            {
                self.pending.remove(&oldest);
            }
            self.pending.insert(
                id,
                Partial {
                    count,
                    total,
                    pieces: vec![None; usize::from(count)],
                },
            );
            self.order.push_back(id);
        }
        let partial = self.pending.get_mut(&id).unwrap();
        if partial.count != count || partial.total != total {
            return Err(FragmentError::Inconsistent);
        }
        partial.pieces[usize::from(index)].get_or_insert_with(|| packet[HEADER_SIZE..].to_vec());
        if partial.pieces.iter().any(Option::is_none) {
            return Ok(None);
        }
        let partial = self.pending.remove(&id).unwrap();
        self.order.retain(|x| *x != id);
        let message: Vec<u8> = partial.pieces.into_iter().flatten().flatten().collect();
        if message.len() != partial.total as usize || message_id(&message) != id {
            return Err(FragmentError::HashMismatch);
        }
        Ok(Some(message))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn votor_fragments_are_recognised_and_fit() {
        const { assert!(VOTOR_FRAGMENT_MTU < PACKET_MTU) };
        let packets = fragment(&[7u8; 4_734], VOTOR_FRAGMENT_MTU).unwrap();
        assert_eq!(packets.len(), 5);
        for p in &packets {
            assert!(p.len() <= VOTOR_FRAGMENT_MTU);
            assert!(is_fragment(p));
        }
        // A Votor wire message starts with its version byte (1).
        assert!(!is_fragment(&[1u8; 200]));
        assert!(!is_fragment(&packets[0][..HEADER_SIZE - 1]));
    }

    #[test]
    fn roundtrip_in_any_order() {
        for len in [0usize, 1, 1_207, 1_208, 4_733, 7_262, 19_312] {
            let message: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let packets = fragment(&message, PACKET_MTU).unwrap();
            assert_eq!(packets.len(), len.div_ceil(PACKET_MTU - HEADER_SIZE).max(1));
            let mut r = Reassembler::new(4);
            let mut out = None;
            for (i, p) in packets.iter().enumerate().rev() {
                assert!(p.len() <= PACKET_MTU);
                let got = r.insert(p).unwrap();
                if i == 0 {
                    out = got;
                } else {
                    assert!(got.is_none());
                }
            }
            assert_eq!(out.unwrap(), message);
            assert_eq!(r.pending(), 0);
        }
        assert_eq!(
            fragment(&vec![0; 19_313], PACKET_MTU),
            Err(FragmentError::TooLarge)
        );
        assert_eq!(fragment(&[1], HEADER_SIZE), Err(FragmentError::MtuTooSmall));
    }

    #[test]
    fn forged_fragment_cannot_change_the_object() {
        let message = vec![7u8; 3_000];
        let mut packets = fragment(&message, PACKET_MTU).unwrap();
        packets[1][HEADER_SIZE] ^= 1;
        let mut r = Reassembler::new(4);
        assert_eq!(r.insert(&packets[0]), Ok(None));
        assert_eq!(r.insert(&packets[1]), Ok(None));
        assert_eq!(r.insert(&packets[2]), Err(FragmentError::HashMismatch));
        // Header lies.
        let mut bad = fragment(&message, PACKET_MTU).unwrap();
        bad[0][20] = 0;
        assert!(r.insert(&bad[0]).is_err());
        let good = fragment(&message, PACKET_MTU).unwrap();
        let mut liar = good[1].clone();
        liar[21] ^= 1; // other total length, same id
        assert_eq!(r.insert(&good[0]), Ok(None));
        assert_eq!(r.insert(&liar), Err(FragmentError::Inconsistent));
    }

    #[test]
    fn pending_is_bounded() {
        let mut r = Reassembler::new(2);
        for i in 0..5u8 {
            let packets = fragment(&[i; 2_000], PACKET_MTU).unwrap();
            r.insert(&packets[0]).unwrap();
        }
        assert_eq!(r.pending(), 2);
    }

    /// Review 20 nit 1: a one-fragment message completes without evicting
    /// the pending fragments of two interleaved multi-fragment messages.
    #[test]
    fn single_fragment_message_evicts_nothing() {
        let mut reassembler = Reassembler::new(2);
        let a = fragment(&[1u8; 3_000], PACKET_MTU).unwrap();
        let b = fragment(&[2u8; 3_000], PACKET_MTU).unwrap();
        let single = fragment(&[3u8; 98], PACKET_MTU).unwrap();
        assert_eq!((a.len(), b.len(), single.len()), (3, 3, 1));
        assert_eq!(reassembler.insert(&a[0]).unwrap(), None);
        assert_eq!(reassembler.insert(&b[0]).unwrap(), None);
        assert_eq!(reassembler.insert(&single[0]).unwrap(), Some(vec![3u8; 98]));
        assert_eq!(reassembler.pending(), 2);
        for packet in &a[1..2] {
            assert_eq!(reassembler.insert(packet).unwrap(), None);
        }
        assert_eq!(reassembler.insert(&a[2]).unwrap(), Some(vec![1u8; 3_000]));
        assert_eq!(reassembler.insert(&b[1]).unwrap(), None);
        assert_eq!(reassembler.insert(&b[2]).unwrap(), Some(vec![2u8; 3_000]));
    }
}
