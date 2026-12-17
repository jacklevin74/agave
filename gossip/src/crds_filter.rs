use {
    crate::{crds_data::CrdsData, crds_value::CrdsValue},
    solana_pubkey::Pubkey,
    std::collections::{HashMap, HashSet},
};

pub(crate) enum GossipFilterDirection {
    Ingress,
    EgressPush,
    EgressPullResponse,
}

/// Minimum number of staked nodes for enforcing stakes in gossip.
const MIN_NUM_STAKED_NODES: usize = 500;

/// Minimum stake that a node should have so that all its CRDS values are
/// propagated through gossip (below this only subset of CRDS is propagated).
pub(crate) const MIN_STAKE_FOR_GOSSIP: u64 = solana_native_token::LAMPORTS_PER_SOL;

/// Returns false if the CRDS value should be discarded.
/// `direction` controls whether we are looking at
/// incoming packet (via Push or PullResponse) or
/// we are about to make a packet.
#[cfg(test)]
#[must_use]
pub(crate) fn should_retain_crds_value(
    value: &CrdsValue,
    stakes: &HashMap<Pubkey, u64>,
    direction: GossipFilterDirection,
) -> bool {
    should_retain_crds_value_with_origins(value, stakes, direction, None)
}

/// [`should_retain_crds_value`], with (external audit L4) the origins whose
/// ML-DSA chunks (identity bindings, CRDS attestations) are kept: the nodes
/// staked in the previous, current or next epoch, as the ML-DSA identity
/// service sets them. Without them (before the service's first pass, or an
/// empty set), section 3 item 12: chunks are kept only from origins with
/// stake in `stakes`, whatever the number of staked nodes (the
/// staked-gossip rule, which keeps every origin below
/// [`MIN_NUM_STAKED_NODES`] staked nodes, does not apply to them); every
/// origin's while `stakes` is empty (no bank yet: a cold start must not
/// drop the bindings it needs).
#[inline]
#[must_use]
pub(crate) fn should_retain_crds_value_with_origins(
    value: &CrdsValue,
    stakes: &HashMap<Pubkey, u64>,
    direction: GossipFilterDirection,
    chunk_origins: Option<&HashSet<Pubkey>>,
) -> bool {
    let retain_if_staked = || {
        stakes.len() < MIN_NUM_STAKED_NODES || {
            let stake = stakes.get(&value.pubkey()).copied();
            stake.unwrap_or_default() >= MIN_STAKE_FOR_GOSSIP
        }
    };

    let retain_chunk = || match chunk_origins.filter(|origins| !origins.is_empty()) {
        Some(origins) => origins.contains(&value.pubkey()),
        None => stakes.is_empty() || stakes.get(&value.pubkey()).is_some_and(|stake| *stake > 0),
    };

    use GossipFilterDirection::*;
    match value.data() {
        // All nodes can send ContactInfo
        CrdsData::ContactInfo(_) => true,
        // Unstaked nodes can still serve snapshots.
        CrdsData::SnapshotHashes(_) => true,
        CrdsData::DuplicateShred(_, _) | CrdsData::EpochSlots(_, _) | CrdsData::Vote(_, _) => false,
        CrdsData::LowestSlot(0, _) => match direction {
            Ingress => retain_if_staked(),
            EgressPush | EgressPullResponse => false,
        },
        // Fully deprecated messages
        CrdsData::AccountsHashes(_) => false,
        CrdsData::LegacyContactInfo(_) => false,
        CrdsData::LegacySnapshotHashes(_) => false,
        CrdsData::LegacyVersion(_) => false,
        CrdsData::LowestSlot(1.., _) => false,
        CrdsData::NodeInstance(_) => false,
        CrdsData::RestartHeaviestFork(_) | CrdsData::RestartLastVotedForkSlots(_) => {
            match direction {
                Ingress => true,
                EgressPush | EgressPullResponse => false,
            }
        }
        CrdsData::Version(_) => false,
        // X1: ML-DSA identity bindings matter for staked nodes only (leaders);
        // ClusterInfo also drops them while enable_mldsa_identity_binding is
        // inactive.
        CrdsData::MlDsaIdentityBindingChunk(_) => retain_chunk(),
        // X1 gap 7: attestations are checked for anchored (staked) origins
        // only; ClusterInfo also drops them while
        // enable_mldsa_crds_attestation is inactive.
        CrdsData::MlDsaCrdsAttestationChunk(_) => retain_chunk(),
    }
}
