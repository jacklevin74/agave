#![cfg(feature = "agave-unstable-api")]

mod mldsa_identity_anchor;
pub mod vote_processor;
pub mod vote_state;

pub use solana_vote_interface::{
    authorized_voters, error as vote_error, instruction as vote_instruction,
    program::{check_id, id},
};
