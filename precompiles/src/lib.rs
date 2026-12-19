#![cfg(feature = "agave-unstable-api")]
#![cfg_attr(docsrs, feature(doc_cfg))]
use {
    agave_feature_set::FeatureSet, solana_message::compiled_instruction::CompiledInstruction,
    solana_precompile_error::PrecompileError, solana_pubkey::Pubkey, std::sync::LazyLock,
};

pub mod ed25519;
pub mod mldsa;
pub mod mldsa_account;
pub mod secp256k1;
pub mod secp256r1;

/// All precompiled programs must implement the `Verify` function
pub type Verify = fn(&[u8], &[&[u8]], &FeatureSet) -> std::result::Result<(), PrecompileError>;

/// Information on a precompiled program
pub struct Precompile {
    /// Program id
    pub program_id: Pubkey,
    /// Feature to enable on, `None` indicates always enabled
    pub feature: Option<Pubkey>,
    /// X1: feature that turns the precompile off again (`None`: never)
    pub disable_feature: Option<Pubkey>,
    /// Verification function
    pub verify_fn: Verify,
}
impl Precompile {
    /// Creates a new `Precompile`
    pub fn new(program_id: Pubkey, feature: Option<Pubkey>, verify_fn: Verify) -> Self {
        Precompile {
            program_id,
            feature,
            disable_feature: None,
            verify_fn,
        }
    }
    /// X1: this precompile, turned off once `feature` is active.
    pub fn disabled_by(mut self, feature: Pubkey) -> Self {
        self.disable_feature = Some(feature);
        self
    }
    /// Check if a program id is this precompiled program
    pub fn check_id<F>(&self, program_id: &Pubkey, is_enabled: F) -> bool
    where
        F: Fn(&Pubkey) -> bool,
    {
        self.feature
            .is_none_or(|ref feature_id| is_enabled(feature_id))
            && self
                .disable_feature
                .is_none_or(|ref feature_id| !is_enabled(feature_id))
            && self.program_id == *program_id
    }
    /// Verify this precompiled program
    pub fn verify(
        &self,
        data: &[u8],
        instruction_datas: &[&[u8]],
        feature_set: &FeatureSet,
    ) -> std::result::Result<(), PrecompileError> {
        (self.verify_fn)(data, instruction_datas, feature_set)
    }
}

/// The list of all precompiled programs
static PRECOMPILES: LazyLock<Vec<Precompile>> = LazyLock::new(|| {
    vec![
        Precompile::new(
            solana_sdk_ids::secp256k1_program::id(),
            None, // always enabled (X1: until disable_classical_signature_verifiers)
            secp256k1::verify,
        )
        .disabled_by(agave_feature_set::disable_classical_signature_verifiers::id()),
        Precompile::new(
            solana_sdk_ids::ed25519_program::id(),
            None, // always enabled (X1: until disable_classical_signature_verifiers)
            ed25519::verify,
        )
        .disabled_by(agave_feature_set::disable_classical_signature_verifiers::id()),
        Precompile::new(
            solana_sdk_ids::secp256r1_program::id(),
            None, // always enabled (X1: until disable_classical_signature_verifiers)
            secp256r1::verify,
        )
        .disabled_by(agave_feature_set::disable_classical_signature_verifiers::id()),
        Precompile::new(
            x1_mldsa_program::id(),
            Some(agave_feature_set::enable_mldsa_precompile::id()),
            mldsa::verify,
        ),
        Precompile::new(
            x1_mldsa_account::id(),
            Some(agave_feature_set::enable_mldsa_accounts::id()),
            mldsa_account::verify,
        ),
    ]
});

/// Check if a program is a precompiled program
pub fn is_precompile<F>(program_id: &Pubkey, is_enabled: F) -> bool
where
    F: Fn(&Pubkey) -> bool,
{
    PRECOMPILES
        .iter()
        .any(|precompile| precompile.check_id(program_id, |feature_id| is_enabled(feature_id)))
}

/// Find an enabled precompiled program
pub fn get_precompile<F>(program_id: &Pubkey, is_enabled: F) -> Option<&Precompile>
where
    F: Fn(&Pubkey) -> bool,
{
    PRECOMPILES
        .iter()
        .find(|precompile| precompile.check_id(program_id, |feature_id| is_enabled(feature_id)))
}

pub fn get_precompiles<'a>() -> &'a [Precompile] {
    &PRECOMPILES
}

/// Check that a program is precompiled and if so verify it
pub fn verify_if_precompile(
    program_id: &Pubkey,
    precompile_instruction: &CompiledInstruction,
    all_instructions: &[CompiledInstruction],
    feature_set: &FeatureSet,
) -> Result<(), PrecompileError> {
    for precompile in PRECOMPILES.iter() {
        if precompile.check_id(program_id, |feature_id| feature_set.is_active(feature_id)) {
            let instruction_datas: Vec<_> = all_instructions
                .iter()
                .map(|instruction| instruction.data.as_ref())
                .collect();
            return precompile.verify(
                &precompile_instruction.data,
                &instruction_datas,
                feature_set,
            );
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn test_verify_with_alignment(
    verify: Verify,
    instruction_data: &[u8],
    instruction_datas: &[&[u8]],
    feature_set: &FeatureSet,
) -> Result<(), PrecompileError> {
    // Copy instruction data.
    let mut instruction_data_copy = vec![0u8; instruction_data.len().checked_add(1).unwrap()];
    instruction_data_copy[0..instruction_data.len()].copy_from_slice(instruction_data);
    // Verify the instruction data.
    let result = verify(
        &instruction_data_copy[..instruction_data.len()],
        instruction_datas,
        feature_set,
    );

    // Shift alignment by 1 to test `verify` does not rely on alignment.
    instruction_data_copy[1..].copy_from_slice(instruction_data);
    let result_shifted = verify(&instruction_data_copy[1..], instruction_datas, feature_set);
    assert_eq!(result, result_shifted);
    result
}

#[cfg(test)]
mod x1_classical_gate_tests {
    use {super::*, agave_feature_set::disable_classical_signature_verifiers};

    #[test]
    fn classical_precompiles_follow_the_disable_gate() {
        let classical = [
            solana_sdk_ids::ed25519_program::id(),
            solana_sdk_ids::secp256k1_program::id(),
            solana_sdk_ids::secp256r1_program::id(),
        ];
        let pq = [x1_mldsa_program::id(), x1_mldsa_account::id()];
        let gate = disable_classical_signature_verifiers::id();
        let off = |id: &Pubkey| *id != gate;
        let on = |_: &Pubkey| true;
        for id in &classical {
            assert!(is_precompile(id, off));
            assert!(get_precompile(id, off).is_some());
            assert!(!is_precompile(id, on));
            assert!(get_precompile(id, on).is_none());
        }
        for id in &pq {
            assert!(is_precompile(id, on));
        }
        // verify_if_precompile: with the gate an (invalid) ed25519
        // instruction is no longer verified as a precompile; the runtime
        // then runs it as a program, which does not exist, and fails it.
        let mut with_gate = FeatureSet::all_enabled();
        with_gate.activate(&gate, 0);
        let without_gate = FeatureSet::all_enabled();
        let ix = CompiledInstruction::new_from_raw_parts(0, vec![1, 0], vec![]);
        let ed = solana_sdk_ids::ed25519_program::id();
        assert!(verify_if_precompile(&ed, &ix, std::slice::from_ref(&ix), &without_gate).is_err());
        assert!(verify_if_precompile(&ed, &ix, std::slice::from_ref(&ix), &with_gate).is_ok());
        assert!(!without_gate.is_active(&gate));
    }
}
