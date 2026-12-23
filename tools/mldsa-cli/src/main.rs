//! `mldsa-cli`: ML-DSA (FIPS 204) keys, X1 address derivation and v1
//! transactions for the ML-DSA precompile and native-account paths.

use {
    anyhow::{Context, Result, anyhow, bail, ensure},
    clap::{Args, Parser, Subcommand},
    serde_json::json,
    solana_commitment_config::CommitmentConfig,
    solana_keypair::{Keypair, read_keypair_file},
    solana_pubkey::Pubkey,
    solana_rpc_client::rpc_client::RpcClient,
    solana_signer::Signer,
    std::{path::PathBuf, process::ExitCode},
    x1_mldsa_cli::{
        MlDsaKeypair, key, native, parse_parameter_set,
        tx::{self, TxOptions},
    },
};

#[derive(Parser)]
#[command(name = "mldsa-cli", version, about = "ML-DSA (FIPS 204) client for X1")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

// Parsed once at startup; boxing the larger variants buys nothing.
#[allow(clippy::large_enum_variant)]
#[derive(Subcommand)]
enum Cmd {
    /// Generate an ML-DSA key file (mode 0600). The secret seed is never printed.
    Keygen {
        /// Output key file.
        #[arg(long, default_value = "mldsa-key.json")]
        out: PathBuf,
        /// Parameter set (87 = default, 44 or 65). Native accounts take 87
        /// or 44; ML-DSA-87 needs enable_mldsa_87 and, at ~7.5 KB per tx,
        /// enable_tx_v1_8k. ML-DSA-44 stays available as an explicit option.
        #[arg(long, default_value_t = 87)]
        param: u8,
        /// Overwrite an existing file.
        #[arg(long)]
        force: bool,
    },
    /// Generate an ML-DSA validator identity key file (mode 0600) for
    /// `agave-validator --mldsa-identity`. Same file format as `keygen`; the
    /// level must be 87 (default) or 44. Prints the short key commitment
    /// only, never the seed.
    IdentityKeygen {
        /// Output key file.
        #[arg(long)]
        out: PathBuf,
        /// Parameter set: 87 (default) or 44.
        #[arg(long, default_value_t = 87)]
        param: u8,
        /// Overwrite an existing file.
        #[arg(long)]
        force: bool,
    },
    /// Set or rotate the validator's on-chain ML-DSA identity anchor: the
    /// commitment to its ML-DSA identity key in its vote account
    /// (enable_mldsa_identity_anchor). Signed by the node identity and the
    /// vote account's authorized withdrawer (Ed25519, or a native ML-DSA
    /// account with --withdrawer-mldsa, which require_mldsa_identity_anchor
    /// demands for a first set) and, through the ML-DSA precompile, by the
    /// identity key: the new key for a first set, the anchored key for a
    /// rotation (--new-key). An ML-DSA-87 signer needs enable_tx_v1_8k (the
    /// transaction is ~7.7 KB); with --withdrawer-mldsa use ML-DSA-44 keys
    /// (two ML-DSA-87 signatures do not fit in 12 KB).
    IdentityAnchor {
        #[command(flatten)]
        net: NetArgs,
        /// The vote account.
        #[arg(long)]
        vote_account: Pubkey,
        /// The node identity keypair (Ed25519; must be the vote account's
        /// node identity). May be the same file as --payer.
        #[arg(long)]
        identity: PathBuf,
        #[command(flatten)]
        withdrawer: WithdrawerArgs,
        /// ML-DSA identity key: the key to anchor (set), or the anchored key
        /// (rotate).
        #[arg(long)]
        key: PathBuf,
        /// Rotate the anchor to this ML-DSA identity key (signed by --key).
        #[arg(long)]
        new_key: Option<PathBuf>,
        /// Record sequence the change applies to (default: read from the
        /// vote account).
        #[arg(long)]
        sequence: Option<u64>,
        /// Anchored slot of the record the change applies to (default: read
        /// from the vote account).
        #[arg(long)]
        anchored_slot: Option<u64>,
        #[command(flatten)]
        txo: TxArgs,
    },
    /// Change the node identity of a vote account (UpdateValidatorIdentity,
    /// signed by the withdrawer and the new identity). If the account holds
    /// an active ML-DSA identity anchor, the anchored key must sign too
    /// (--key; enable_mldsa_identity_anchor) and the record is retired.
    /// Under require_mldsa_identity_anchor the withdrawer of an anchored
    /// account must be a native ML-DSA account (--withdrawer-mldsa).
    IdentityChange {
        #[command(flatten)]
        net: NetArgs,
        #[arg(long)]
        vote_account: Pubkey,
        #[command(flatten)]
        withdrawer: WithdrawerArgs,
        /// The new node identity keypair (Ed25519).
        #[arg(long)]
        new_identity: PathBuf,
        /// The anchored ML-DSA identity key (needed while the account is
        /// anchored).
        #[arg(long)]
        key: Option<PathBuf>,
        #[command(flatten)]
        txo: TxArgs,
    },
    /// Withdraw the whole balance of a vote account (closing it), signed by
    /// the withdrawer; if the account holds an active ML-DSA identity anchor
    /// the anchored key must sign too (--key; enable_mldsa_identity_anchor).
    VoteClose {
        #[command(flatten)]
        net: NetArgs,
        #[arg(long)]
        vote_account: Pubkey,
        #[command(flatten)]
        withdrawer: WithdrawerArgs,
        /// Recipient of the balance.
        #[arg(long)]
        recipient: Pubkey,
        /// The anchored ML-DSA identity key (needed while the account is
        /// anchored).
        #[arg(long)]
        key: Option<PathBuf>,
        #[command(flatten)]
        txo: TxArgs,
    },
    /// Show the ML-DSA identity anchor record of a vote account.
    IdentityAnchorShow {
        #[arg(long, default_value = "http://127.0.0.1:18899")]
        url: String,
        #[arg(long)]
        vote_account: Pubkey,
        /// Print one JSON object.
        #[arg(long)]
        json: bool,
    },
    /// Generate a throwaway Ed25519 keypair file (Solana JSON format, mode 0600)
    /// for use as --payer / --ed25519.
    Ed25519Keygen {
        #[arg(long, required_unless_present = "show")]
        out: Option<PathBuf>,
        #[arg(long)]
        force: bool,
        /// Print the public key of an existing Ed25519 keypair file instead.
        #[arg(long, conflicts_with = "out")]
        show: Option<PathBuf>,
    },
    /// Print the public key (hex) of a key file.
    Pubkey {
        #[arg(long)]
        key: PathBuf,
        /// Print base64 instead of hex.
        #[arg(long)]
        base64: bool,
        /// Also write an identity public-key file (no secret; kind
        /// `x1-mldsa-public-key`), e.g. for `solana-genesis
        /// --mldsa-identity-anchor`. Level 44 or 87 keys only.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Native ML-DSA account address (v2, off-curve): first bump in 255..0 with
    /// sha256("x1-mldsa-account-v2" || p || pubkey || bump) not an Ed25519 point,
    /// p = 44 or 87 (ML-DSA-44 / ML-DSA-87 keys; ML-DSA-65 is refused).
    NativeAddress {
        #[arg(long)]
        key: PathBuf,
    },
    /// Sign a message (pure ML-DSA, optional context); prints the signature hex.
    Sign {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        msg_hex: String,
        #[arg(long, default_value = "")]
        ctx_hex: String,
    },
    /// Verify a signature against a key file or a hex public key.
    Verify {
        #[arg(long, conflicts_with = "pubkey_hex")]
        key: Option<PathBuf>,
        #[arg(long)]
        pubkey_hex: Option<String>,
        #[arg(long, default_value_t = 87)]
        param: u8,
        #[arg(long)]
        msg_hex: String,
        #[arg(long, default_value = "")]
        ctx_hex: String,
        #[arg(long)]
        sig_hex: String,
    },
    /// Send a v1 tx with one self-contained ML-DSA precompile instruction.
    VerifySend {
        #[command(flatten)]
        net: NetArgs,
        #[arg(long)]
        key: PathBuf,
        /// Message to sign (hex). Default: sha256("x1-mldsa-smoke" || blockhash).
        #[arg(long)]
        msg_hex: Option<String>,
        #[arg(long, default_value = "")]
        ctx_hex: String,
        #[command(flatten)]
        txo: TxArgs,
    },
    /// Send a v1 tx with an ML-DSA and an Ed25519 precompile instruction over the same message.
    HybridSend {
        #[command(flatten)]
        net: NetArgs,
        #[arg(long)]
        key: PathBuf,
        /// Ed25519 keypair whose signature accompanies the ML-DSA one.
        #[arg(long)]
        ed25519: PathBuf,
        #[arg(long)]
        msg_hex: String,
        #[arg(long, default_value = "")]
        ctx_hex: String,
        #[command(flatten)]
        txo: TxArgs,
    },
    /// Authority changes on a vote account (SIGAUDIT NC6): voter,
    /// withdrawer, voter with BLS key, commission, partial withdraw. On an
    /// anchored account (enable_mldsa_anchor_authority) the anchored ML-DSA
    /// identity key signs the exact instruction too (--key).
    Vote {
        #[command(subcommand)]
        cmd: VoteCmd,
    },
    /// Stake operations by the account's authority, which may be a native
    /// ML-DSA account (require_mldsa_stake_authority) (SIGAUDIT NC6).
    Stake {
        #[command(subcommand)]
        cmd: StakeCmd,
    },
    /// Standalone BLS voting keys (SIGAUDIT GD8): `keygen` writes one for
    /// `agave-validator --authorized-voter-bls-keypair`; register it with
    /// `vote authorize-bls`.
    Bls {
        #[command(subcommand)]
        cmd: BlsCmd,
    },
    /// Re-key records of Ed25519 addresses (x1_mldsa_rekey_program; SIGAUDIT
    /// NC6, docs/x1-pq/05-user-transactions.md).
    Rekey {
        #[command(subcommand)]
        cmd: RekeyCmd,
    },
    /// Feature governance (SIGAUDIT NC1, docs/x1-pq/README.md): transactions
    /// signed by the governance ML-DSA key. The key file is only read to sign.
    Governance {
        #[command(subcommand)]
        cmd: GovernanceCmd,
    },
    /// Submit a transaction signed elsewhere, e.g. offline with --dry-run
    /// (the printed base64), such as `governance activate --offline`.
    SendRaw {
        /// JSON-RPC URL.
        #[arg(long, default_value = "http://127.0.0.1:18899")]
        url: String,
        /// The base64 wire transaction, or @FILE to read it from a file.
        transaction: String,
        #[arg(long)]
        skip_preflight: bool,
        #[arg(long)]
        json: bool,
    },
    /// ML-DSA-signed release manifests (SIGAUDIT NC9): build, sign and
    /// verify; `agave-install init --mldsa-release-key <key id>` checks them.
    Release {
        #[command(subcommand)]
        cmd: ReleaseCmd,
    },
    /// Native ML-DSA accounts (enable_mldsa_accounts), see docs/mldsa/native-accounts.md.
    /// ML-DSA-87 (default) or ML-DSA-44 keys; -87 needs enable_mldsa_87 and enable_tx_v1_8k.
    Account {
        #[command(subcommand)]
        cmd: AccountCmd,
    },
}

#[derive(Args)]
struct NetArgs {
    /// JSON-RPC URL.
    #[arg(long, default_value = "http://127.0.0.1:18899")]
    url: String,
    /// Ed25519 fee payer keypair (throwaway / relayer). Required unless a
    /// native ML-DSA account signs and pays (--withdrawer-mldsa).
    #[arg(long)]
    payer: Option<PathBuf>,
    /// Use this recent blockhash instead of asking the RPC (offline signing / --dry-run).
    #[arg(long)]
    blockhash: Option<solana_hash::Hash>,
}

#[derive(Args)]
struct TxArgs {
    /// v1 compute-unit limit (0 = omit from the tx config).
    /// Default: 10000 for precompile txs, the native-transfer default for `account transfer`.
    #[arg(long)]
    cu_limit: Option<u32>,
    /// v1 loaded-accounts-data-size limit (0 = omit).
    /// Default: 65536 for precompile txs, the native-transfer default for `account transfer`.
    #[arg(long)]
    loaded_data_limit: Option<u32>,
    /// v1 priority fee in lamports (0 = omit).
    #[arg(long, default_value_t = 0)]
    priority_fee: u64,
    /// Skip RPC preflight simulation.
    #[arg(long)]
    skip_preflight: bool,
    /// Build and sign, print size and base64, but do not send.
    #[arg(long)]
    dry_run: bool,
    /// Print the result as one JSON object.
    #[arg(long)]
    json: bool,
    /// Negative test: flip one bit of the ML-DSA signature, so the tx must fail.
    #[arg(long)]
    tamper: bool,
}

const PRECOMPILE_CU: u32 = 10_000;
/// ML-DSA-87 precompile signature (38,400) + vote program (2,100) + margin.
const IDENTITY_ANCHOR_CU: u32 = x1_mldsa_cli::authority::ANCHOR_OP_CU;
const PRECOMPILE_LOADED: u32 = x1_mldsa_cli::authority::ANCHOR_OP_LOADED;

impl TxArgs {
    fn options(&self, default_cu: u32, default_loaded: u32) -> TxOptions {
        let nz32 = |v: u32| (v != 0).then_some(v);
        TxOptions {
            compute_unit_limit: nz32(self.cu_limit.unwrap_or(default_cu)),
            loaded_accounts_data_size_limit: nz32(self.loaded_data_limit.unwrap_or(default_loaded)),
            priority_fee: (self.priority_fee != 0).then_some(self.priority_fee),
        }
    }
}

/// A vote account's authorized withdrawer (Review 16 M1).
#[derive(Args)]
struct WithdrawerArgs {
    /// The vote account's authorized withdrawer as an Ed25519 keypair file
    /// (may be the same file as --payer, which pays).
    #[arg(
        long,
        required_unless_present = "withdrawer_mldsa",
        conflicts_with = "withdrawer_mldsa"
    )]
    withdrawer: Option<PathBuf>,
    /// The withdrawer as a native ML-DSA account key file: it signs and pays
    /// (--payer is not used).
    #[arg(long)]
    withdrawer_mldsa: Option<PathBuf>,
    /// The ML-DSA key a re-key record commits --withdrawer to (under
    /// require_mldsa_rekey_signature): the withdrawer pays and this key signs
    /// the auth entry (--payer is not used). The other Ed25519 signer
    /// (identity) must not be re-keyed: one auth entry per transaction.
    #[arg(long, requires = "withdrawer")]
    withdrawer_rekey_key: Option<PathBuf>,
}

/// The loaded withdrawer and, for an Ed25519 one, the fee payer.
struct LoadedWithdrawer {
    ed25519: Option<(Keypair, Keypair)>,
    mldsa: Option<MlDsaKeypair>,
    rekeyed: Option<(Keypair, MlDsaKeypair)>,
}

impl LoadedWithdrawer {
    fn read(args: &WithdrawerArgs, net: &NetArgs) -> Result<Self> {
        // Review 17 nit 5: options that would be ignored are refused.
        if net.payer.is_some()
            && (args.withdrawer_mldsa.is_some() || args.withdrawer_rekey_key.is_some())
        {
            bail!(
                "--payer is not used with --withdrawer-mldsa or --withdrawer-rekey-key (the \
                 withdrawer pays)"
            );
        }
        if args.withdrawer_rekey_key.is_some() && args.withdrawer.is_none() {
            bail!("--withdrawer-rekey-key needs --withdrawer (the re-keyed Ed25519 withdrawer)");
        }
        Ok(match (&args.withdrawer, &args.withdrawer_mldsa) {
            (Some(path), None) if args.withdrawer_rekey_key.is_some() => Self {
                ed25519: None,
                mldsa: None,
                rekeyed: Some((
                    read_payer(path)?,
                    MlDsaKeypair::read(args.withdrawer_rekey_key.as_ref().unwrap())?,
                )),
            },
            (Some(path), None) => {
                let payer = net
                    .payer
                    .as_ref()
                    .ok_or_else(|| anyhow!("--payer is required with --withdrawer"))?;
                Self {
                    ed25519: Some((read_payer(path)?, read_payer(payer)?)),
                    mldsa: None,
                    rekeyed: None,
                }
            }
            (None, Some(path)) => Self {
                ed25519: None,
                mldsa: Some(MlDsaKeypair::read(path)?),
                rekeyed: None,
            },
            _ => bail!("give exactly one of --withdrawer and --withdrawer-mldsa"),
        })
    }

    fn get(&self) -> x1_mldsa_cli::authority::Authority<'_> {
        use x1_mldsa_cli::authority::Authority;
        match (&self.ed25519, &self.mldsa, &self.rekeyed) {
            (Some((withdrawer, payer)), _, _) => Authority::Ed25519 {
                authority: withdrawer,
                payer: Some(payer),
            },
            (None, Some(key), _) => Authority::MlDsa(key),
            (None, None, Some((authority, committed))) => Authority::Rekeyed {
                authority,
                committed,
            },
            (None, None, None) => unreachable!("checked in read"),
        }
    }
}

/// Build the withdrawer's transaction of `op`, sign it and send (or print).
fn send_anchor_op(
    net: &NetArgs,
    txo: &TxArgs,
    label: &str,
    withdrawer: &LoadedWithdrawer,
    vote_account: &Pubkey,
    genesis_hash: &[u8; 32],
    op: &x1_mldsa_cli::authority::AnchorOp<'_>,
    default_cu: u32,
) -> Result<()> {
    use x1_mldsa_cli::authority::{Authority, anchor_op_instructions, anchor_op_transaction};
    let client = rpc(&net.url);
    let blockhash = blockhash_or_latest(&client, net.blockhash)?;
    let authority = withdrawer.get();
    let opts = txo.options(default_cu, PRECOMPILE_LOADED);
    let mut tx =
        anchor_op_transaction(op, vote_account, &authority, genesis_hash, blockhash, &opts)?;
    if txo.tamper {
        tx = match &authority {
            Authority::MlDsa(_) | Authority::Rekeyed { .. } => native::tamper(tx)?,
            Authority::Ed25519 { authority, payer } => {
                let (_, extra) =
                    anchor_op_instructions(op, vote_account, &authority.pubkey(), genesis_hash)?;
                let payer = payer.unwrap_or(authority);
                let mut signers = vec![*authority];
                signers.extend(extra);
                let signers = tx::unique_signers(payer, &signers);
                tx::tamper_mldsa_signature(tx, &signers)?
            }
        };
    }
    finish_send(&client, &tx, txo, label)
}

/// The cluster's genesis hash (signed into every anchor message).
fn genesis_hash_of(url: &str) -> Result<[u8; 32]> {
    Ok(rpc(url)
        .get_genesis_hash()
        .with_context(|| format!("getGenesisHash from {url}"))?
        .to_bytes())
}

/// The current authority of a vote or stake account and the fee payer.
#[derive(Args)]
struct AuthorityArgs {
    /// JSON-RPC URL.
    #[arg(long, default_value = "http://127.0.0.1:18899")]
    url: String,
    /// The current authority as an Ed25519 keypair file.
    #[arg(
        long,
        required_unless_present = "authority_mldsa",
        conflicts_with = "authority_mldsa"
    )]
    authority: Option<PathBuf>,
    /// The current authority as a native ML-DSA account key file (it pays
    /// and signs).
    #[arg(long)]
    authority_mldsa: Option<PathBuf>,
    /// Ed25519 fee payer (with --authority; default: the authority).
    #[arg(long, conflicts_with = "authority_mldsa")]
    payer: Option<PathBuf>,
    /// The ML-DSA key a re-key record commits --authority to (under
    /// require_mldsa_rekey_signature): the authority pays and this key signs
    /// the transaction's auth entry.
    #[arg(long, requires = "authority", conflicts_with = "payer")]
    rekey_key: Option<PathBuf>,
    /// Use this recent blockhash instead of asking the RPC.
    #[arg(long)]
    blockhash: Option<solana_hash::Hash>,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum VoteAuthorityKind {
    Voter,
    Withdrawer,
}

#[derive(Subcommand)]
enum VoteCmd {
    /// Authorize a new voter or withdrawer.
    Authorize {
        #[command(flatten)]
        auth: AuthorityArgs,
        #[arg(long)]
        vote_account: Pubkey,
        /// The anchored ML-DSA identity key (needed while the account is
        /// anchored and enable_mldsa_anchor_authority is active).
        #[arg(long)]
        key: Option<PathBuf>,
        #[arg(long, value_enum)]
        kind: VoteAuthorityKind,
        /// The new authority's address.
        #[arg(
            long,
            required_unless_present = "new_authority_mldsa",
            conflicts_with = "new_authority_mldsa"
        )]
        new_authority: Option<Pubkey>,
        /// The new authority as a native ML-DSA account key file (its
        /// address is derived from the key: no typo can lose the account).
        #[arg(long)]
        new_authority_mldsa: Option<PathBuf>,
        /// Authorize a native ML-DSA withdrawer on an account anchored with
        /// an ML-DSA-87 key anyway (see the refusal message).
        #[arg(long)]
        force: bool,
        #[command(flatten)]
        txo: TxArgs,
    },
    /// Authorize a new voter together with its BLS key (a standalone BLS
    /// key file from `bls keygen`, with its proof of possession).
    AuthorizeBls {
        #[command(flatten)]
        auth: AuthorityArgs,
        #[arg(long)]
        vote_account: Pubkey,
        #[arg(long)]
        key: Option<PathBuf>,
        /// The new authorized voter.
        #[arg(long)]
        new_voter: Pubkey,
        /// BLS keypair file (`mldsa-cli bls keygen`).
        #[arg(long)]
        bls_keypair: PathBuf,
        #[command(flatten)]
        txo: TxArgs,
    },
    /// Update the commission (percent).
    Commission {
        #[command(flatten)]
        auth: AuthorityArgs,
        #[arg(long)]
        vote_account: Pubkey,
        #[arg(long)]
        key: Option<PathBuf>,
        #[arg(long)]
        commission: u8,
        #[command(flatten)]
        txo: TxArgs,
    },
    /// Withdraw part of the balance (all of it closes the account: use
    /// `vote-close`).
    Withdraw {
        #[command(flatten)]
        auth: AuthorityArgs,
        #[arg(long)]
        vote_account: Pubkey,
        #[arg(long)]
        key: Option<PathBuf>,
        #[arg(long)]
        lamports: u64,
        #[arg(long)]
        recipient: Pubkey,
        #[command(flatten)]
        txo: TxArgs,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum StakeAuthorityKind {
    Staker,
    Withdrawer,
}

#[derive(Subcommand)]
enum StakeCmd {
    /// Authorize a new staker or withdrawer (e.g. move an Ed25519 authority
    /// to a native ML-DSA address before require_mldsa_stake_authority).
    Authorize {
        #[command(flatten)]
        auth: AuthorityArgs,
        #[arg(long)]
        stake_account: Pubkey,
        #[arg(long, value_enum)]
        kind: StakeAuthorityKind,
        #[arg(long)]
        new_authority: Pubkey,
        #[command(flatten)]
        txo: TxArgs,
    },
    /// Delegate to a vote account (signed by the staker).
    Delegate {
        #[command(flatten)]
        auth: AuthorityArgs,
        #[arg(long)]
        stake_account: Pubkey,
        #[arg(long)]
        vote_account: Pubkey,
        #[command(flatten)]
        txo: TxArgs,
    },
    /// Deactivate (signed by the staker).
    Deactivate {
        #[command(flatten)]
        auth: AuthorityArgs,
        #[arg(long)]
        stake_account: Pubkey,
        #[command(flatten)]
        txo: TxArgs,
    },
    /// Withdraw (signed by the withdrawer).
    Withdraw {
        #[command(flatten)]
        auth: AuthorityArgs,
        #[arg(long)]
        stake_account: Pubkey,
        #[arg(long)]
        lamports: u64,
        #[arg(long)]
        recipient: Pubkey,
        #[command(flatten)]
        txo: TxArgs,
    },
}

#[derive(Subcommand)]
enum BlsCmd {
    /// Generate a random BLS keypair file (mode 0600). Prints the public key
    /// only.
    Keygen {
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        force: bool,
    },
    /// Print the public key of a BLS keypair file and, with --vote-account,
    /// its proof of possession for that vote account (both public).
    Pubkey {
        #[arg(long)]
        keypair: PathBuf,
        #[arg(long)]
        vote_account: Option<Pubkey>,
    },
}

#[derive(Subcommand)]
enum RekeyCmd {
    /// Register the re-key record of an Ed25519 address (the owner signs;
    /// the ML-DSA key proves possession). Closed once
    /// require_mldsa_rekey_signature is active.
    Register {
        #[command(flatten)]
        net: NetArgs,
        /// The Ed25519 owner keypair (may be the same file as --payer).
        #[arg(long)]
        owner: PathBuf,
        /// The ML-DSA key to commit to (44 or 87).
        #[arg(long)]
        key: PathBuf,
        #[command(flatten)]
        txo: TxArgs,
    },
    /// Re-point the record to a new ML-DSA key (signed by the committed key
    /// only; --payer pays).
    Replace {
        #[command(flatten)]
        net: NetArgs,
        /// The re-keyed Ed25519 address.
        #[arg(long)]
        owner_address: Pubkey,
        /// The currently committed ML-DSA key.
        #[arg(long)]
        key: PathBuf,
        /// The new ML-DSA key.
        #[arg(long)]
        new_key: PathBuf,
        #[command(flatten)]
        txo: TxArgs,
    },
    /// Transfer by a re-keyed Ed25519 address, as the sunset demands: an
    /// auth entry by the committed key and `prove` (the owner pays).
    Transfer {
        #[arg(long, default_value = "http://127.0.0.1:18899")]
        url: String,
        #[arg(long)]
        owner: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        to: Pubkey,
        #[arg(long)]
        lamports: u64,
        #[arg(long)]
        blockhash: Option<solana_hash::Hash>,
        #[command(flatten)]
        txo: TxArgs,
    },
    /// Show the re-key record of an address.
    Show {
        #[arg(long, default_value = "http://127.0.0.1:18899")]
        url: String,
        #[arg(long)]
        address: Pubkey,
    },
}

#[derive(Args)]
struct GovernanceArgs {
    /// JSON-RPC URL.
    #[arg(long, default_value = "http://127.0.0.1:18899")]
    url: String,
    /// The governance ML-DSA key file (its native address pays and signs).
    #[arg(long)]
    key: PathBuf,
    /// The governance address of the target cluster's build, if it is not
    /// this build's (`x1_feature_governance::GOVERNANCE`).
    #[arg(long)]
    governance_address: Option<Pubkey>,
    /// Lamports for the new account (default: rent exemption from the RPC).
    #[arg(long)]
    lamports: Option<u64>,
    /// Use this recent blockhash instead of asking the RPC.
    #[arg(long)]
    blockhash: Option<solana_hash::Hash>,
    /// Sign without any RPC call (air-gapped governance key): needs
    /// --blockhash, --lamports and --dry-run; the target account is taken as
    /// absent unless --target-lamports is given, and the pending and
    /// prerequisite checks are skipped (run them online first). Submit the
    /// printed transaction with `mldsa-cli send-raw` before the blockhash
    /// expires (about 150 slots, one to two minutes).
    #[arg(long, requires_all = ["blockhash", "lamports"])]
    offline: bool,
    /// With --offline: the target address is a system account already
    /// holding this many lamports (someone pre-funded it).
    #[arg(long, requires = "offline")]
    target_lamports: Option<u64>,
    /// Activate even if a prerequisite (X1_GATE_PREREQUISITES) is not active.
    #[arg(long)]
    skip_prerequisite_check: bool,
}

#[derive(Subcommand)]
enum ReleaseCmd {
    /// Write a manifest of FILES (SHA-256 and size of each, by file name).
    Manifest {
        /// The release name (no whitespace), e.g. v4.1.0-x1.
        #[arg(long)]
        release: String,
        #[arg(long)]
        out: PathBuf,
        files: Vec<PathBuf>,
    },
    /// Sign a manifest with the release key (pure ML-DSA, context
    /// x1-release-manifest-v1). Writes MANIFEST.sig unless --out.
    Sign {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Verify a manifest's signature against a pinned key id, and FILES
    /// against the manifest.
    Verify {
        #[arg(long)]
        manifest: PathBuf,
        /// Default: MANIFEST.sig.
        #[arg(long)]
        signature: Option<PathBuf>,
        #[arg(long)]
        key_id: String,
        files: Vec<PathBuf>,
    },
    /// Print the key id installers pin (public).
    KeyId {
        #[arg(long)]
        key: PathBuf,
    },
}

fn run_release(cmd: ReleaseCmd) -> Result<()> {
    use x1_mldsa_cli::release;
    let file_name = |path: &PathBuf| -> Result<String> {
        Ok(path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| anyhow!("{}: no file name", path.display()))?
            .to_string())
    };
    let sig_path = |manifest: &PathBuf| {
        let mut path = manifest.clone().into_os_string();
        path.push(".sig");
        PathBuf::from(path)
    };
    match cmd {
        ReleaseCmd::Manifest {
            release: name,
            out,
            files,
        } => {
            let contents = files
                .iter()
                .map(|path| Ok((file_name(path)?, std::fs::read(path)?)))
                .collect::<Result<Vec<_>>>()?;
            let manifest = release::manifest(
                &name,
                contents
                    .iter()
                    .map(|(name, bytes)| (name.as_str(), bytes.as_slice())),
            )?;
            std::fs::write(&out, &manifest)?;
            print!("{manifest}");
        }
        ReleaseCmd::Sign { key, manifest, out } => {
            let key = MlDsaKeypair::read(&key)?;
            let text = std::fs::read_to_string(&manifest)?;
            let signature = release::sign(&key, &text)?;
            let out = out.unwrap_or_else(|| sig_path(&manifest));
            std::fs::write(&out, signature)?;
            println!(
                "wrote {} (key id {})",
                out.display(),
                release::key_id(u8::from(key.parameter_set()), &key.public_key())
            );
        }
        ReleaseCmd::Verify {
            manifest,
            signature,
            key_id,
            files,
        } => {
            let text = std::fs::read_to_string(&manifest)?;
            let signature =
                std::fs::read_to_string(signature.unwrap_or_else(|| sig_path(&manifest)))?;
            release::verify(&key_id, &text, &signature)?;
            for path in &files {
                release::check_file(&text, &file_name(path)?, &std::fs::read(path)?)?;
            }
            println!("ok: signed by {key_id}; {} file(s) match", files.len());
        }
        ReleaseCmd::KeyId { key } => {
            let key = MlDsaKeypair::read(&key)?;
            println!(
                "{}",
                release::key_id(u8::from(key.parameter_set()), &key.public_key())
            );
        }
    }
    Ok(())
}

#[derive(Subcommand)]
enum GovernanceCmd {
    /// Print the governance-derived feature ids (name, seed, id) for an
    /// address (default: this build's governance address). Needs no key.
    Ids {
        #[arg(long)]
        address: Option<Pubkey>,
    },
    /// Activate a governance-derived gate: create its pending feature
    /// account (`create_account_with_seed`, base = governance).
    Activate {
        #[command(flatten)]
        gov: GovernanceArgs,
        /// Gate name (see `governance ids`).
        #[arg(long)]
        feature: String,
        #[command(flatten)]
        txo: TxArgs,
    },
    /// Approve the pending activation of a feature that is not a
    /// governance-derived gate (any upstream or original X1 id, on-curve or
    /// off-curve) under require_mldsa_feature_governance. Approvals cannot
    /// be revoked: by default the feature account must exist and be pending.
    Approve {
        #[command(flatten)]
        gov: GovernanceArgs,
        #[arg(long)]
        feature_id: Pubkey,
        /// Approve without checking that the feature account is pending.
        #[arg(long)]
        skip_pending_check: bool,
        #[command(flatten)]
        txo: TxArgs,
    },
}

#[derive(Subcommand)]
enum AccountCmd {
    /// Airdrop to the native ML-DSA address (plain requestAirdrop; works now).
    Airdrop {
        #[arg(long, default_value = "http://127.0.0.1:48899")]
        url: String,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        lamports: u64,
    },
    /// Transfer from the native ML-DSA account; the ML-DSA key is the fee
    /// payer and only signer (no Ed25519 payer). Needs enable_mldsa_accounts;
    /// an ML-DSA-87 key also needs enable_mldsa_87 and enable_tx_v1_8k (the
    /// transfer is 7487 bytes, over the 4096-byte v1 limit).
    Transfer {
        #[arg(long, default_value = "http://127.0.0.1:48899")]
        url: String,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        to: Pubkey,
        #[arg(long)]
        lamports: u64,
        /// Use this recent blockhash instead of asking the RPC.
        #[arg(long)]
        blockhash: Option<solana_hash::Hash>,
        #[command(flatten)]
        txo: TxArgs,
    },
    /// Show the native account's address and balance.
    Show {
        #[arg(long, default_value = "http://127.0.0.1:48899")]
        url: String,
        #[arg(long)]
        key: PathBuf,
    },
}

fn decode_hex(name: &str, s: &str) -> Result<Vec<u8>> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    hex::decode(s).with_context(|| format!("--{name} is not valid hex"))
}

fn read_payer(path: &PathBuf) -> Result<Keypair> {
    read_keypair_file(path).map_err(|e| anyhow!("reading Ed25519 keypair {}: {e}", path.display()))
}

fn rpc(url: &str) -> RpcClient {
    RpcClient::new_with_commitment(url.to_string(), CommitmentConfig::confirmed())
}

/// The ML-DSA identity key file at `path`, if given.
fn read_identity_key(
    path: Option<&PathBuf>,
) -> Result<Option<x1_mldsa_identity::MlDsaIdentityKeypair>> {
    path.map(|path| {
        x1_mldsa_identity::MlDsaIdentityKeypair::read_key_file(path)
            .map_err(|e| anyhow!("reading ML-DSA identity key {}: {e}", path.display()))
    })
    .transpose()
}

/// The cluster's genesis hash and the vote account's active ML-DSA identity
/// record, if any (an identity change or close then needs the anchored
/// key's authorization).
fn active_record(
    net: &NetArgs,
    vote_account: &Pubkey,
) -> Result<([u8; 32], Option<x1_mldsa_identity::anchor::AnchorRecord>)> {
    let account = rpc(&net.url)
        .get_account(vote_account)
        .with_context(|| format!("reading vote account {vote_account}"))?;
    let record = x1_mldsa_program::identity_anchor::vote_account_node_identity(&account.data)
        .and_then(|node| {
            x1_mldsa_identity::anchor::AnchorRecord::for_identity(&account.data, &node)
        });
    Ok((genesis_hash_of(&net.url)?, record))
}

/// Compute-unit default of a vote authority change with the anchored key's
/// precompile signature (ML-DSA-87: 38,400) and a native ML-DSA signer.
const VOTE_AUTHORITY_CU: u32 = 60_000;
/// Stake program (core BPF) instructions.
const STAKE_CU: u32 = 50_000;
/// Loaded data for the stake program (core BPF) and its accounts.
const STAKE_LOADED: u32 = 1024 * 1024;
/// Re-key program instructions (ML-DSA verification inside).
const REKEY_CU: u32 = 80_000;

struct LoadedAuthority {
    ed25519: Option<Keypair>,
    payer: Option<Keypair>,
    mldsa: Option<MlDsaKeypair>,
    rekey: Option<MlDsaKeypair>,
}

impl LoadedAuthority {
    fn read(args: &AuthorityArgs) -> Result<Self> {
        Ok(Self {
            ed25519: args.authority.as_ref().map(read_payer).transpose()?,
            payer: args.payer.as_ref().map(read_payer).transpose()?,
            mldsa: args
                .authority_mldsa
                .as_ref()
                .map(|path| MlDsaKeypair::read(path))
                .transpose()?,
            rekey: args
                .rekey_key
                .as_ref()
                .map(|path| MlDsaKeypair::read(path))
                .transpose()?,
        })
    }

    fn get(&self) -> Result<x1_mldsa_cli::authority::Authority<'_>> {
        use x1_mldsa_cli::authority::Authority;
        match (&self.ed25519, &self.mldsa, &self.rekey) {
            (Some(authority), None, Some(committed)) => Ok(Authority::Rekeyed {
                authority,
                committed,
            }),
            (Some(authority), None, None) => Ok(Authority::Ed25519 {
                authority,
                payer: self.payer.as_ref(),
            }),
            (None, Some(key), None) => Ok(Authority::MlDsa(key)),
            _ => bail!("give exactly one of --authority and --authority-mldsa"),
        }
    }
}

fn blockhash_or_latest(
    client: &RpcClient,
    blockhash: Option<solana_hash::Hash>,
) -> Result<solana_hash::Hash> {
    match blockhash {
        Some(h) => Ok(h),
        None => client.get_latest_blockhash().context("getLatestBlockhash"),
    }
}

fn run_vote(cmd: VoteCmd) -> Result<()> {
    use x1_mldsa_cli::authority::{self as a, VoteOp};
    // Review 16 S6: check the anchor level before a native ML-DSA withdrawer.
    let mut check_anchor_level = false;
    let (auth, vote_account, key, op, label, txo) = match cmd {
        VoteCmd::Authorize {
            auth,
            vote_account,
            key,
            kind,
            new_authority,
            new_authority_mldsa,
            force,
            txo,
        } => {
            let new_authority = match (new_authority, new_authority_mldsa) {
                (Some(address), None) => address,
                (None, Some(path)) => native::address(&MlDsaKeypair::read(&path)?)?,
                _ => bail!("give exactly one of --new-authority and --new-authority-mldsa"),
            };
            if matches!(kind, VoteAuthorityKind::Withdrawer) && !new_authority.is_on_curve() {
                check_anchor_level = !force;
            }
            let op = match kind {
                VoteAuthorityKind::Voter => VoteOp::AuthorizeVoter(new_authority),
                VoteAuthorityKind::Withdrawer => VoteOp::AuthorizeWithdrawer(new_authority),
            };
            (auth, vote_account, key, op, "vote-authorize", txo)
        }
        VoteCmd::AuthorizeBls {
            auth,
            vote_account,
            key,
            new_voter,
            bls_keypair,
            txo,
        } => {
            let (bls_pubkey, bls_proof_of_possession) =
                x1_mldsa_cli::bls::registration(&bls_keypair, &vote_account)?;
            let op = VoteOp::AuthorizeVoterWithBls {
                new_voter,
                bls_pubkey,
                bls_proof_of_possession,
            };
            (auth, vote_account, key, op, "vote-authorize-bls", txo)
        }
        VoteCmd::Commission {
            auth,
            vote_account,
            key,
            commission,
            txo,
        } => (
            auth,
            vote_account,
            key,
            VoteOp::Commission(commission),
            "vote-commission",
            txo,
        ),
        VoteCmd::Withdraw {
            auth,
            vote_account,
            key,
            lamports,
            recipient,
            txo,
        } => (
            auth,
            vote_account,
            key,
            VoteOp::Withdraw {
                lamports,
                to: recipient,
            },
            "vote-withdraw",
            txo,
        ),
    };
    let loaded = LoadedAuthority::read(&auth)?;
    let authority = loaded.get()?;
    let client = rpc(&auth.url);
    let account = client
        .get_account(&vote_account)
        .with_context(|| format!("reading vote account {vote_account}"))?;
    let record = x1_mldsa_program::identity_anchor::vote_account_node_identity(&account.data)
        .and_then(|node| {
            x1_mldsa_identity::anchor::AnchorRecord::for_identity(&account.data, &node)
        });
    // Review 16 S6: an ML-DSA-87 anchor plus a native ML-DSA withdrawer
    // (with its own auth entry) may not fit the 12 KB cap: rotation,
    // identity change and close could then be impossible afterwards.
    if check_anchor_level && record.is_some_and(|r| r.level == 87) {
        bail!(
            "{vote_account} is anchored with an ML-DSA-87 key: with a native ML-DSA withdrawer a \
             rotation, identity change or close may not fit in 12 KB. Rotate the anchor to an \
             ML-DSA-44 key first (identity-anchor --new-key), or pass --force"
        );
    }
    // Review 16 S7: withdrawing the whole balance closes the account, which
    // the vote program authorizes as a close (OP_CLOSE), not as an authority
    // change.
    if let VoteOp::Withdraw { lamports, .. } = &op {
        ensure!(
            *lamports < account.lamports,
            "withdrawing the whole balance closes {vote_account}: use `mldsa-cli vote-close`"
        );
    }
    let identity_key = key
        .as_ref()
        .map(|path| {
            x1_mldsa_identity::MlDsaIdentityKeypair::read_key_file(path)
                .map_err(|e| anyhow!("reading ML-DSA identity key {}: {e}", path.display()))
        })
        .transpose()?;
    let genesis_hash = client
        .get_genesis_hash()
        .with_context(|| format!("getGenesisHash from {}", auth.url))?
        .to_bytes();
    // S17: the anchored key's authorization only while
    // enable_mldsa_anchor_authority is active (as the help says): before
    // that it is not needed, and a published authorization could be
    // replayed once the gate activates.
    let anchor_authority_active = {
        use x1_mldsa_cli::governance as g;
        let ids = g::activating_ids(&agave_feature_set::enable_mldsa_anchor_authority::id());
        let accounts = client
            .get_multiple_accounts(&ids)
            .context("reading the enable_mldsa_anchor_authority feature account")?;
        g::any_active_feature(
            accounts
                .iter()
                .flatten()
                .map(|account| (&account.owner, account.data.as_slice())),
        )
    };
    let vote_ix = a::vote_instruction(&vote_account, &authority.pubkey()?, &op);
    let instructions = a::anchor_authorized_vote_instructions(
        identity_key.as_ref(),
        &genesis_hash,
        &vote_account,
        record.as_ref().filter(|_| anchor_authority_active),
        vote_ix,
    )?;
    let blockhash = blockhash_or_latest(&client, auth.blockhash)?;
    let opts = txo.options(VOTE_AUTHORITY_CU, PRECOMPILE_LOADED);
    let mut tx = authority.build(&instructions, &[], blockhash, &opts)?;
    if txo.tamper {
        tx = native::tamper(tx)?;
    }
    eprintln!(
        "{label}: vote account {vote_account}{}",
        if record.is_some() {
            " (anchored: with the anchored ML-DSA key)"
        } else {
            ""
        }
    );
    finish_send(&client, &tx, &txo, label)
}

fn run_stake(cmd: StakeCmd) -> Result<()> {
    use x1_mldsa_cli::authority::{self as a, StakeOp};
    let (auth, stake_account, op, label, txo) = match cmd {
        StakeCmd::Authorize {
            auth,
            stake_account,
            kind,
            new_authority,
            txo,
        } => {
            let op = match kind {
                StakeAuthorityKind::Staker => StakeOp::AuthorizeStaker(new_authority),
                StakeAuthorityKind::Withdrawer => StakeOp::AuthorizeWithdrawer(new_authority),
            };
            (auth, stake_account, op, "stake-authorize", txo)
        }
        StakeCmd::Delegate {
            auth,
            stake_account,
            vote_account,
            txo,
        } => (
            auth,
            stake_account,
            StakeOp::Delegate(vote_account),
            "stake-delegate",
            txo,
        ),
        StakeCmd::Deactivate {
            auth,
            stake_account,
            txo,
        } => (
            auth,
            stake_account,
            StakeOp::Deactivate,
            "stake-deactivate",
            txo,
        ),
        StakeCmd::Withdraw {
            auth,
            stake_account,
            lamports,
            recipient,
            txo,
        } => (
            auth,
            stake_account,
            StakeOp::Withdraw {
                lamports,
                to: recipient,
            },
            "stake-withdraw",
            txo,
        ),
    };
    let loaded = LoadedAuthority::read(&auth)?;
    let authority = loaded.get()?;
    let client = rpc(&auth.url);
    let ix = a::stake_instruction(&stake_account, &authority.pubkey()?, &op);
    let blockhash = blockhash_or_latest(&client, auth.blockhash)?;
    let opts = txo.options(STAKE_CU, STAKE_LOADED);
    let mut tx = authority.build(&[ix], &[], blockhash, &opts)?;
    if txo.tamper {
        tx = native::tamper(tx)?;
    }
    eprintln!(
        "{label}: stake account {stake_account}, authority {}",
        authority.pubkey()?
    );
    finish_send(&client, &tx, &txo, label)
}

fn run_rekey(cmd: RekeyCmd) -> Result<()> {
    use x1_mldsa_cli::authority as a;
    match cmd {
        RekeyCmd::Register {
            net,
            owner,
            key,
            txo,
        } => {
            let owner = read_payer(&owner)?;
            let key = MlDsaKeypair::read(&key)?;
            let genesis_hash = rpc(&net.url)
                .get_genesis_hash()
                .context("getGenesisHash")?
                .to_bytes();
            let opts = txo.options(REKEY_CU, PRECOMPILE_LOADED);
            run_send(&net, &txo, "rekey-register", &[&owner], |payer, bh| {
                let ix = a::rekey_register_instruction(
                    &payer.pubkey(),
                    &owner.pubkey(),
                    &key,
                    &genesis_hash,
                )?;
                tx::build_v1_signed(payer, &[&owner], &[ix], bh, &opts)
            })
        }
        RekeyCmd::Replace {
            net,
            owner_address,
            key,
            new_key,
            txo,
        } => {
            let key = MlDsaKeypair::read(&key)?;
            let new_key = MlDsaKeypair::read(&new_key)?;
            let client = rpc(&net.url);
            let (record_address, _) = x1_mldsa_rekey_program::record_address(&owner_address);
            let record = client
                .get_account(&record_address)
                .with_context(|| format!("reading the re-key record {record_address}"))?;
            let sequence = a::rekey_record_commits_to(&record.data, &owner_address, &key)?;
            let genesis_hash = client
                .get_genesis_hash()
                .context("getGenesisHash")?
                .to_bytes();
            let ix = a::rekey_replace_instruction(
                &owner_address,
                &key,
                &new_key,
                &genesis_hash,
                sequence,
            )?;
            let opts = txo.options(REKEY_CU, PRECOMPILE_LOADED);
            run_send(&net, &txo, "rekey-replace", &[], |payer, bh| {
                tx::build_v1_signed(payer, &[], &[ix], bh, &opts)
            })
        }
        RekeyCmd::Transfer {
            url,
            owner,
            key,
            to,
            lamports,
            blockhash,
            txo,
        } => {
            let owner = read_payer(&owner)?;
            let key = MlDsaKeypair::read(&key)?;
            let client = rpc(&url);
            let blockhash = blockhash_or_latest(&client, blockhash)?;
            // S15: the re-key proof instruction verifies an ML-DSA signature;
            // the native-transfer default (1,000 CU) is below what the
            // transaction needs.
            let opts = txo.options(REKEY_CU, PRECOMPILE_LOADED);
            let ix = tx::system_transfer(&owner.pubkey(), &to, lamports);
            let tx = a::rekeyed_transaction(&owner, &key, &[ix], &[], blockhash, &opts)?;
            finish_send(&client, &tx, &txo, "rekey-transfer")
        }
        RekeyCmd::Show { url, address } => {
            let (record_address, _) = x1_mldsa_rekey_program::record_address(&address);
            let account = rpc(&url)
                .get_account(&record_address)
                .with_context(|| format!("reading the re-key record {record_address}"))?;
            let record = x1_mldsa_rekey_program::RecordAccount::decode(&account.data)
                .ok_or_else(|| anyhow!("{record_address} is not a re-key record"))?;
            println!(
                "{}",
                json!({
                    "address": address.to_string(),
                    "record": record_address.to_string(),
                    "parameter_set": record.record.parameter_set,
                    "commitment": hex::encode(record.record.commitment),
                    "registered_slot": record.record.registered_slot,
                    "sequence": record.sequence,
                })
            );
            Ok(())
        }
    }
}

fn run_governance(cmd: GovernanceCmd) -> Result<()> {
    use x1_mldsa_cli::governance as g;
    let (gov, txo, instruction_for) = match cmd {
        GovernanceCmd::Ids { address } => {
            let address = address.unwrap_or(g::GOVERNANCE);
            ensure!(
                !address.is_on_curve(),
                "{address} is not a native ML-DSA address"
            );
            println!("governance {address}");
            for (name, _) in agave_feature_set::X1_GOVERNANCE_FEATURES {
                let (seed, id) = g::derive_feature_id(&address, name)
                    .ok_or_else(|| anyhow!("no off-curve id for {name}"))?;
                println!("{name} seed {seed} id {id}");
            }
            return Ok(());
        }
        GovernanceCmd::Activate { gov, feature, txo } => {
            let declared = g::governance_feature(&feature)
                .ok_or_else(|| anyhow!("{feature} is not a governance-derived gate"))?;
            (gov, txo, (feature, None, declared, false))
        }
        GovernanceCmd::Approve {
            gov,
            feature_id,
            skip_pending_check,
            txo,
        } => (
            gov,
            txo,
            (
                String::new(),
                Some(feature_id),
                feature_id,
                skip_pending_check,
            ),
        ),
    };
    let (name, approve, declared, skip_pending_check) = instruction_for;
    ensure!(
        !gov.offline || txo.dry_run,
        "--offline signs only: add --dry-run and submit with `mldsa-cli send-raw`"
    );
    let key = MlDsaKeypair::read(&gov.key)?;
    let expected = gov.governance_address.unwrap_or(g::GOVERNANCE);
    let governance = g::governance_address(&key, Some(&expected))?;
    let client = rpc(&gov.url);
    let rent_of = |space: usize| -> Result<u64> {
        match gov.lamports {
            Some(l) => Ok(l),
            None => client
                .get_minimum_balance_for_rent_exemption(space)
                .context("getMinimumBalanceForRentExemption"),
        }
    };
    // Review 16 M3: the target may have been pre-funded by anyone.
    let target_of = |address: &Pubkey, owner: &Pubkey| -> Result<g::Target> {
        if gov.offline {
            return Ok(match gov.target_lamports {
                Some(lamports) => g::Target::Funded { lamports },
                None => g::Target::Absent,
            });
        }
        let account = client
            .get_account_with_commitment(address, CommitmentConfig::confirmed())
            .with_context(|| format!("reading {address}"))?
            .value;
        g::target_state(
            account
                .as_ref()
                .map(|a| (&a.owner, a.lamports, a.data.len())),
            owner,
        )
    };
    let (instructions, target, label) = match approve {
        None => {
            let (_, id) = g::derive_feature_id(&governance, &name)
                .ok_or_else(|| anyhow!("no off-curve id for {name}"))?;
            if gov.governance_address.is_none() {
                ensure!(id == declared, "{name}: derived {id}, declared {declared}");
            }
            // Review 16 S1: the gate's prerequisites must be active.
            let needs = g::prerequisites(&declared);
            if gov.offline || gov.skip_prerequisite_check {
                if !needs.is_empty() {
                    eprintln!("prerequisites NOT checked: {needs:?}");
                }
            } else {
                let mut missing = vec![];
                for need in &needs {
                    let ids = g::activating_ids(need);
                    let accounts = client
                        .get_multiple_accounts(&ids)
                        .context("reading the prerequisite feature accounts")?;
                    if !accounts
                        .iter()
                        .flatten()
                        .any(|a| g::is_active_feature(&a.owner, &a.data))
                    {
                        missing.push(*need);
                    }
                }
                ensure!(
                    missing.is_empty(),
                    "{name}: prerequisites not active (X1_GATE_PREREQUISITES): {missing:?}; \
                     activate them first or pass --skip-prerequisite-check"
                );
            }
            let feature_program = solana_sdk_ids::feature::id();
            let state = target_of(&id, &feature_program)?;
            if state == g::Target::Done {
                println!("{name} ({id}) already has its feature account: nothing to do");
                return Ok(());
            }
            let rent = rent_of(g::FEATURE_ACCOUNT_SIZE as usize)?;
            (
                g::activation_instructions(&governance, &name, rent, state)?,
                id,
                "governance-activate",
            )
        }
        Some(feature_id) => {
            if gov.offline {
                eprintln!("pending check NOT done (--offline)");
            } else if !skip_pending_check {
                let account = client
                    .get_account(&feature_id)
                    .with_context(|| format!("reading feature account {feature_id}"))?;
                ensure!(
                    g::is_pending_feature(&account.owner, &account.data),
                    "{feature_id} is not a pending feature account (approve only an existing \
                     pending account)"
                );
            }
            let (_, address) = g::approval_seed_and_address(&governance, &feature_id)
                .ok_or_else(|| anyhow!("no approval address for {feature_id}"))?;
            let state = target_of(&address, &feature_id)?;
            if state == g::Target::Done {
                println!("{feature_id} is already approved ({address}): nothing to do");
                return Ok(());
            }
            let rent = rent_of(0)?;
            (
                g::approval_instructions(&governance, &feature_id, rent, state)?,
                address,
                "governance-approve",
            )
        }
    };
    let blockhash = match gov.blockhash {
        Some(h) => h,
        None => client
            .get_latest_blockhash()
            .context("getLatestBlockhash")?,
    };
    let d = native::default_options();
    let opts = txo.options(
        d.compute_unit_limit.unwrap_or(0),
        d.loaded_accounts_data_size_limit.unwrap_or(0),
    );
    let mut tx = g::build(&key, &instructions, blockhash, &opts)?;
    if txo.tamper {
        tx = native::tamper(tx)?;
    }
    eprintln!(
        "governance {governance}; {} {target}",
        if instructions.len() > 1 {
            "takes over the pre-funded"
        } else {
            "creates"
        }
    );
    finish_send(&client, &tx, &txo, label)
}

/// Review 16 S2: submit a transaction signed elsewhere (base64 wire bytes,
/// as `--dry-run` prints them).
fn run_send_raw(url: &str, transaction: &str, skip_preflight: bool, json: bool) -> Result<()> {
    use base64::Engine;
    let wire = base64::engine::general_purpose::STANDARD
        .decode(transaction.trim())
        .context("decoding the base64 transaction")?;
    let tx: solana_transaction::versioned::VersionedTransaction =
        wincode::deserialize(&wire).map_err(|e| anyhow!("decoding the transaction: {e}"))?;
    let txo = TxArgs {
        cu_limit: None,
        loaded_data_limit: None,
        priority_fee: 0,
        skip_preflight,
        dry_run: false,
        json,
        tamper: false,
    };
    finish_send(&rpc(url), &tx, &txo, "send-raw")
}

fn run_send(
    net: &NetArgs,
    txo: &TxArgs,
    label: &str,
    extra_signers: &[&Keypair],
    build: impl FnOnce(
        &Keypair,
        solana_hash::Hash,
    ) -> Result<solana_transaction::versioned::VersionedTransaction>,
) -> Result<()> {
    let payer = read_payer(
        net.payer
            .as_ref()
            .ok_or_else(|| anyhow!("--payer is required"))?,
    )?;
    let client = rpc(&net.url);
    let blockhash = match net.blockhash {
        Some(h) => h,
        None => client
            .get_latest_blockhash()
            .with_context(|| format!("getLatestBlockhash from {}", net.url))?,
    };
    let mut tx = build(&payer, blockhash)?;
    if txo.tamper {
        let signers = tx::unique_signers(&payer, extra_signers);
        tx = tx::tamper_mldsa_signature(tx, &signers)?;
    }
    finish_send(&client, &tx, txo, label)
}

fn finish_send(
    client: &RpcClient,
    tx: &solana_transaction::versioned::VersionedTransaction,
    txo: &TxArgs,
    label: &str,
) -> Result<()> {
    let size = tx::check_size(tx)?;
    if tx::needs_tx_v1_8k(size) {
        let (gate, cap) = if tx::needs_tx_v1_12k(size) {
            ("enable_tx_v1_12k", tx::MAX_V1_TX_SIZE_12K)
        } else {
            ("enable_tx_v1_8k", tx::MAX_V1_TX_SIZE_8K)
        };
        eprintln!(
            "note: {size} bytes is over the {}-byte v1 limit; the cluster needs {gate} (v1 up to \
             {cap} bytes)",
            tx::MAX_V1_TX_SIZE,
        );
    }
    if txo.dry_run {
        let wire = tx::wire_bytes(tx)?;
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(&wire);
        if txo.json {
            println!(
                "{}",
                json!({"command": label, "signature": tx.signatures[0].to_string(), "size": size, "base64": b64})
            );
        } else {
            println!(
                "signature: {}\nsize: {size}\nbase64: {b64}",
                tx.signatures[0]
            );
        }
        return Ok(());
    }
    let report = tx::send_and_report(client, tx, txo.skip_preflight)?;
    if txo.json {
        let mut v = report.to_json();
        v["command"] = json!(label);
        println!("{v}");
    } else {
        println!("command:   {label}");
        println!("signature: {}", report.signature);
        println!(
            "slot:      {}",
            report.slot.map_or("-".into(), |s| s.to_string())
        );
        println!(
            "status:    {}",
            if report.ok {
                "ok".to_string()
            } else {
                format!("err {}", report.err.clone().unwrap_or_default())
            }
        );
        println!("size:      {} bytes", report.size);
        println!(
            "cu:        {}",
            report.compute_units.map_or("-".into(), |s| s.to_string())
        );
        println!(
            "fee:       {}",
            report.fee.map_or("-".into(), |s| s.to_string())
        );
    }
    if !report.ok {
        bail!("transaction failed on chain");
    }
    Ok(())
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<()> {
    match cli.cmd {
        Cmd::Keygen { out, param, force } => {
            let kp = MlDsaKeypair::generate(parse_parameter_set(param)?)?;
            kp.write(&out, force)?;
            let p = u8::from(kp.parameter_set());
            println!("wrote {} (ML-DSA-{p}, mode 0600)", out.display());
            match native::address(&kp) {
                Ok(a) => println!("native address: {a}"),
                Err(_) => println!(
                    "native address: n/a (native accounts support ML-DSA-44 and ML-DSA-87 only)"
                ),
            }
        }
        Cmd::IdentityKeygen { out, param, force } => {
            let level = x1_mldsa_identity::identity_level(param)
                .ok_or_else(|| anyhow!("identity keys are ML-DSA-87 or ML-DSA-44, not {param}"))?;
            let key = x1_mldsa_identity::MlDsaIdentityKeypair::generate(level)
                .map_err(|e| anyhow!("generating the identity key: {e}"))?;
            key.write_key_file(&out, force).map_err(|e| {
                anyhow!("writing {}: {e} (use --force to overwrite)", out.display())
            })?;
            println!(
                "wrote {} (ML-DSA-{param} identity key, mode 0600)",
                out.display()
            );
            println!("identity key: {}", key.short());
        }
        Cmd::IdentityAnchor {
            net,
            vote_account,
            identity,
            withdrawer,
            key,
            new_key,
            sequence,
            anchored_slot,
            txo,
        } => {
            use x1_mldsa_identity::{
                MlDsaIdentityKeypair,
                anchor::{AnchorRecord, RecordPosition},
            };
            let read_key = |path: &PathBuf| {
                MlDsaIdentityKeypair::read_key_file(path)
                    .map_err(|e| anyhow!("reading ML-DSA identity key {}: {e}", path.display()))
            };
            let identity = read_payer(&identity)?;
            let withdrawer = LoadedWithdrawer::read(&withdrawer, &net)?;
            let key = read_key(&key)?;
            let new_key = new_key.as_ref().map(read_key).transpose()?;
            // The signed message carries the cluster's genesis hash.
            let genesis_hash = genesis_hash_of(&net.url)?;
            // The signed message carries the stored record's sequence and
            // anchored slot.
            let stored = if sequence.is_some() && anchored_slot.is_some() {
                RecordPosition::default()
            } else {
                let account = rpc(&net.url)
                    .get_account(&vote_account)
                    .with_context(|| format!("reading vote account {vote_account}"))?;
                RecordPosition::of(AnchorRecord::from_vote_account_data(&account.data).as_ref())
            };
            let position = RecordPosition {
                sequence: sequence.unwrap_or(stored.sequence),
                anchored_slot: anchored_slot.unwrap_or(stored.anchored_slot),
            };
            let label = if new_key.is_some() {
                "identity-anchor-rotate"
            } else {
                "identity-anchor-set"
            };
            eprintln!(
                "{label}: vote account {vote_account}, signer key {}{}, sequence {}, anchored \
                 slot {}",
                key.short(),
                new_key
                    .as_ref()
                    .map(|k| format!(", new key {}", k.short()))
                    .unwrap_or_default(),
                position.sequence,
                position.anchored_slot,
            );
            let op = x1_mldsa_cli::authority::AnchorOp::Anchor {
                identity: &identity,
                key: &key,
                new_key: new_key.as_ref(),
                position,
            };
            send_anchor_op(
                &net,
                &txo,
                label,
                &withdrawer,
                &vote_account,
                &genesis_hash,
                &op,
                IDENTITY_ANCHOR_CU,
            )?;
        }
        Cmd::IdentityChange {
            net,
            vote_account,
            withdrawer,
            new_identity,
            key,
            txo,
        } => {
            let withdrawer = LoadedWithdrawer::read(&withdrawer, &net)?;
            let new_identity = read_payer(&new_identity)?;
            let key = read_identity_key(key.as_ref())?;
            let (genesis_hash, record) = active_record(&net, &vote_account)?;
            eprintln!(
                "identity-change: vote account {vote_account} -> node identity {}{}",
                new_identity.pubkey(),
                if record.is_some() {
                    " (anchored: with the anchored ML-DSA key)"
                } else {
                    ""
                }
            );
            let op = x1_mldsa_cli::authority::AnchorOp::IdentityChange {
                new_identity: &new_identity,
                key: key.as_ref(),
                record: record.as_ref(),
            };
            send_anchor_op(
                &net,
                &txo,
                "identity-change",
                &withdrawer,
                &vote_account,
                &genesis_hash,
                &op,
                IDENTITY_ANCHOR_CU,
            )?;
        }
        Cmd::VoteClose {
            net,
            vote_account,
            withdrawer,
            recipient,
            key,
            txo,
        } => {
            let withdrawer = LoadedWithdrawer::read(&withdrawer, &net)?;
            let key = read_identity_key(key.as_ref())?;
            let balance = rpc(&net.url)
                .get_balance(&vote_account)
                .with_context(|| format!("reading the balance of {vote_account}"))?;
            let (genesis_hash, record) = active_record(&net, &vote_account)?;
            eprintln!("vote-close: vote account {vote_account}, {balance} lamports to {recipient}");
            let op = x1_mldsa_cli::authority::AnchorOp::Close {
                balance,
                recipient,
                key: key.as_ref(),
                record: record.as_ref(),
            };
            send_anchor_op(
                &net,
                &txo,
                "vote-close",
                &withdrawer,
                &vote_account,
                &genesis_hash,
                &op,
                IDENTITY_ANCHOR_CU,
            )?;
        }
        Cmd::IdentityAnchorShow {
            url,
            vote_account,
            json,
        } => {
            let account = rpc(&url)
                .get_account(&vote_account)
                .with_context(|| format!("reading vote account {vote_account}"))?;
            let node = x1_mldsa_program::identity_anchor::vote_account_node_identity(&account.data);
            let record =
                x1_mldsa_identity::anchor::AnchorRecord::from_vote_account_data(&account.data);
            let current = node.is_some_and(|n| {
                x1_mldsa_identity::anchor::AnchorRecord::for_identity(&account.data, &n).is_some()
            });
            if json {
                println!(
                    "{}",
                    json!({
                        "vote_account": vote_account.to_string(),
                        "node_identity": node.map(|n| n.to_string()),
                        "anchored": record.is_some(),
                        "current": current,
                        "level": record.map(|r| r.level),
                        "sequence": record.map(|r| r.sequence),
                        "retired": record.map(|r| r.retired),
                        "anchored_slot": record.map(|r| r.anchored_slot),
                        "commitment": record.map(|r| hex::encode(r.commitment)),
                    })
                );
            } else if let Some(r) = record {
                println!("vote account: {vote_account}");
                println!("level:        ML-DSA-{}", r.level);
                println!("sequence:     {}", r.sequence);
                println!("anchored in:  slot {}", r.anchored_slot);
                println!("commitment:   {}", hex::encode(r.commitment));
                println!(
                    "identity:     {}{}",
                    r.node_identity,
                    if current {
                        ""
                    } else if r.retired {
                        " (retired: the node identity was changed)"
                    } else {
                        " (stale: not the current node identity)"
                    }
                );
            } else {
                println!("vote account: {vote_account}");
                println!("no ML-DSA identity anchor");
            }
        }
        Cmd::Ed25519Keygen { out, force, show } => {
            if let Some(path) = show {
                println!("{}", read_payer(&path)?.pubkey());
                return Ok(());
            }
            let out = out.expect("clap enforces --out");
            let kp = Keypair::new();
            // Solana CLI keypair format (JSON array of 64 bytes), written with
            // mode 0600 set before any secret byte lands in the file.
            let json = serde_json::to_string(&kp.to_bytes().to_vec())?;
            x1_mldsa_cli::key::write_secret_file(&out, json.as_bytes(), force)?;
            println!("{}", kp.pubkey());
        }
        Cmd::Pubkey { key, base64, out } => {
            let kp = MlDsaKeypair::read(&key)?;
            let pk = kp.public_key();
            if let Some(out) = out {
                let level = x1_mldsa_identity::identity_level(kp.parameter_set() as u8)
                    .ok_or_else(|| anyhow::anyhow!("identity keys are ML-DSA-44 or ML-DSA-87"))?;
                let text = x1_mldsa_identity::public_key_file_json(level, &pk);
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&out)
                    .and_then(|mut f| std::io::Write::write_all(&mut f, text.as_bytes()))
                    .with_context(|| format!("writing {}", out.display()))?;
            }
            if base64 {
                use base64::Engine;
                println!("{}", base64::engine::general_purpose::STANDARD.encode(pk));
            } else {
                println!("{}", hex::encode(pk));
            }
        }
        Cmd::NativeAddress { key } => {
            let kp = MlDsaKeypair::read(&key)?;
            println!("{}", native::address(&kp)?);
        }
        Cmd::Sign {
            key,
            msg_hex,
            ctx_hex,
        } => {
            let kp = MlDsaKeypair::read(&key)?;
            let sig = kp.sign(
                &decode_hex("msg-hex", &msg_hex)?,
                &decode_hex("ctx-hex", &ctx_hex)?,
            )?;
            println!("{}", hex::encode(sig));
        }
        Cmd::Verify {
            key,
            pubkey_hex,
            param,
            msg_hex,
            ctx_hex,
            sig_hex,
        } => {
            let (p, pk) = match (key, pubkey_hex) {
                (Some(k), _) => {
                    let kp = MlDsaKeypair::read(&k)?;
                    (kp.parameter_set(), kp.public_key())
                }
                (None, Some(h)) => (parse_parameter_set(param)?, decode_hex("pubkey-hex", &h)?),
                (None, None) => bail!("pass --key or --pubkey-hex"),
            };
            let ok = key::verify(
                p,
                &pk,
                &decode_hex("msg-hex", &msg_hex)?,
                &decode_hex("ctx-hex", &ctx_hex)?,
                &decode_hex("sig-hex", &sig_hex)?,
            );
            println!("{}", if ok { "valid" } else { "INVALID" });
            if !ok {
                bail!("signature does not verify");
            }
        }
        Cmd::VerifySend {
            net,
            key,
            msg_hex,
            ctx_hex,
            txo,
        } => {
            let kp = MlDsaKeypair::read(&key)?;
            let ctx = decode_hex("ctx-hex", &ctx_hex)?;
            let explicit = msg_hex.map(|m| decode_hex("msg-hex", &m)).transpose()?;
            let opts = txo.options(PRECOMPILE_CU, PRECOMPILE_LOADED);
            run_send(&net, &txo, "verify-send", &[], |payer, bh| {
                let msg = explicit.unwrap_or_else(|| {
                    use sha2::{Digest, Sha256};
                    Sha256::new()
                        .chain_update(b"x1-mldsa-smoke")
                        .chain_update(bh.as_ref())
                        .finalize()
                        .to_vec()
                });
                tx::build_verify_tx(payer, &kp, &msg, &ctx, bh, &opts)
            })?;
        }
        Cmd::HybridSend {
            net,
            key,
            ed25519,
            msg_hex,
            ctx_hex,
            txo,
        } => {
            let kp = MlDsaKeypair::read(&key)?;
            let ed = read_payer(&ed25519)?;
            let msg = decode_hex("msg-hex", &msg_hex)?;
            let ctx = decode_hex("ctx-hex", &ctx_hex)?;
            let opts = txo.options(PRECOMPILE_CU, PRECOMPILE_LOADED);
            run_send(&net, &txo, "hybrid-send", &[], |payer, bh| {
                tx::build_hybrid_tx(payer, &kp, &ed, &msg, &ctx, bh, &opts)
            })?;
        }
        Cmd::Governance { cmd } => run_governance(cmd)?,
        Cmd::Release { cmd } => run_release(cmd)?,
        Cmd::SendRaw {
            url,
            transaction,
            skip_preflight,
            json,
        } => {
            let transaction = match transaction.strip_prefix('@') {
                Some(path) => {
                    std::fs::read_to_string(path).with_context(|| format!("reading {path}"))?
                }
                None => transaction,
            };
            run_send_raw(&url, &transaction, skip_preflight, json)?
        }
        Cmd::Vote { cmd } => run_vote(cmd)?,
        Cmd::Stake { cmd } => run_stake(cmd)?,
        Cmd::Rekey { cmd } => run_rekey(cmd)?,
        Cmd::Bls { cmd } => match cmd {
            BlsCmd::Keygen { out, force } => {
                let public = x1_mldsa_cli::bls::keygen(&out, force)?;
                println!("wrote {} (BLS keypair, mode 0600)", out.display());
                println!("BLS public key: {}", hex::encode(public));
            }
            BlsCmd::Pubkey {
                keypair,
                vote_account,
            } => {
                let kp = x1_mldsa_cli::bls::read(&keypair)?;
                let mut out = json!({"bls_pubkey": hex::encode(kp.public.to_bytes_compressed())});
                if let Some(vote_account) = vote_account {
                    let (_, proof) = x1_mldsa_cli::bls::registration_for(&kp, &vote_account);
                    out["vote_account"] = json!(vote_account.to_string());
                    out["proof_of_possession"] = json!(hex::encode(proof));
                }
                println!("{out}");
            }
        },
        Cmd::Account { cmd } => match cmd {
            AccountCmd::Airdrop { url, key, lamports } => {
                let kp = MlDsaKeypair::read(&key)?;
                // Same check as `account transfer`: never fund an address that
                // no transaction can spend (ML-DSA-65 keys).
                let addr = native::address(&kp)?;
                let client = rpc(&url);
                let sig = client
                    .request_airdrop(&addr, lamports)
                    .context("requestAirdrop")?;
                client
                    .poll_for_signature_with_commitment(&sig, CommitmentConfig::confirmed())
                    .context("confirming airdrop")?;
                println!("airdropped {lamports} lamports to {addr}: {sig}");
            }
            AccountCmd::Transfer {
                url,
                key,
                to,
                lamports,
                blockhash,
                txo,
            } => {
                let kp = MlDsaKeypair::read(&key)?;
                let client = rpc(&url);
                let bh = match blockhash {
                    Some(h) => h,
                    None => client
                        .get_latest_blockhash()
                        .context("getLatestBlockhash")?,
                };
                let d = native::default_options();
                let opts = txo.options(
                    d.compute_unit_limit.unwrap_or(0),
                    d.loaded_accounts_data_size_limit.unwrap_or(0),
                );
                let mut t = native::transfer(&kp, &to, lamports, bh, &opts)?;
                if txo.tamper {
                    t = native::tamper(t)?;
                }
                eprintln!("from (native ML-DSA address): {}", native::address(&kp)?);
                finish_send(&client, &t, &txo, "account-transfer")?;
            }
            AccountCmd::Show { url, key } => {
                let kp = MlDsaKeypair::read(&key)?;
                let addr = native::address(&kp)?;
                let bal = rpc(&url).get_balance(&addr).context("getBalance")?;
                println!("{}", json!({"address": addr.to_string(), "lamports": bal}));
            }
        },
    }
    Ok(())
}
