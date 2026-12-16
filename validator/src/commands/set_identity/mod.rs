use {
    crate::{
        admin_rpc_service,
        commands::{FromClapArgMatches, Result},
    },
    clap::{App, Arg, ArgMatches, SubCommand, value_t},
    solana_clap_utils::input_validators::is_keypair,
    solana_keypair::read_keypair,
    solana_signer::Signer,
    std::{fs, path::Path},
};

const COMMAND: &str = "set-identity";

#[derive(Debug, PartialEq)]
pub struct SetIdentityArgs {
    pub identity: Option<String>,
    pub require_tower: bool,
    pub require_vote_history: bool,
    /// X1 (artifact T8): ML-DSA identity key files to switch to with the
    /// identity, and the override of the ML-DSA identity key check.
    pub mldsa_identity: Option<String>,
    pub mldsa_identity_next: Option<String>,
    pub skip_mldsa_identity_check: bool,
}

impl Default for SetIdentityArgs {
    fn default() -> Self {
        Self {
            identity: None,
            require_tower: false,
            require_vote_history: true,
            mldsa_identity: None,
            mldsa_identity_next: None,
            skip_mldsa_identity_check: false,
        }
    }
}

impl FromClapArgMatches for SetIdentityArgs {
    fn from_clap_arg_match(matches: &ArgMatches) -> Result<Self> {
        Ok(SetIdentityArgs {
            identity: value_t!(matches, "identity", String).ok(),
            require_tower: matches.is_present("require_tower"),
            require_vote_history: !matches.is_present("do_not_require_vote_history"),
            mldsa_identity: value_t!(matches, "mldsa_identity", String).ok(),
            mldsa_identity_next: value_t!(matches, "mldsa_identity_next", String).ok(),
            skip_mldsa_identity_check: matches.is_present("skip_mldsa_identity_check"),
        })
    }
}
pub fn command<'a>() -> App<'a, 'a> {
    SubCommand::with_name(COMMAND)
        .about("Set the validator identity")
        .arg(
            Arg::with_name("identity")
                .index(1)
                .value_name("KEYPAIR")
                .required(false)
                .takes_value(true)
                .validator(is_keypair)
                .help("Path to validator identity keypair [default: read JSON keypair from stdin]"),
        )
        .arg(
            clap::Arg::with_name("require_tower")
                .long("require-tower")
                .takes_value(false)
                .help("Refuse to set the validator identity if saved tower state is not found"),
        )
        .arg(
            clap::Arg::with_name("do_not_require_vote_history")
                .long("do-not-require-vote-history")
                .takes_value(false)
                .help("Do not require saved vote history state for identity change"),
        )
        .arg(
            Arg::with_name("mldsa_identity")
                .long("mldsa-identity")
                .value_name("KEY_FILE")
                .takes_value(true)
                .help(
                    "ML-DSA identity key file to switch to together with the identity; refused \
                     unless it opens one of the new identity's ML-DSA identity anchors (if any) \
                     [default: keep the configured ML-DSA identity keys]",
                ),
        )
        .arg(
            Arg::with_name("mldsa_identity_next")
                .long("mldsa-identity-next")
                .value_name("KEY_FILE")
                .takes_value(true)
                .requires("mldsa_identity")
                .help("The next ML-DSA identity key file (rotation), with --mldsa-identity"),
        )
        .arg(
            Arg::with_name("skip_mldsa_identity_check")
                .long("skip-mldsa-identity-check")
                .takes_value(false)
                .help(
                    "Switch even if the new identity has an ML-DSA identity anchor that no \
                     configured ML-DSA identity key opens (while ML-DSA slot signatures are \
                     active, the cluster then rejects every slot it leads for a vote account \
                     whose key is missing, until that key is loaded)",
                ),
        )
        .after_help(
            "Note: the new identity only applies to the currently running validator instance",
        )
}

pub fn execute(matches: &ArgMatches, ledger_path: &Path) -> Result<()> {
    let SetIdentityArgs {
        identity,
        require_tower,
        require_vote_history,
        mldsa_identity,
        mldsa_identity_next,
        skip_mldsa_identity_check,
    } = SetIdentityArgs::from_clap_arg_match(matches)?;
    let canonical = |path: Option<String>| -> Result<Option<String>> {
        Ok(path
            .map(fs::canonicalize)
            .transpose()?
            .map(|path| path.display().to_string()))
    };
    let mldsa = admin_rpc_service::SetIdentityMlDsaOptions {
        mldsa_identity: canonical(mldsa_identity)?,
        mldsa_identity_next: canonical(mldsa_identity_next)?,
        skip_mldsa_identity_check,
    };
    if let Some(key_file) = &mldsa.mldsa_identity {
        println!("New ML-DSA identity key path: {key_file}");
    }
    // Review S1: without an ML-DSA option the request keeps its old shape
    // (three parameters), so this client still works against a validator
    // that runs the previous version.
    let mldsa = (mldsa != admin_rpc_service::SetIdentityMlDsaOptions::default()).then_some(mldsa);

    if require_tower {
        eprintln!(
            "The --require-tower flag has been deprecated and will be removed in the future. The \
             flag is only relevant to TowerBFT and setting it is now a no-op."
        )
    }

    if let Some(identity_keypair) = identity {
        let identity_keypair = fs::canonicalize(&identity_keypair)?;

        println!(
            "New validator identity path: {}",
            identity_keypair.display()
        );

        let identity_keypair = identity_keypair.display().to_string();
        let admin_client = admin_rpc_service::connect(ledger_path);
        admin_rpc_service::runtime().block_on(async move {
            let admin_client = admin_client.await?;
            match mldsa {
                Some(mldsa) => {
                    admin_client
                        .set_identity_with_mldsa_options(
                            identity_keypair,
                            require_tower,
                            require_vote_history,
                            mldsa,
                        )
                        .await
                }
                None => {
                    admin_client
                        .set_identity(identity_keypair, require_tower, require_vote_history)
                        .await
                }
            }
        })?;
    } else {
        let mut stdin = std::io::stdin();
        let identity_keypair = read_keypair(&mut stdin)?;

        println!("New validator identity: {}", identity_keypair.pubkey());

        let identity_keypair = Vec::from(identity_keypair.to_bytes());
        let admin_client = admin_rpc_service::connect(ledger_path);
        admin_rpc_service::runtime().block_on(async move {
            let admin_client = admin_client.await?;
            match mldsa {
                Some(mldsa) => {
                    admin_client
                        .set_identity_from_bytes_with_mldsa_options(
                            identity_keypair,
                            require_tower,
                            require_vote_history,
                            mldsa,
                        )
                        .await
                }
                None => {
                    admin_client
                        .set_identity_from_bytes(
                            identity_keypair,
                            require_tower,
                            require_vote_history,
                        )
                        .await
                }
            }
        })?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use {
        super::*, crate::commands::tests::verify_args_struct_by_command, solana_keypair::Keypair,
    };

    #[test]
    fn verify_args_struct_by_command_set_identity_default() {
        verify_args_struct_by_command(command(), vec![COMMAND], SetIdentityArgs::default());
    }

    #[test]
    fn verify_args_struct_by_command_set_identity_with_identity_file() {
        // generate a keypair
        let tmp_dir = tempfile::tempdir().unwrap();
        let file = tmp_dir.path().join("id.json");
        let keypair = Keypair::new();
        solana_keypair::write_keypair_file(&keypair, &file).unwrap();

        verify_args_struct_by_command(
            command(),
            vec![COMMAND, file.to_str().unwrap()],
            SetIdentityArgs {
                identity: Some(file.to_str().unwrap().to_string()),
                ..SetIdentityArgs::default()
            },
        );
    }

    #[test]
    fn verify_args_struct_by_command_set_identity_with_require_tower() {
        verify_args_struct_by_command(
            command(),
            vec![COMMAND, "--require-tower"],
            SetIdentityArgs {
                require_tower: true,
                ..SetIdentityArgs::default()
            },
        );
    }

    #[test]
    fn verify_args_struct_by_command_set_identity_mldsa() {
        verify_args_struct_by_command(
            command(),
            vec![COMMAND, "--skip-mldsa-identity-check"],
            SetIdentityArgs {
                skip_mldsa_identity_check: true,
                ..SetIdentityArgs::default()
            },
        );
        verify_args_struct_by_command(
            command(),
            vec![
                COMMAND,
                "--mldsa-identity",
                "current.json",
                "--mldsa-identity-next",
                "next.json",
            ],
            SetIdentityArgs {
                mldsa_identity: Some("current.json".to_string()),
                mldsa_identity_next: Some("next.json".to_string()),
                ..SetIdentityArgs::default()
            },
        );
        // The next key needs the current one.
        assert!(
            command()
                .get_matches_from_safe(vec![COMMAND, "--mldsa-identity-next", "next.json"])
                .is_err()
        );
    }

    #[test]
    fn verify_args_struct_by_command_set_identity_do_not_require_vote_history() {
        verify_args_struct_by_command(
            command(),
            vec![COMMAND, "--do-not-require-vote-history"],
            SetIdentityArgs {
                require_vote_history: false,
                ..SetIdentityArgs::default()
            },
        );
    }
}
