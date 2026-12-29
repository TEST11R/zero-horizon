//! Same native Zero Horizon runtime, with an explicitly provisioned
//! canonical external Auth and AMF backend. No additional service listener.
use std::{path::PathBuf, process::ExitCode};

fn recovery_selector(a: &str) -> bool {
    a == "--trusted-native-recovery-config"
        || a.starts_with("--trusted-native-recovery-config=")
        || a == "--trusted-segmented-recovery-config"
        || a.starts_with("--trusted-segmented-recovery-config=")
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let first = args.next();
    if matches!(
        first.as_deref(),
        Some("--native-import-stage" | "--native-import-finish")
    ) {
        #[cfg(feature = "native-durable")]
        {
            use zero_horizon_amf_upstream::startup::{
                NativeImportOutcome, import_checkpointed_native,
            };
            let finalize = first.as_deref() == Some("--native-import-finish");
            let rest: Vec<String> = args.collect();
            let [ref recovery, ref recovery_sha, ref source, ref source_sha] = rest[..] else {
                eprintln!(
                    "usage: --native-import-stage|--native-import-finish RECOVERY_CONFIG RECOVERY_SHA SOURCE_CONFIG SOURCE_SHA"
                );
                return ExitCode::from(2);
            };
            return match import_checkpointed_native(
                &PathBuf::from(recovery),
                recovery_sha,
                &PathBuf::from(source),
                source_sha,
                finalize,
            ) {
                Ok(NativeImportOutcome::Staged {
                    observed_chunks,
                    ready,
                }) => {
                    println!(
                        "Native import staged: verified_chunks={observed_chunks} ready={ready} head_not_published=true"
                    );
                    if ready {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(3)
                    }
                }
                Ok(NativeImportOutcome::Published { revision, sequence }) => {
                    println!(
                        "Native import verified and published head: revision={revision} sequence={sequence}; no runtime started"
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Native initial import refused: {e}");
                    ExitCode::from(1)
                }
            };
        }
        #[cfg(not(feature = "native-durable"))]
        {
            eprintln!("native import support is not compiled");
            return ExitCode::from(1);
        }
    }
    if first.as_deref() != Some("--trusted-amf-config") {
        eprintln!(
            "usage: mini-horizon-runtime-amf --trusted-amf-config PRIVATE_FILE [--check-amf | existing runtime arguments with --platform-amf enabled]"
        );
        return ExitCode::from(2);
    }
    let Some(path) = args.next().map(PathBuf::from) else {
        return ExitCode::from(2);
    };
    let args: Vec<String> = args.collect();
    #[cfg(feature = "native-durable")]
    let mut args = args;
    if args
        .first()
        .is_some_and(|arg| arg == "--stage-amf-preferences")
    {
        let [
            _,
            fabric,
            ai,
            config_digest,
            fabric_digest,
            ai_digest,
            candidate,
        ] = args.as_slice()
        else {
            eprintln!(
                "usage: --stage-amf-preferences FABRIC AI CONFIG_SHA FABRIC_SHA AI_SHA OUTPUT.candidate.json"
            );
            return ExitCode::from(2);
        };
        return match zero_horizon_amf_upstream::startup::stage_preferences(
            &path,
            &PathBuf::from(fabric),
            &PathBuf::from(ai),
            config_digest,
            fabric_digest,
            ai_digest,
            &PathBuf::from(candidate),
        ) {
            Ok(digest) => {
                println!(
                    "Private candidate staged and preflighted; not activated. SHA256={digest}"
                );
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("AMF preference staging refused: {error}");
                ExitCode::from(1)
            }
        };
    }
    #[cfg(feature = "native-durable")]
    let (segmented_recovery, recovery_path, recovery_digest) = {
        let selected = args.first().map(String::as_str);
        if !matches!(
            selected,
            Some("--trusted-native-recovery-config" | "--trusted-segmented-recovery-config")
        ) || args.len() < 3
        {
            eprintln!(
                "native-durable build requires an explicit trusted recovery mode, config and independent digest"
            );
            return ExitCode::from(2);
        }
        let segmented = selected == Some("--trusted-segmented-recovery-config");
        let config_path = PathBuf::from(&args[1]);
        let digest = args[2].clone();
        drop(args.drain(..3));
        if args.iter().any(|a| recovery_selector(a)) {
            eprintln!("multiple recovery selectors refused");
            return ExitCode::from(2);
        }
        (segmented, config_path, digest)
    };
    #[cfg(not(feature = "native-durable"))]
    if args.iter().any(|a| recovery_selector(a)) {
        eprintln!("native recovery support is not compiled; refusing local fallback");
        return ExitCode::from(1);
    }
    let check = args.as_slice() == ["--check-amf"];
    let recovery_only =
        cfg!(feature = "native-durable") && args.as_slice() == ["--check-segmented-recovery"];
    #[cfg(feature = "native-durable")]
    if recovery_only && !segmented_recovery {
        eprintln!("explicit segmented recovery selector required");
        return ExitCode::from(2);
    }
    let enabled = args
        .windows(2)
        .any(|w| w[0] == "--platform-amf" && w[1] == "enabled")
        || args.iter().any(|a| a == "--platform-amf=enabled");
    if !check && !enabled && !recovery_only {
        eprintln!("explicit platform AMF enable selection required");
        return ExitCode::from(2);
    }
    #[cfg(feature = "native-durable")]
    let recovered = match if segmented_recovery {
        zero_horizon_amf_upstream::native_snapshot::segmented::owner_config::prepare_runtime(
            &recovery_path,
            &recovery_digest,
        )
    } else {
        zero_horizon_amf_upstream::startup::prepare_recovered_runtime(
            &recovery_path,
            &recovery_digest,
        )
    } {
        Ok(recovered) => recovered,
        Err(error) => {
            eprintln!("native recovery startup refused: {error}");
            return ExitCode::from(1);
        }
    };
    if recovery_only {
        println!(
            "Segmented native recovery and current journal preflight passed; AMF and serving not activated."
        );
        return ExitCode::SUCCESS;
    }
    let gateway = match zero_horizon_amf_upstream::startup::prepare(&path) {
        Ok(gateway) => gateway,
        Err(error) => {
            eprintln!("platform AMF startup refused: {error}");
            return ExitCode::from(1);
        }
    };
    if check {
        #[cfg(feature = "native-durable")]
        println!(
            "Native recovery snapshot and separate authority Rack preflight passed; live seed and activation remain separately gated."
        );
        println!(
            "Canonical AMF catalogue and external Auth configuration preflight passed; no authenticated session or effect qualified."
        );
        return ExitCode::SUCCESS;
    }
    #[cfg(feature = "native-durable")]
    {
        zh_platform::runtime_startup::run_with_platform_amf_and_recovered_store(
            args,
            Some(gateway),
            recovered,
        )
    }
    #[cfg(not(feature = "native-durable"))]
    {
        zh_platform::runtime_startup::run_with_platform_amf(args, Some(gateway))
    }
}
