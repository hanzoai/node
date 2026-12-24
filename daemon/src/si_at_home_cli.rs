// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! `hanzod si-at-home` CLI subcommand and pure-binary ZAP v2 socket / named-pipe daemon.
//!
//! Supports every flag passed by `hanzo-si-at-home.service` (`hanzoai/os/node/si-at-home.nix`),
//! pins the verified Hanzo Mainnet (`36963`) `PouiSettlement` CREATE2 contract address,
//! auto-binds public payout wallets from systemd `LoadCredential` files without ever logging
//! secret material, supervises an optional external `hanzo-engine` child with `<1s`
//! [`crate::si_at_home::IdleGpuGuard`] VRAM eviction, and serves pure binary ZAP v2 frames
//! (`0x50..=0x5D`, 4-byte BE length prefix) over `<zap_socket>` (Unix domain socket, mode `0600`)
//! or Windows Named Pipe (`\\.\pipe\hanzo-hanzod-zap`) with zero JSON/HTTP on the wire.

#![deny(warnings)]

use crate::evo_chain::{
    encode_active_epoch_id_call, encode_bind_node_wallet_call, function_selector,
    parse_nonzero_evm_address, EVO_EPOCH_REGISTRY_MAINNET, SAFE_SINGLETON_FACTORY,
    SIG_ACTIVE_EPOCH_ID, SIG_BIND_NODE_WALLET, SIG_SETTLE_RECEIPT, SIG_SUBMIT_CONTRIBUTION,
};
use crate::evo_mining::{
    DEFAULT_MAX_L2_NORM, DEFAULT_MIN_COSINE_TRUST_BPS, EVO_EXPERT_DIFFS_ALLOWED,
    EVO_SUBSPACE_HIERARCHY, EVO_SUBSPACE_TENSOR_COUNT, MAX_ORTHO_LEAK_PPM,
};
use crate::evo_quorum::{
    halt_threshold, quorum_threshold, MAX_CANARY_CRASH_RATE, MAX_HOLDOUT_P_VALUE,
    MAX_ORTHO_LEAK, MAX_SHADOW_REGRESSION_SIGMA, MIN_HOLDOUT_PERMUTATIONS,
    QUASAR_EPOCH_CERT_PROTOCOL, QUASAR_EPOCH_CERT_SCHEMA, QUASAR_EPOCH_CERT_SIG_ALG,
    REQUIRED_GATE_COUNT,
};
use crate::hip0310_economics::{
    DeclaredWindow, MarketRateSchedule, ResourceCommitConfig, RewardMode,
    DEFAULT_OSS_PROJECTS, FALSIFICATION_TO_DISCOVERY_RATIO, GPU_THROUGHPUT_MULT_MAX,
    GPU_THROUGHPUT_MULT_MIN, MICRO_UNITS_PER_AI, ORACLE_MAX_EPOCH_DELTA_FRAC, PROTOCOL_ID,
};
use crate::paths;
use crate::si_at_home::{
    validate_wallet_address, GpuBackend, GuardAction, HardwareClass, HardwareProbe, ModelTier,
    SiAtHomeNodeProfile, WorkClass, BC250_GDDR6_BANDWIDTH_GBPS, MAINNET_RELAY_ENDPOINT,
    POUI_SETTLEMENT_MAINNET_ADDRESS, POUI_SETTLEMENT_MAINNET_CHAIN_ID,
};
use crate::si_at_home_api::{
    detect_default_hardware_probe, DirectGuardStepInput, SiAtHomeService,
};
use crate::si_at_home_zap;
use serde::Deserialize;
use std::io;
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(unix)]
use std::sync::Mutex;
use std::time::Duration;
#[cfg(any(unix, windows))]
use tokio::io::{AsyncRead, AsyncWrite};
#[cfg(windows)]
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
#[cfg(unix)]
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::oneshot;

/// Default loopback bind address for the private local OpenAI-compatible AI API.
pub const DEFAULT_LOCAL_API_BIND: &str = "127.0.0.1:36900";

/// Default Windows Named Pipe path for pure binary ZAP v2 frames (`0x50..=0x5B`).
#[cfg_attr(not(windows), allow(dead_code))]
pub const WINDOWS_ZAP_PIPE_NAME: &str = r"\\.\pipe\hanzo-hanzod-zap";

/// Windows Named Pipe prefix required for `HANZO_ZAP_PIPE` overrides (fail-closed otherwise).
const WINDOWS_ZAP_PIPE_PREFIX: &str = r"\\.\pipe\";

/// Maximum graceful termination wait before escalating to forced kill (`SIGKILL` / TerminateProcess).
/// Strictly under [`crate::si_at_home::PREEMPTION_SLA_MS`] (`1000 ms`) so VRAM is evicted in `<1s`.
pub const ENGINE_EVICT_GRACEFUL_TIMEOUT_MS: u64 = 800;

/// Background host-telemetry polling cadence for [`EngineSupervisor`] + `IdleGpuGuard`.
const GUARD_TICK_INTERVAL_MS: u64 = 250;

const USAGE: &str = "\
usage: hanzod si-at-home [OPTIONS]

Run the Hanzo SI @ Home node daemon over pure binary ZAP v2 (0x50..=0x5D),
or inspect auto-tuned status / 3-tier Evo subspace status / wallet pairing URI.

Options:
  --config <path>                Optional JSON config file (overridden by CLI flags)
  --data-dir <path>              Persistent state directory (default: hanzod data dir)
  --profile <auto|bc250|rog-ally-x|gaming-pc>
                                 Hardware profile hint (default: auto)
  --model-tier <auto|zen7-nano|zen7-mini|zen7-35b-a3b>
                                 Model tier override (default: auto)
  --local-api-bind <addr>        Local private API bind address (default: 127.0.0.1:36900)
  --mainnet-url <url>            Outbound-only Mainnet relay URL
  --engine-bin <path>            Path to hanzo-engine binary
  --work-classes <csv>           Comma-separated PoUI work classes
                                 (inference,rlvr-rollout,blind-eval,nullspace-delta)
  --only-on-ac                   Pause mining when not connected to AC mains power
  --pause-on-game-process        Yield GPU immediately (<1s) when a game launches
  --wallet-address-file <path>   File containing public payout wallet address (LoadCredential)
  --settlement-contract <0x...>  PouiSettlement contract address
                                 (default: 0xc591B82e48bFeCC1c649925FCD11ae90018fd66F)
  --evo-registry <0x...>         EvoEpochRegistry contract address
                                 (default: 0xb5A54Dd0488906Ea8214822d2110d29bB3a348Ac)
  --zap-socket <path>            Pure binary ZAP Unix socket path
                                 (default: <data-dir>/hanzod.zap.sock)
  --status                       Print auto-tuned profile, settlement metadata, and exit 0
  --evo-status                   Print 3-tier uniform subspace & EvoEpochRegistry status and exit 0
  --chain-status                 Print verified Mainnet 36963 contract pins & ABI selectors and exit 0
  --market-rates                 Print HIP-0310/ZIP-0095 7-resource fair market-rate schedule and exit 0
  --free-plan                    Print HIP-0310/ZIP-0095 3-axis opt-in Free Plan constitution and exit 0
  --quorum-status                Print HIP-0310/ZIP-0095 PQ ML-DSA-65 quorum & rollback thresholds and exit 0
  --bind-calldata <0x...>        Print verified PouiSettlement.bindNodeWallet(nodeId,wallet) hex
                                 calldata + target address for Pure-PQ 0x50 / Safe execution and exit 0
  --print-qr                     Print hanzo://si-at-home/bind?... pairing URI and exit 0
  -h, --help                     Print this help message and exit 0";

#[cfg(unix)]
static UMASK_LOCK: Mutex<()> = Mutex::new(());

/// Hardware profile hint accepted by `--profile` / JSON `profile`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileHint {
    Auto,
    Bc250,
    RogAllyX,
    GamingPc,
}

impl ProfileHint {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "auto" => Ok(Self::Auto),
            "bc250" => Ok(Self::Bc250),
            "rog-ally-x" => Ok(Self::RogAllyX),
            "gaming-pc" => Ok(Self::GamingPc),
            other => Err(format!(
                "invalid --profile '{other}': expected one of auto, bc250, rog-ally-x, gaming-pc"
            )),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Bc250 => "bc250",
            Self::RogAllyX => "rog-ally-x",
            Self::GamingPc => "gaming-pc",
        }
    }
}

/// Model tier override accepted by `--model-tier` / JSON `modelTier`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelTierHint {
    Auto,
    Zen7Nano,
    Zen7Mini,
    Zen7_35bA3b,
}

impl ModelTierHint {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "auto" => Ok(Self::Auto),
            "zen7-nano" => Ok(Self::Zen7Nano),
            "zen7-mini" => Ok(Self::Zen7Mini),
            "zen7-35b-a3b" => Ok(Self::Zen7_35bA3b),
            other => Err(format!(
                "invalid --model-tier '{other}': expected one of auto, zen7-nano, zen7-mini, zen7-35b-a3b"
            )),
        }
    }
}

/// Execution mode selected for `hanzod si-at-home`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiAtHomeMode {
    Daemon,
    Status,
    EvoStatus,
    ChainStatus,
    MarketRates,
    FreePlan,
    QuorumStatus,
    BindCalldata,
    PrintQr,
    Help,
}

/// Resolved configuration for `hanzod si-at-home` after merging defaults, optional `--config`
/// JSON, and explicit CLI flags (CLI flags take precedence over config file).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiAtHomeCliConfig {
    pub mode: SiAtHomeMode,
    pub config_path: Option<PathBuf>,
    pub data_dir: PathBuf,
    pub profile: ProfileHint,
    pub model_tier: ModelTierHint,
    pub local_api_bind: String,
    pub mainnet_url: String,
    pub engine_bin: Option<PathBuf>,
    pub work_classes: Vec<WorkClass>,
    pub only_on_ac: bool,
    pub pause_on_game_process: bool,
    pub wallet_address_file: Option<PathBuf>,
    pub settlement_contract: String,
    pub evo_registry: String,
    pub bind_calldata_wallet: Option<String>,
    pub zap_socket: PathBuf,
    pub power_limit_watts: Option<u16>,
    pub node_id: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct SiAtHomeFileConfig {
    profile: Option<String>,
    #[serde(alias = "mainnetUrl")]
    mainnet_url: Option<String>,
    #[serde(alias = "workClasses")]
    work_classes: Option<Vec<String>>,
    #[serde(alias = "modelTier")]
    model_tier: Option<String>,
    #[serde(alias = "localApiBind")]
    local_api_bind: Option<String>,
    #[serde(alias = "onlyWhenOnAC", alias = "only_on_ac")]
    only_when_on_ac: Option<bool>,
    #[serde(alias = "pauseOnGameProcess")]
    pause_on_game_process: Option<bool>,
    #[serde(alias = "dataDir")]
    data_dir: Option<PathBuf>,
    #[serde(alias = "engineBin")]
    engine_bin: Option<PathBuf>,
    #[serde(alias = "walletAddressFile")]
    wallet_address_file: Option<PathBuf>,
    #[serde(alias = "settlementContract")]
    settlement_contract: Option<String>,
    #[serde(alias = "evoRegistry")]
    evo_registry: Option<String>,
    #[serde(alias = "zapSocket")]
    zap_socket: Option<PathBuf>,
    #[serde(alias = "powerLimitWatts")]
    power_limit_watts: Option<u16>,
    #[serde(alias = "nodeId")]
    node_id: Option<String>,
}

#[derive(Default)]
struct RawCliOverrides {
    help: bool,
    status: bool,
    evo_status: bool,
    chain_status: bool,
    market_rates: bool,
    free_plan: bool,
    quorum_status: bool,
    print_qr: bool,
    config_path: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    profile: Option<ProfileHint>,
    model_tier: Option<ModelTierHint>,
    local_api_bind: Option<String>,
    mainnet_url: Option<String>,
    engine_bin: Option<PathBuf>,
    work_classes: Option<Vec<WorkClass>>,
    only_on_ac: bool,
    pause_on_game_process: bool,
    wallet_address_file: Option<PathBuf>,
    settlement_contract: Option<String>,
    evo_registry: Option<String>,
    bind_calldata_wallet: Option<String>,
    zap_socket: Option<PathBuf>,
}

/// Entry point invoked from `main.rs` for `hanzod si-at-home <args...>`.
pub fn run(args: &[String]) -> i32 {
    let cfg = match parse_args(args) {
        Ok(cfg) => cfg,
        Err(msg) => {
            eprintln!("hanzod si-at-home: {msg}");
            return 2;
        }
    };

    match cfg.mode {
        SiAtHomeMode::Help => {
            println!("{USAGE}");
            0
        }
        SiAtHomeMode::Status => match init_service(&cfg) {
            Ok((svc, node_id)) => {
                println!("{}", format_status(&cfg, &svc, &node_id));
                0
            }
            Err(msg) => {
                eprintln!("hanzod si-at-home: {msg}");
                1
            }
        },
        SiAtHomeMode::EvoStatus => match init_service(&cfg) {
            Ok((svc, node_id)) => {
                println!("{}", format_evo_status(&cfg, &svc, &node_id));
                0
            }
            Err(msg) => {
                eprintln!("hanzod si-at-home: {msg}");
                1
            }
        },
        SiAtHomeMode::ChainStatus => match init_service(&cfg) {
            Ok((_svc, node_id)) => {
                println!("{}", format_chain_status(&cfg, &node_id));
                0
            }
            Err(msg) => {
                eprintln!("hanzod si-at-home: {msg}");
                1
            }
        },
        SiAtHomeMode::MarketRates => {
            println!("{}", format_market_rates(&cfg));
            0
        }
        SiAtHomeMode::FreePlan => {
            println!("{}", format_free_plan(&cfg));
            0
        }
        SiAtHomeMode::QuorumStatus => {
            println!("{}", format_quorum_status(&cfg));
            0
        }
        SiAtHomeMode::BindCalldata => match init_service(&cfg) {
            Ok((_svc, node_id)) => {
                let wallet_hex = cfg.bind_calldata_wallet.as_deref().unwrap_or("");
                match format_bind_calldata(&cfg, &node_id, wallet_hex) {
                    Ok(out) => {
                        println!("{out}");
                        0
                    }
                    Err(msg) => {
                        eprintln!("hanzod si-at-home: {msg}");
                        1
                    }
                }
            }
            Err(msg) => {
                eprintln!("hanzod si-at-home: {msg}");
                1
            }
        },
        SiAtHomeMode::PrintQr => match init_service(&cfg) {
            Ok((svc, node_id)) => {
                let snap = svc.status_snapshot();
                println!(
                    "{}",
                    format_pairing_uri(
                        &node_id,
                        snap.bound_wallet.as_deref(),
                        POUI_SETTLEMENT_MAINNET_CHAIN_ID,
                        &cfg.settlement_contract,
                    )
                );
                0
            }
            Err(msg) => {
                eprintln!("hanzod si-at-home: {msg}");
                1
            }
        },
        SiAtHomeMode::Daemon => {
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    eprintln!("hanzod si-at-home: failed to build tokio runtime: {e}");
                    return 2;
                }
            };
            match rt.block_on(run_daemon(cfg)) {
                Ok(()) => 0,
                Err(msg) => {
                    eprintln!("hanzod si-at-home: {msg}");
                    1
                }
            }
        }
    }
}

/// Parse CLI arguments and optionally merge `--config <path>` JSON (CLI flags always win).
/// Fail-closed on any unknown flag, missing argument value, or invalid option value.
pub fn parse_args(args: &[String]) -> Result<SiAtHomeCliConfig, String> {
    let mut cli = RawCliOverrides::default();
    let mut i = 0usize;

    while i < args.len() {
        let raw = args[i].as_str();
        let (flag, inline_val) = if raw.starts_with("--") {
            match raw.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (raw, None),
            }
        } else {
            (raw, None)
        };

        let mut take_val = |flag_name: &str| -> Result<String, String> {
            if let Some(v) = inline_val {
                if v.is_empty() {
                    return Err(format!("{flag_name} requires a non-empty value"));
                }
                return Ok(v.to_string());
            }
            i += 1;
            let Some(v) = args.get(i) else {
                return Err(format!("{flag_name} requires a value"));
            };
            if v.is_empty() {
                return Err(format!("{flag_name} requires a non-empty value"));
            }
            Ok(v.clone())
        };

        let reject_inline = |flag_name: &str| -> Result<(), String> {
            if inline_val.is_some() {
                return Err(format!("{flag_name} does not accept a value"));
            }
            Ok(())
        };

        match flag {
            "-h" | "--help" => {
                reject_inline(flag)?;
                cli.help = true;
            }
            "--status" => {
                reject_inline(flag)?;
                cli.status = true;
            }
            "--evo-status" => {
                reject_inline(flag)?;
                cli.evo_status = true;
            }
            "--chain-status" => {
                reject_inline(flag)?;
                cli.chain_status = true;
            }
            "--market-rates" => {
                reject_inline(flag)?;
                cli.market_rates = true;
            }
            "--free-plan" => {
                reject_inline(flag)?;
                cli.free_plan = true;
            }
            "--quorum-status" => {
                reject_inline(flag)?;
                cli.quorum_status = true;
            }
            "--print-qr" => {
                reject_inline(flag)?;
                cli.print_qr = true;
            }
            "--only-on-ac" => {
                reject_inline(flag)?;
                cli.only_on_ac = true;
            }
            "--pause-on-game-process" => {
                reject_inline(flag)?;
                cli.pause_on_game_process = true;
            }
            "--config" => {
                cli.config_path = Some(PathBuf::from(take_val(flag)?));
            }
            "--data-dir" => {
                cli.data_dir = Some(PathBuf::from(take_val(flag)?));
            }
            "--profile" => {
                let v = take_val(flag)?;
                cli.profile = Some(ProfileHint::parse(&v)?);
            }
            "--model-tier" => {
                let v = take_val(flag)?;
                cli.model_tier = Some(ModelTierHint::parse(&v)?);
            }
            "--local-api-bind" => {
                let v = take_val(flag)?;
                cli.local_api_bind = Some(validate_local_api_bind(&v)?);
            }
            "--mainnet-url" => {
                let v = take_val(flag)?;
                cli.mainnet_url = Some(validate_mainnet_url(&v)?);
            }
            "--engine-bin" => {
                cli.engine_bin = Some(PathBuf::from(take_val(flag)?));
            }
            "--work-classes" => {
                let v = take_val(flag)?;
                cli.work_classes = Some(parse_work_classes_csv(&v)?);
            }
            "--wallet-address-file" => {
                cli.wallet_address_file = Some(PathBuf::from(take_val(flag)?));
            }
            "--settlement-contract" => {
                let v = take_val(flag)?;
                cli.settlement_contract = Some(validate_evm_address_flag("--settlement-contract", &v)?);
            }
            "--evo-registry" => {
                let v = take_val(flag)?;
                cli.evo_registry = Some(validate_evm_address_flag("--evo-registry", &v)?);
            }
            "--bind-calldata" => {
                let v = take_val(flag)?;
                cli.bind_calldata_wallet = Some(validate_evm_address_flag("--bind-calldata", &v)?);
            }
            "--zap-socket" => {
                cli.zap_socket = Some(PathBuf::from(take_val(flag)?));
            }
            other => {
                return Err(format!("unknown flag or argument '{other}' (run with --help)"));
            }
        }
        i += 1;
    }

    if cli.help {
        let data_dir = cli.data_dir.unwrap_or_else(paths::data);
        let zap_socket = cli
            .zap_socket
            .unwrap_or_else(|| data_dir.join("hanzod.zap.sock"));
        return Ok(SiAtHomeCliConfig {
            mode: SiAtHomeMode::Help,
            config_path: cli.config_path,
            data_dir,
            profile: cli.profile.unwrap_or(ProfileHint::Auto),
            model_tier: cli.model_tier.unwrap_or(ModelTierHint::Auto),
            local_api_bind: cli
                .local_api_bind
                .unwrap_or_else(|| DEFAULT_LOCAL_API_BIND.to_string()),
            mainnet_url: cli
                .mainnet_url
                .unwrap_or_else(|| MAINNET_RELAY_ENDPOINT.to_string()),
            engine_bin: cli.engine_bin,
            work_classes: cli
                .work_classes
                .unwrap_or_else(WorkClass::default_open_classes),
            only_on_ac: cli.only_on_ac,
            pause_on_game_process: cli.pause_on_game_process,
            wallet_address_file: cli.wallet_address_file,
            settlement_contract: cli
                .settlement_contract
                .unwrap_or_else(|| POUI_SETTLEMENT_MAINNET_ADDRESS.to_string()),
            evo_registry: cli
                .evo_registry
                .unwrap_or_else(|| EVO_EPOCH_REGISTRY_MAINNET.to_string()),
            bind_calldata_wallet: cli.bind_calldata_wallet,
            zap_socket,
            power_limit_watts: None,
            node_id: None,
        });
    }

    let mode_count = u8::from(cli.status)
        + u8::from(cli.evo_status)
        + u8::from(cli.chain_status)
        + u8::from(cli.market_rates)
        + u8::from(cli.free_plan)
        + u8::from(cli.quorum_status)
        + u8::from(cli.print_qr)
        + u8::from(cli.bind_calldata_wallet.is_some());
    if mode_count > 1 {
        return Err(
            "--status, --evo-status, --chain-status, --market-rates, --free-plan, --quorum-status, --bind-calldata, and --print-qr are mutually exclusive"
                .to_string(),
        );
    }

    let file_cfg = match &cli.config_path {
        Some(path) => load_config_file(path)?,
        None => SiAtHomeFileConfig::default(),
    };

    let data_dir = cli
        .data_dir
        .or(file_cfg.data_dir)
        .unwrap_or_else(paths::data);

    let profile = match cli.profile {
        Some(p) => p,
        None => match file_cfg.profile.as_deref() {
            Some(raw) => ProfileHint::parse(raw)?,
            None => ProfileHint::Auto,
        },
    };

    let model_tier = match cli.model_tier {
        Some(t) => t,
        None => match file_cfg.model_tier.as_deref() {
            Some(raw) => ModelTierHint::parse(raw)?,
            None => ModelTierHint::Auto,
        },
    };

    let local_api_bind = match cli.local_api_bind {
        Some(addr) => addr,
        None => match file_cfg.local_api_bind.as_deref() {
            Some(raw) => validate_local_api_bind(raw)?,
            None => DEFAULT_LOCAL_API_BIND.to_string(),
        },
    };

    let mainnet_url = match cli.mainnet_url {
        Some(url) => url,
        None => match file_cfg.mainnet_url.as_deref() {
            Some(raw) => validate_mainnet_url(raw)?,
            None => MAINNET_RELAY_ENDPOINT.to_string(),
        },
    };

    let engine_bin = cli.engine_bin.or(file_cfg.engine_bin);

    let work_classes = match cli.work_classes {
        Some(classes) => classes,
        None => match file_cfg.work_classes {
            Some(raw_list) => parse_work_classes_list(&raw_list)?,
            None => WorkClass::default_open_classes(),
        },
    };

    let only_on_ac = cli.only_on_ac || file_cfg.only_when_on_ac.unwrap_or(false);
    let pause_on_game_process =
        cli.pause_on_game_process || file_cfg.pause_on_game_process.unwrap_or(true);

    let wallet_address_file = cli.wallet_address_file.or(file_cfg.wallet_address_file);

    let settlement_contract = match cli.settlement_contract {
        Some(addr) => addr,
        None => match file_cfg.settlement_contract.as_deref() {
            Some(raw) => validate_evm_address_flag("--settlement-contract", raw)?,
            None => POUI_SETTLEMENT_MAINNET_ADDRESS.to_string(),
        },
    };

    let evo_registry = match cli.evo_registry {
        Some(addr) => addr,
        None => match file_cfg.evo_registry.as_deref() {
            Some(raw) => validate_evm_address_flag("--evo-registry", raw)?,
            None => EVO_EPOCH_REGISTRY_MAINNET.to_string(),
        },
    };

    let zap_socket = cli
        .zap_socket
        .or(file_cfg.zap_socket)
        .unwrap_or_else(|| data_dir.join("hanzod.zap.sock"));

    let mode = if cli.status {
        SiAtHomeMode::Status
    } else if cli.evo_status {
        SiAtHomeMode::EvoStatus
    } else if cli.chain_status {
        SiAtHomeMode::ChainStatus
    } else if cli.market_rates {
        SiAtHomeMode::MarketRates
    } else if cli.free_plan {
        SiAtHomeMode::FreePlan
    } else if cli.quorum_status {
        SiAtHomeMode::QuorumStatus
    } else if cli.bind_calldata_wallet.is_some() {
        SiAtHomeMode::BindCalldata
    } else if cli.print_qr {
        SiAtHomeMode::PrintQr
    } else {
        SiAtHomeMode::Daemon
    };

    Ok(SiAtHomeCliConfig {
        mode,
        config_path: cli.config_path,
        data_dir,
        profile,
        model_tier,
        local_api_bind,
        mainnet_url,
        engine_bin,
        work_classes,
        only_on_ac,
        pause_on_game_process,
        wallet_address_file,
        settlement_contract,
        evo_registry,
        bind_calldata_wallet: cli.bind_calldata_wallet,
        zap_socket,
        power_limit_watts: file_cfg.power_limit_watts,
        node_id: file_cfg.node_id,
    })
}

fn load_config_file(path: &Path) -> Result<SiAtHomeFileConfig, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read --config {}: {e}", path.display()))?;
    serde_json::from_str::<SiAtHomeFileConfig>(&raw)
        .map_err(|e| format!("invalid JSON in --config {}: {e}", path.display()))
}

fn parse_work_class(token: &str) -> Result<WorkClass, String> {
    match token.trim() {
        "inference" | "open-inference" | "open_inference" => Ok(WorkClass::OpenInference),
        "rlvr-rollout" | "rlvr-rollout-verify" | "rlvr_rollout_verify" => {
            Ok(WorkClass::RlvrRolloutVerify)
        }
        "blind-eval" | "blind_eval" => Ok(WorkClass::BlindEval),
        "nullspace-delta" | "nullspace-delta-step" | "nullspace_delta_step" => {
            Ok(WorkClass::NullspaceDeltaStep)
        }
        other => Err(format!(
            "invalid work class '{other}': expected inference, rlvr-rollout, blind-eval, or nullspace-delta"
        )),
    }
}

fn parse_work_classes_csv(raw: &str) -> Result<Vec<WorkClass>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("--work-classes requires at least one work class".to_string());
    }
    let tokens: Vec<String> = trimmed.split(',').map(|s| s.trim().to_string()).collect();
    if tokens.iter().any(|t| t.is_empty()) {
        return Err("--work-classes contains an empty entry".to_string());
    }
    parse_work_classes_list(&tokens)
}

fn parse_work_classes_list(raw_list: &[String]) -> Result<Vec<WorkClass>, String> {
    let mut out = Vec::with_capacity(raw_list.len());
    for token in raw_list {
        let wc = parse_work_class(token)?;
        if !out.contains(&wc) {
            out.push(wc);
        }
    }
    Ok(out)
}

fn validate_local_api_bind(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    trimmed
        .parse::<SocketAddr>()
        .map(|addr| addr.to_string())
        .map_err(|_| {
            format!("invalid --local-api-bind '{trimmed}': expected host:port socket address")
        })
}

fn validate_mainnet_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("invalid --mainnet-url: must be a non-empty URL without whitespace".to_string());
    }
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .ok_or_else(|| {
            format!("invalid --mainnet-url '{trimmed}': must start with https:// or http://")
        })?;
    if rest.is_empty() || rest.starts_with('/') {
        return Err(format!("invalid --mainnet-url '{trimmed}': missing host"));
    }
    Ok(trimmed.to_string())
}

fn validate_evm_address_flag(flag_name: &str, raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    parse_nonzero_evm_address(trimmed).map_err(|e| format!("invalid {flag_name} '{trimmed}': {e}"))?;
    Ok(trimmed.to_string())
}

/// Read and strictly validate a public payout wallet address from a runtime file
/// (e.g. systemd `LoadCredential`). Never echoes raw invalid contents in errors so
/// accidentally supplied private keys can never leak to logs.
pub fn read_wallet_address_file(path: &Path) -> Result<String, String> {
    let content = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read --wallet-address-file {}: {e}", path.display()))?;
    let trimmed = content.trim();
    validate_wallet_address(trimmed).map_err(|_| {
        format!(
            "wallet address file {} does not contain a valid public payout address (refusing to start)",
            path.display()
        )
    })?;
    Ok(trimmed.to_string())
}

/// Build the auto-tuned [`SiAtHomeNodeProfile`] with explicit CLI/config overrides applied.
pub fn build_profile(cfg: &SiAtHomeCliConfig) -> SiAtHomeNodeProfile {
    let cpu_cores = std::thread::available_parallelism()
        .map(|n| n.get().min(usize::from(u16::MAX)) as u16)
        .unwrap_or(8);

    let probe = match cfg.profile {
        ProfileHint::Auto => detect_default_hardware_probe(),
        ProfileHint::Bc250 => HardwareProbe {
            hardware_class: HardwareClass::Bc250Ps5Apu,
            gpu_backend: GpuBackend::Vulkan,
            total_memory_mib: 16 * 1024,
            vram_mib: 0,
            sandbox_memory_cap_mib: None,
            memory_bandwidth_gbps: BC250_GDDR6_BANDWIDTH_GBPS,
            nvme_mmap_supported: true,
            cpu_cores,
            has_battery: false,
        },
        ProfileHint::RogAllyX => HardwareProbe {
            hardware_class: HardwareClass::RogXboxAllyX,
            gpu_backend: GpuBackend::Vulkan,
            total_memory_mib: 24 * 1024,
            vram_mib: 0,
            sandbox_memory_cap_mib: None,
            memory_bandwidth_gbps: 120,
            nvme_mmap_supported: true,
            cpu_cores,
            has_battery: true,
        },
        ProfileHint::GamingPc => HardwareProbe {
            hardware_class: HardwareClass::GamingPcDiscrete,
            gpu_backend: GpuBackend::Vulkan,
            total_memory_mib: 32 * 1024,
            vram_mib: 24 * 1024,
            sandbox_memory_cap_mib: None,
            memory_bandwidth_gbps: 500,
            nvme_mmap_supported: true,
            cpu_cores,
            has_battery: false,
        },
    };

    let mut profile = SiAtHomeNodeProfile::auto_tune(&probe);
    match cfg.model_tier {
        ModelTierHint::Auto => {}
        ModelTierHint::Zen7Nano => profile.model_tier = ModelTier::Zen7Nano,
        ModelTierHint::Zen7Mini => profile.model_tier = ModelTier::Zen7Mini,
        ModelTierHint::Zen7_35bA3b => profile.model_tier = ModelTier::Zen7_35bA3b,
    }
    if cfg.only_on_ac {
        profile.ac_power_required = true;
    }
    profile.transport.relay_endpoint = cfg.mainnet_url.clone();
    profile.work_classes = cfg.work_classes.clone();
    profile
}

/// Initialize `SiAtHomeService` rooted at `cfg.data_dir` and auto-bind the wallet if
/// `--wallet-address-file` was provided (fail-closed if unreadable or invalid).
pub fn init_service(cfg: &SiAtHomeCliConfig) -> Result<(Arc<SiAtHomeService>, String), String> {
    std::fs::create_dir_all(&cfg.data_dir).map_err(|e| {
        format!(
            "failed to create data directory {}: {e}",
            cfg.data_dir.display()
        )
    })?;
    let profile = build_profile(cfg);
    let svc = Arc::new(SiAtHomeService::with_profile(cfg.data_dir.clone(), profile));
    let node_id = resolve_node_id(&svc, cfg.node_id.as_deref())?;

    if let Some(wallet_file) = &cfg.wallet_address_file {
        let public_wallet = read_wallet_address_file(wallet_file)?;
        svc.bind_wallet_direct(&node_id, &public_wallet)
            .map_err(|e| format!("failed to auto-bind wallet: {}", e.message))?;
    }

    Ok((svc, node_id))
}

fn resolve_node_id(svc: &SiAtHomeService, configured: Option<&str>) -> Result<String, String> {
    if let Some(id) = configured {
        let trimmed = id.trim();
        if trimmed.is_empty()
            || trimmed.len() > 128
            || !trimmed
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err("invalid configured node_id: expected 1-128 chars of [A-Za-z0-9._-]".into());
        }
        return Ok(trimmed.to_string());
    }

    if let Some(existing) = svc.status_snapshot().node_id {
        return Ok(existing);
    }

    Ok(default_host_node_id())
}

fn default_host_node_id() -> String {
    let raw = read_hostname().unwrap_or_else(|| "si-at-home-node".to_string());
    let sanitized: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .take(128)
        .collect();
    if sanitized.is_empty() {
        "si-at-home-node".to_string()
    } else {
        sanitized
    }
}

fn read_hostname() -> Option<String> {
    #[cfg(unix)]
    {
        let mut buf = [0u8; 256];
        // SAFETY: `gethostname` writes at most `buf.len()` bytes into `buf`.
        let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast::<libc::c_char>(), buf.len()) };
        if rc == 0 {
            let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            if let Ok(s) = std::str::from_utf8(&buf[..end]) {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
    }
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Format the canonical SI @ Home wallet pairing URI with Hanzo Mainnet (`36963`)
/// settlement contract metadata.
pub fn format_pairing_uri(
    node_id: &str,
    wallet: Option<&str>,
    chain_id: u64,
    settlement_contract: &str,
) -> String {
    match wallet {
        Some(w) if !w.is_empty() => format!(
            "hanzo://si-at-home/bind?node={node_id}&wallet={w}&chain={chain_id}&contract={settlement_contract}"
        ),
        _ => format!(
            "hanzo://si-at-home/bind?node={node_id}&chain={chain_id}&contract={settlement_contract}"
        ),
    }
}

/// Format the human-readable `--status` output.
pub fn format_status(cfg: &SiAtHomeCliConfig, svc: &SiAtHomeService, node_id: &str) -> String {
    let snap = svc.status_snapshot();
    let pairing_uri = format_pairing_uri(
        node_id,
        snap.bound_wallet.as_deref(),
        POUI_SETTLEMENT_MAINNET_CHAIN_ID,
        &cfg.settlement_contract,
    );
    let work_classes = if snap.profile.work_classes.is_empty() {
        "none".to_string()
    } else {
        snap.profile
            .work_classes
            .iter()
            .map(|wc| match wc {
                WorkClass::OpenInference => "inference",
                WorkClass::RlvrRolloutVerify => "rlvr-rollout",
                WorkClass::BlindEval => "blind-eval",
                WorkClass::NullspaceDeltaStep => "nullspace-delta",
            })
            .collect::<Vec<_>>()
            .join(",")
    };
    let bound_wallet = snap.bound_wallet.as_deref().unwrap_or("unbound");
    let engine_line = cfg
        .engine_bin
        .as_ref()
        .map(|p| format!("\nengine_bin:          {}", p.display()))
        .unwrap_or_default();
    let config_line = cfg
        .config_path
        .as_ref()
        .map(|p| format!("\nconfig_file:         {}", p.display()))
        .unwrap_or_default();
    let power_line = cfg
        .power_limit_watts
        .map(|w| format!("\npower_limit_watts:   {w}"))
        .unwrap_or_default();

    format!(
        "SI @ Home Node Status\n\
         node_id:             {node_id}\n\
         profile_hint:        {}\n\
         hardware_class:      {:?}\n\
         gpu_backend:         {:?}\n\
         model_tier:          {:?}\n\
         effective_memory:    {} MiB\n\
         chain_id:            {}\n\
         settlement_contract: {}\n\
         evo_epoch_registry:  {}\n\
         bound_wallet:        {bound_wallet}\n\
         pairing_uri:         {pairing_uri}\n\
         work_classes:        {work_classes}\n\
         mainnet_url:         {}\n\
         local_api_bind:      {}\n\
         zap_socket:          {}\n\
         only_on_ac:          {}\n\
         pause_on_game:       {}\n\
         guard_state:         {:?} (can_mine={})\n\
         receipts:            {} (total_micro_units={}, pending_settlements={}){config_line}{engine_line}{power_line}",
        cfg.profile.as_str(),
        snap.profile.hardware_class,
        snap.profile.gpu_backend,
        snap.profile.model_tier,
        snap.profile.effective_memory_mib,
        POUI_SETTLEMENT_MAINNET_CHAIN_ID,
        cfg.settlement_contract,
        cfg.evo_registry,
        snap.profile.transport.relay_endpoint,
        cfg.local_api_bind,
        cfg.zap_socket.display(),
        snap.profile.ac_power_required,
        cfg.pause_on_game_process,
        snap.guard.state,
        snap.guard.can_mine,
        snap.total_receipts,
        snap.total_micro_units,
        snap.pending_settlements,
    )
}

/// Format the human-readable `--evo-status` output detailing the 3-tier hierarchical
/// uniform subspace (`Base ⊕ Global ⊕ P_⊥(Project) ⊕ P_⊥(User)`) and `PouiSettlement` state.
pub fn format_evo_status(cfg: &SiAtHomeCliConfig, svc: &SiAtHomeService, node_id: &str) -> String {
    let snap = svc.status_snapshot();
    let bound_wallet = snap.bound_wallet.as_deref().unwrap_or("unbound");
    let ns = snap.work_class_breakdown.nullspace_delta_step;
    format!(
        "SI @ Home Evo Uniform Subspace Status\n\
         node_id:              {node_id}\n\
         hierarchy:            {EVO_SUBSPACE_HIERARCHY}\n\
         tiers:                Base + Global + P_ortho(Project) + P_ortho(User)\n\
         subspace_tensors:     {EVO_SUBSPACE_TENSOR_COUNT} (L24..35 dense subspace)\n\
         expert_diffs_allowed: {EVO_EXPERT_DIFFS_ALLOWED}\n\
         max_ortho_leak_ppm:   {MAX_ORTHO_LEAK_PPM} (1e-5)\n\
         min_cosine_trust_bps: {DEFAULT_MIN_COSINE_TRUST_BPS} (0.25)\n\
         max_l2_norm:          {DEFAULT_MAX_L2_NORM:.1}\n\
         aggregation_methods:  trimmed_mean(0), krum(1), ties_robust(2)\n\
         zap_opcodes:          0x5C (OP_EVO_COMMIT_REQ) -> 0x5D (OP_EVO_COMMIT_RESP)\n\
         chain_id:             {POUI_SETTLEMENT_MAINNET_CHAIN_ID}\n\
         settlement_contract:  {}\n\
         evo_epoch_registry:   {}\n\
         bound_wallet:         {bound_wallet}\n\
         slashed:              {}\n\
         guard_state:          {:?} (can_mine={})\n\
         evo_receipts:         {} (micro_units={}, verified_tokens={}, rollouts={})\n\
         total_receipts:       {} (total_micro_units={}, pending_settlements={})",
        cfg.settlement_contract,
        cfg.evo_registry,
        snap.slashed,
        snap.guard.state,
        snap.guard.can_mine,
        ns.receipts,
        ns.micro_units,
        ns.verified_tokens,
        ns.verified_rollouts,
        snap.total_receipts,
        snap.total_micro_units,
        snap.pending_settlements,
    )
}

/// Format the verified `PouiSettlement.bindNodeWallet(nodeId, wallet)` hex calldata + target
/// contract address for Pure-PQ `0x50` / Safe execution on Hanzo Mainnet (`36963`).
pub fn format_bind_calldata(
    cfg: &SiAtHomeCliConfig,
    node_id: &str,
    wallet_hex: &str,
) -> Result<String, String> {
    let wallet = parse_nonzero_evm_address(wallet_hex)?;
    let calldata = encode_bind_node_wallet_call(node_id, wallet)?;
    let selector = hex::encode(&calldata[..4]);
    let calldata_hex = hex::encode(&calldata);
    Ok(format!(
        "SI @ Home PouiSettlement bindNodeWallet Calldata\n\
         chain_id:            {POUI_SETTLEMENT_MAINNET_CHAIN_ID}\n\
         target:              {}\n\
         function:            {SIG_BIND_NODE_WALLET}\n\
         selector:            0x{selector}\n\
         node_id:             {node_id}\n\
         wallet:              {wallet_hex}\n\
         calldata:            0x{calldata_hex}\n\
         tx_type:             0x50 (Pure-PQ ML-DSA-65 / Safe)",
        cfg.settlement_contract,
    ))
}

/// Format the verified Hanzo Mainnet (`36963`) contract addresses and Solidity ABI selectors.
pub fn format_chain_status(cfg: &SiAtHomeCliConfig, node_id: &str) -> String {
    let active_epoch_call = hex::encode(encode_active_epoch_id_call());
    let bind_sel = hex::encode(function_selector(SIG_BIND_NODE_WALLET));
    let settle_sel = hex::encode(function_selector(SIG_SETTLE_RECEIPT));
    let submit_sel = hex::encode(function_selector(SIG_SUBMIT_CONTRIBUTION));
    format!(
        "SI @ Home Hanzo Mainnet Chain Status\n\
         node_id:                 {node_id}\n\
         chain_id:                {POUI_SETTLEMENT_MAINNET_CHAIN_ID}\n\
         settlement_contract:     {}\n\
         evo_epoch_registry:      {}\n\
         safe_singleton_factory:  {SAFE_SINGLETON_FACTORY}\n\
         selector_active_epoch:   0x{active_epoch_call} ({SIG_ACTIVE_EPOCH_ID})\n\
         selector_bind_wallet:    0x{bind_sel} ({SIG_BIND_NODE_WALLET})\n\
         selector_settle_receipt: 0x{settle_sel} (settleReceipt)\n\
         selector_submit_contrib: 0x{submit_sel} (submitContribution)\n\
         active_epoch_calldata:   0x{active_epoch_call}",
        cfg.settlement_contract,
        cfg.evo_registry,
    )
}

/// Format the canonical HIP-0310 / ZIP-0095 7-resource fair market-rate oracle schedule.
pub fn format_market_rates(cfg: &SiAtHomeCliConfig) -> String {
    let sched = MarketRateSchedule::default();
    let clamp_pct = (ORACLE_MAX_EPOCH_DELTA_FRAC * 100.0).round() as u32;
    format!(
        "SI @ Home 7-Resource Fair Market-Rate Schedule ({PROTOCOL_ID})\n\
         schema_version:           {}\n\
         chain_id:                 {POUI_SETTLEMENT_MAINNET_CHAIN_ID}\n\
         settlement_contract:      {}\n\
         gpu_usd_per_vram_gb_hr:   {:.4} (ref {:.1} tok/s, throughput clamp [{:.2}, {:.2}])\n\
         cpu_usd_per_core_hr:      {:.4}\n\
         npu_usd_per_device_hr:    {:.4}\n\
         ram_usd_per_gb_hr:        {:.4}\n\
         storage_usd_per_gb_day:   {:.4} (BLAKE3 Merkle proofs)\n\
         disk_io_usd_per_tb:       {:.4}\n\
         bandwidth_usd_per_gb:     {:.4} (capped by max_upload_mbps * active_hours * 3600 / 8000)\n\
         oracle_epoch_delta_clamp: +/-{clamp_pct}%\n\
         falsification_ratio:      {:.1} (exact 1:1 discovery/falsification parity)\n\
         poui_fail_closed:         w_PoUI=0 when unverified or idle (active_hours=0 && storage_gb=0)\n\
         ai_micro_units_per_ai:    {MICRO_UNITS_PER_AI} (daily AI -> Auto-Stake -> SI, zero dust loss)",
        sched.schema_version,
        cfg.settlement_contract,
        sched.gpu_usd_per_vram_gb_hr,
        sched.gpu_ref_tok_s,
        GPU_THROUGHPUT_MULT_MIN,
        GPU_THROUGHPUT_MULT_MAX,
        sched.cpu_usd_per_core_hr,
        sched.npu_usd_per_device_hr,
        sched.ram_usd_per_gb_hr,
        sched.storage_usd_per_gb_day,
        sched.disk_io_usd_per_tb,
        sched.bandwidth_usd_per_gb,
        FALSIFICATION_TO_DISCOVERY_RATIO,
    )
}

/// Format the canonical HIP-0310 / ZIP-0095 3-axis opt-in Free Plan Constitution status.
pub fn format_free_plan(cfg: &SiAtHomeCliConfig) -> String {
    let default_mode = RewardMode::default();
    let commit = ResourceCommitConfig::default();
    let overnight = DeclaredWindow::default_overnight(0);
    let oss_list = DEFAULT_OSS_PROJECTS.join(",");
    format!(
        "SI @ Home 3-Axis Opt-In Free Plan Constitution ({PROTOCOL_ID})\n\
         default_reward_mode:      {} (explicit opt-in only, wallet_required={})\n\
         axis_1_higher_limits:     {} (wallet_required={}, anon-<16-hex>, zero mining, local PII/DP)\n\
         axis_2_free_credits:      {} (wallet_required={}, capped idle compute + OSS storage pinning)\n\
         axis_3_mine_ai_si:        {} | {} (wallet_required={}, Hanzo L1 {POUI_SETTLEMENT_MAINNET_CHAIN_ID})\n\
         default_oss_projects:     {oss_list}\n\
         default_resource_caps:    vram<={}%, compute<={}%, cpu<={}, ram<={:.1}GB, storage<={:.1}GB, upload<={:.1}Mbps, hours<={:.1}/day\n\
         pause_on_battery:         {} (only_on_ac={}, pause_on_game={})\n\
         default_overnight_window: 03:00-09:00 local ({}..{}, winddown={}m, follow-the-sun UTC)\n\
         settlement_contract:      {}",
        default_mode.as_str(),
        default_mode.wallet_required(),
        RewardMode::FreePlanHigherLimits.as_str(),
        RewardMode::FreePlanHigherLimits.wallet_required(),
        RewardMode::FreePlanCredits.as_str(),
        RewardMode::FreePlanCredits.wallet_required(),
        RewardMode::MineAiAndAutoStakeSi.as_str(),
        RewardMode::SplitCreditsAndAi.as_str(),
        RewardMode::MineAiAndAutoStakeSi.wallet_required(),
        commit.max_gpu_vram_pct,
        commit.max_gpu_compute_pct,
        commit.max_cpu_cores,
        commit.max_ram_gb,
        commit.max_storage_gb,
        commit.max_upload_mbps,
        commit.max_hours_per_day,
        commit.pause_on_battery,
        cfg.only_on_ac,
        cfg.pause_on_game_process,
        overnight.start_local_min,
        overnight.end_local_min,
        overnight.winddown_mins,
        cfg.settlement_contract,
    )
}

/// Format the HIP-0310 / ZIP-0095 §4.4–4.5 Pure-PQ ML-DSA-65 validator quorum and instant
/// content-addressed rollback circuit breaker thresholds.
pub fn format_quorum_status(cfg: &SiAtHomeCliConfig) -> String {
    format!(
        "SI @ Home PQ Validator Quorum & Rollback Constitution ({QUASAR_EPOCH_CERT_PROTOCOL})\n\
         schema_version:           {QUASAR_EPOCH_CERT_SCHEMA}\n\
         chain_id:                 {POUI_SETTLEMENT_MAINNET_CHAIN_ID}\n\
         evo_epoch_registry:       {}\n\
         signature_alg:            {QUASAR_EPOCH_CERT_SIG_ALG} (NIST FIPS 204 Pure-PQ; classical-only Ed25519/ECDSA/RSA rejected)\n\
         quorum_threshold:         k = floor(2n/3) + 1 (n=4 -> k={}, n=7 -> k={}, n=10 -> k={})\n\
         halt_threshold:           h = floor(n/3) + 1 (n=4 -> h={}, n=7 -> h={}, n=10 -> h={})\n\
         required_gates:           {REQUIRED_GATE_COUNT}/{REQUIRED_GATE_COUNT} hanzo-gate invariants (gate4_static_findings=0, gate12_provenance=true)\n\
         subspace_invariants:      expert_tensors_touched=0, nan_inf_count=0, max_ortho_leak<{MAX_ORTHO_LEAK:e}\n\
         blind_holdout_gate:       paired_mean_gain>0, p<{MAX_HOLDOUT_P_VALUE:.2}, permutations>={MIN_HOLDOUT_PERMUTATIONS}, pareto_non_regressing=true\n\
         rollback_circuit_breaker: atomic E_active <- E_prev (content-addressed, zero base-weight reload)\n\
         rollback_triggers:        mugen_fault_receipt | halt_sigs>=floor(n/3)+1 | crash_rate>{MAX_CANARY_CRASH_RATE:.3} (0.5%) | gate4/gate5_failure | shadow_regression>{MAX_SHADOW_REGRESSION_SIGMA:.1}sigma",
        cfg.evo_registry,
        quorum_threshold(4),
        quorum_threshold(7),
        quorum_threshold(10),
        halt_threshold(4),
        halt_threshold(7),
        halt_threshold(10),
    )
}

/// Resolve the Windows Named Pipe path for pure binary ZAP v2 frames.
///
/// Honors `HANZO_ZAP_PIPE` when set to a non-empty valid `\\.\pipe\<name>` path without
/// whitespace, control characters, or path traversal (`..`); fails closed to
/// [`WINDOWS_ZAP_PIPE_NAME`] otherwise.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn resolve_windows_zap_pipe_name() -> String {
    let raw = std::env::var("HANZO_ZAP_PIPE").ok();
    resolve_windows_zap_pipe_name_from(raw.as_deref())
}

#[cfg_attr(not(windows), allow(dead_code))]
fn resolve_windows_zap_pipe_name_from(raw: Option<&str>) -> String {
    let Some(candidate) = raw.map(str::trim) else {
        return WINDOWS_ZAP_PIPE_NAME.to_string();
    };
    let Some(suffix) = candidate.strip_prefix(WINDOWS_ZAP_PIPE_PREFIX) else {
        return WINDOWS_ZAP_PIPE_NAME.to_string();
    };
    if suffix.is_empty()
        || suffix.contains("..")
        || candidate
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return WINDOWS_ZAP_PIPE_NAME.to_string();
    }
    candidate.to_string()
}

/// Pure classifier returning `true` when any process name matches an active Steam,
/// Gamescope, Proton, Wine, DXVK, or VKD3D game runtime.
///
/// Intentionally excludes idle desktop clients (`steamwebhelper`, `gamemoded`) and
/// unrelated apps (`twine`, `protonvpn*`, `protonmail*`, `proton-bridge`).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn detect_game_process_from_names(names: &[&str]) -> bool {
    names.iter().any(|raw| is_game_process_name(raw))
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn is_game_process_name(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let base = trimmed
        .rsplit(|c| c == '/' || c == '\\')
        .next()
        .unwrap_or(trimmed);
    let lower = base.to_ascii_lowercase();
    let name = lower.strip_suffix(".exe").unwrap_or(&lower);
    if name.is_empty() {
        return false;
    }

    // Explicitly exclude non-game daemons/apps whose names share a prefix with Proton.
    if name.starts_with("protonvpn")
        || name.starts_with("protonmail")
        || name == "proton-bridge"
        || name == "proton_bridge"
    {
        return false;
    }

    // Gamescope compositor/reaper.
    if name == "gamescope" || name.starts_with("gamescope-") || name == "gamescopereaper" {
        return true;
    }

    // Steam active game launch wrappers & Linux runtime containers (not idle steamwebhelper).
    if name == "reaper"
        || name == "pv-bwrap"
        || name == "steamgamescope"
        || name == "fossilize_replay"
        || name.starts_with("steam_app")
        || name.starts_with("steam-app")
        || name.starts_with("steam-launch")
        || name.starts_with("steam-runtime")
        || name.starts_with("steamplay")
        || name.starts_with("pressure-vessel")
        || name == "umu-run"
        || name == "umu-launcher"
    {
        return true;
    }

    // Proton game compatibility layer.
    if name == "proton"
        || name.starts_with("proton-")
        || name.starts_with("proton_")
        || name.starts_with("proton ")
    {
        return true;
    }

    // Wine runtime processes (avoid false positives like Python's `twine`).
    if name == "wine"
        || name == "wineserver"
        || name.starts_with("wine64")
        || name.starts_with("wine-preloader")
        || name.starts_with("winedevice")
    {
        return true;
    }

    // DXVK / VKD3D translation layers.
    if name.contains("dxvk") || name.contains("vkd3d") {
        return true;
    }

    false
}

/// Poll host process names for an active game runtime without spawning heavy shells.
///
/// On Linux reads `/proc/<pid>/comm` directly; safe no-op (`false`) on other platforms.
pub fn detect_game_process_running() -> bool {
    #[cfg(target_os = "linux")]
    {
        let Ok(entries) = std::fs::read_dir("/proc") else {
            return false;
        };
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let Some(pid_str) = file_name.to_str() else {
                continue;
            };
            if pid_str.is_empty() || !pid_str.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            if let Ok(comm) = std::fs::read_to_string(entry.path().join("comm")) {
                if detect_game_process_from_names(&[comm.trim()]) {
                    return true;
                }
            }
        }
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Detect whether the host is connected to external AC mains power.
///
/// On Linux reads `/sys/class/power_supply/*/online` (ignoring battery entries) and defaults
/// to `true` when no power-supply entries exist (desktops/BC-250). Defaults to `true` on
/// non-Linux platforms.
pub fn detect_on_ac_power() -> bool {
    #[cfg(target_os = "linux")]
    {
        detect_on_ac_power_from_dir(Path::new("/sys/class/power_supply"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        true
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn detect_on_ac_power_from_dir(power_supply_dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(power_supply_dir) else {
        return true;
    };
    let mut saw_ac_supply = false;
    for entry in entries.flatten() {
        let path = entry.path();
        let supply_type = std::fs::read_to_string(path.join("type"))
            .ok()
            .map(|s| s.trim().to_ascii_lowercase());
        if matches!(supply_type.as_deref(), Some("battery")) {
            continue;
        }
        let Ok(online_raw) = std::fs::read_to_string(path.join("online")) else {
            continue;
        };
        match online_raw.trim() {
            "1" => return true,
            "0" => saw_ac_supply = true,
            _ => {}
        }
    }
    !saw_ac_supply
}

/// Supervises an external `hanzo-engine` child process in lockstep with `IdleGpuGuard`.
///
/// Spawns `<engine_bin> --bind <local_api_bind>` (with `kill_on_drop(true)`) whenever
/// `can_mine == true`, and evicts the child in `< 1s` (`SIGTERM` on Unix + bounded `800ms`
/// grace period -> forced `kill().await`) whenever `can_mine == false` or on shutdown.
pub struct EngineSupervisor {
    engine_bin: Option<PathBuf>,
    args: Vec<String>,
    evict_graceful_timeout: Duration,
    child: Option<tokio::process::Child>,
    last_eviction_ms: Option<u64>,
}

impl EngineSupervisor {
    /// Create a supervisor targeting `<engine_bin> --bind <local_api_bind>`.
    pub fn new(engine_bin: Option<PathBuf>, local_api_bind: String) -> Self {
        Self::with_args(engine_bin, vec!["--bind".to_string(), local_api_bind])
    }

    /// Create a supervisor with explicit child arguments.
    pub fn with_args(engine_bin: Option<PathBuf>, args: Vec<String>) -> Self {
        Self {
            engine_bin,
            args,
            evict_graceful_timeout: Duration::from_millis(ENGINE_EVICT_GRACEFUL_TIMEOUT_MS),
            child: None,
            last_eviction_ms: None,
        }
    }

    /// Returns `true` if a supervised child process is currently alive.
    #[allow(dead_code)]
    pub fn is_running(&mut self) -> bool {
        self.reap_exited();
        self.child.is_some()
    }

    /// OS PID of the currently running child process, if any.
    #[allow(dead_code)]
    pub fn child_pid(&self) -> Option<u32> {
        self.child.as_ref().and_then(tokio::process::Child::id)
    }

    /// Duration in milliseconds of the most recent VRAM eviction, if one occurred.
    #[allow(dead_code)]
    pub fn last_eviction_ms(&self) -> Option<u64> {
        self.last_eviction_ms
    }

    /// Take and clear the most recent measured eviction duration in milliseconds.
    pub fn take_last_eviction_ms(&mut self) -> Option<u64> {
        self.last_eviction_ms.take()
    }

    fn reap_exited(&mut self) {
        if let Some(child) = self.child.as_mut() {
            match child.try_wait() {
                Ok(Some(_)) | Err(_) => {
                    self.child = None;
                }
                Ok(None) => {}
            }
        }
    }

    /// Synchronize child process liveness with `IdleGpuGuard`'s `can_mine` decision.
    ///
    /// - `can_mine == false`: if a child is running, sends `SIGTERM` on Unix (`start_kill()`
    ///   elsewhere), waits up to `800ms`, then force-kills (`SIGKILL`) so VRAM is evicted `<1s`.
    /// - `can_mine == true`: if no child is running and `engine_bin` is configured and exists,
    ///   spawns it with `kill_on_drop(true)`.
    pub async fn sync_with_guard(&mut self, can_mine: bool) -> io::Result<()> {
        self.reap_exited();

        if !can_mine {
            if let Some(mut child) = self.child.take() {
                let started = tokio::time::Instant::now();
                #[cfg(unix)]
                {
                    if let Some(pid) = child.id() {
                        if let Ok(pid_t) = libc::pid_t::try_from(pid) {
                            if pid_t > 0 {
                                // SAFETY: `pid_t > 0` sends `SIGTERM` only to our spawned child.
                                unsafe {
                                    libc::kill(pid_t, libc::SIGTERM);
                                }
                            }
                        }
                    }
                }
                #[cfg(not(unix))]
                {
                    let _ = child.start_kill();
                }

                match tokio::time::timeout(self.evict_graceful_timeout, child.wait()).await {
                    Ok(Ok(_)) => {}
                    Ok(Err(_)) | Err(_) => {
                        let _ = child.kill().await;
                    }
                }
                let elapsed_ms =
                    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                self.last_eviction_ms = Some(elapsed_ms);
            }
            return Ok(());
        }

        if self.child.is_some() {
            return Ok(());
        }
        let Some(bin) = self.engine_bin.as_ref() else {
            return Ok(());
        };
        if !bin.is_file() {
            return Ok(());
        }

        let mut cmd = tokio::process::Command::new(bin);
        cmd.args(&self.args)
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true);
        let child = cmd.spawn()?;
        self.child = Some(child);
        Ok(())
    }

    /// Cleanly terminate and reap any running child process on daemon shutdown.
    pub async fn shutdown(&mut self) {
        let _ = self.sync_with_guard(false).await;
    }
}

fn should_run_guard_ticker(cfg: &SiAtHomeCliConfig) -> bool {
    cfg.pause_on_game_process || cfg.only_on_ac || cfg.engine_bin.is_some()
}

#[cfg(any(unix, windows))]
async fn run_guard_ticker(
    cfg: SiAtHomeCliConfig,
    svc: Arc<SiAtHomeService>,
    mut shutdown: oneshot::Receiver<()>,
) {
    let mut supervisor = EngineSupervisor::new(cfg.engine_bin.clone(), cfg.local_api_bind.clone());
    let started = tokio::time::Instant::now();
    let mut interval = tokio::time::interval(Duration::from_millis(GUARD_TICK_INTERVAL_MS));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                break;
            }
            _ = interval.tick() => {
                step_guard_and_supervisor(&cfg, &svc, &mut supervisor, &started).await;
            }
        }
    }

    supervisor.shutdown().await;
}

#[cfg(any(unix, windows))]
async fn step_guard_and_supervisor(
    cfg: &SiAtHomeCliConfig,
    svc: &SiAtHomeService,
    supervisor: &mut EngineSupervisor,
    started: &tokio::time::Instant,
) {
    let game_foreground = cfg.pause_on_game_process && detect_game_process_running();
    let ac_power_connected = detect_on_ac_power();
    let now_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    let res = svc.step_guard_direct(DirectGuardStepInput {
        game_foreground,
        ac_power_connected,
        gpu_temp_c: 0,
        now_ms,
        preemption_elapsed_ms: None,
    });

    if let Err(e) = supervisor.sync_with_guard(res.can_mine).await {
        crate::proc::rate_limited_eprintln(
            "si_at_home.engine.supervisor",
            &format!("hanzod si-at-home engine supervisor error: {e}"),
        );
    }

    if res.action == GuardAction::EvictImmediately {
        let elapsed_ms = supervisor.take_last_eviction_ms().unwrap_or(0);
        let done_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let _ = svc.step_guard_direct(DirectGuardStepInput {
            game_foreground,
            ac_power_connected,
            gpu_temp_c: 0,
            now_ms: done_ms,
            preemption_elapsed_ms: Some(elapsed_ms),
        });
    }
}

#[cfg(unix)]
async fn run_daemon(cfg: SiAtHomeCliConfig) -> Result<(), String> {
    let (svc, node_id) = init_service(&cfg)?;
    let listener = bind_zap_socket(&cfg.zap_socket)
        .await
        .map_err(|e| format!("failed to bind ZAP socket {}: {e}", cfg.zap_socket.display()))?;

    let snap = svc.status_snapshot();
    eprintln!(
        "hanzod si-at-home: ready node_id={node_id} hardware={:?} tier={:?} chain={} contract={} wallet={} zap_socket={}",
        snap.profile.hardware_class,
        snap.profile.model_tier,
        POUI_SETTLEMENT_MAINNET_CHAIN_ID,
        cfg.settlement_contract,
        snap.bound_wallet.as_deref().unwrap_or("unbound"),
        cfg.zap_socket.display(),
    );

    let (guard_shutdown_tx, guard_task) = if should_run_guard_ticker(&cfg) {
        let (tx, rx) = oneshot::channel::<()>();
        let guard_cfg = cfg.clone();
        let guard_svc = svc.clone();
        let handle = tokio::spawn(async move {
            run_guard_ticker(guard_cfg, guard_svc, rx).await;
        });
        (Some(tx), Some(handle))
    } else {
        (None, None)
    };

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let serve_socket = cfg.zap_socket.clone();
    let server = tokio::spawn(async move {
        serve_zap_socket(listener, serve_socket, svc, shutdown_rx).await;
    });

    let mut term = signal(SignalKind::terminate())
        .map_err(|e| format!("failed to install SIGTERM handler: {e}"))?;
    let mut int = signal(SignalKind::interrupt())
        .map_err(|e| format!("failed to install SIGINT handler: {e}"))?;
    tokio::select! {
        _ = term.recv() => {}
        _ = int.recv() => {}
    }

    let _ = shutdown_tx.send(());
    if let Some(tx) = guard_shutdown_tx {
        let _ = tx.send(());
    }
    let _ = server.await;
    if let Some(handle) = guard_task {
        let _ = handle.await;
    }
    let _ = std::fs::remove_file(&cfg.zap_socket);
    Ok(())
}

#[cfg(windows)]
async fn run_daemon(cfg: SiAtHomeCliConfig) -> Result<(), String> {
    let (svc, node_id) = init_service(&cfg)?;
    let pipe_name = resolve_windows_zap_pipe_name();
    let initial_pipe = ServerOptions::new()
        .first_pipe_instance(true)
        .reject_remote_clients(true)
        .create(&pipe_name)
        .map_err(|e| format!("failed to bind ZAP named pipe {pipe_name}: {e}"))?;

    let snap = svc.status_snapshot();
    eprintln!(
        "hanzod si-at-home: ready node_id={node_id} hardware={:?} tier={:?} chain={} contract={} wallet={} zap_pipe={pipe_name}",
        snap.profile.hardware_class,
        snap.profile.model_tier,
        POUI_SETTLEMENT_MAINNET_CHAIN_ID,
        cfg.settlement_contract,
        snap.bound_wallet.as_deref().unwrap_or("unbound"),
    );

    let (guard_shutdown_tx, guard_task) = if should_run_guard_ticker(&cfg) {
        let (tx, rx) = oneshot::channel::<()>();
        let guard_cfg = cfg.clone();
        let guard_svc = svc.clone();
        let handle = tokio::spawn(async move {
            run_guard_ticker(guard_cfg, guard_svc, rx).await;
        });
        (Some(tx), Some(handle))
    } else {
        (None, None)
    };

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        serve_zap_named_pipe(initial_pipe, pipe_name, svc, shutdown_rx).await;
    });

    tokio::signal::ctrl_c()
        .await
        .map_err(|e| format!("failed to await Ctrl-C signal: {e}"))?;

    let _ = shutdown_tx.send(());
    if let Some(tx) = guard_shutdown_tx {
        let _ = tx.send(());
    }
    let _ = server.await;
    if let Some(handle) = guard_task {
        let _ = handle.await;
    }
    Ok(())
}

#[cfg(all(not(unix), not(windows)))]
async fn run_daemon(cfg: SiAtHomeCliConfig) -> Result<(), String> {
    let (_svc, _node_id) = init_service(&cfg)?;
    Err(
        "hanzod si-at-home pure binary ZAP daemon requires a Unix socket or Windows named pipe platform"
            .into(),
    )
}

/// Serve pure binary ZAP v2 frames (`0x50..=0x5B`, 4-byte BE length prefix) over a Windows
/// Named Pipe until `shutdown` fires. Zero JSON or HTTP is accepted on this wire.
#[cfg(windows)]
pub async fn serve_zap_named_pipe(
    mut server: NamedPipeServer,
    pipe_name: String,
    svc: Arc<SiAtHomeService>,
    mut shutdown: oneshot::Receiver<()>,
) {
    loop {
        tokio::select! {
            _ = &mut shutdown => {
                break;
            }
            res = server.connect() => {
                if let Err(e) = res {
                    crate::proc::rate_limited_eprintln(
                        "si_at_home.zap.accept",
                        &format!("hanzod si-at-home zap pipe accept error: {e}"),
                    );
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
                let connected = server;
                let svc_conn = svc.clone();
                tokio::spawn(async move {
                    let _ = handle_zap_connection(connected, svc_conn).await;
                });
                server = match ServerOptions::new()
                    .reject_remote_clients(true)
                    .create(&pipe_name)
                {
                    Ok(next) => next,
                    Err(e) => {
                        crate::proc::rate_limited_eprintln(
                            "si_at_home.zap.accept",
                            &format!("hanzod si-at-home zap pipe recreate error: {e}"),
                        );
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        match ServerOptions::new()
                            .reject_remote_clients(true)
                            .create(&pipe_name)
                        {
                            Ok(next) => next,
                            Err(_) => break,
                        }
                    }
                };
            }
        }
    }
}

/// Bind the pure-binary ZAP Unix domain socket with mode `0600` (no permissive race window),
/// refusing if another live daemon already answers on the socket.
#[cfg(unix)]
pub async fn bind_zap_socket(path: &Path) -> io::Result<UnixListener> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    if UnixStream::connect(path).await.is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            format!("another hanzod si-at-home is already serving {}", path.display()),
        ));
    }
    let _ = std::fs::remove_file(path);

    let listener = {
        let _guard = UMASK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: `umask` is serialized by `UMASK_LOCK` and restored immediately after `bind`.
        let old = unsafe { libc::umask(0o077) };
        let res = UnixListener::bind(path);
        unsafe { libc::umask(old) };
        res?
    };
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Serve pure binary ZAP v2 frames (`0x50..=0x5B`, 4-byte BE length prefix) on `listener`
/// until `shutdown` fires, then remove `socket_path`. Zero JSON or HTTP is accepted on this wire.
#[cfg(unix)]
pub async fn serve_zap_socket(
    listener: UnixListener,
    socket_path: PathBuf,
    svc: Arc<SiAtHomeService>,
    mut shutdown: oneshot::Receiver<()>,
) {
    // SAFETY: `geteuid` has no preconditions.
    let me = unsafe { libc::geteuid() };
    loop {
        tokio::select! {
            _ = &mut shutdown => {
                break;
            }
            accepted = listener.accept() => {
                let (conn, _) = match accepted {
                    Ok(v) => v,
                    Err(e) => {
                        crate::proc::rate_limited_eprintln(
                            "si_at_home.zap.accept",
                            &format!("hanzod si-at-home zap accept error: {e}"),
                        );
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        continue;
                    }
                };
                if conn.peer_cred().map(|c| c.uid() != me).unwrap_or(true) {
                    continue;
                }
                let svc = svc.clone();
                tokio::spawn(async move {
                    let _ = handle_zap_connection(conn, svc).await;
                });
            }
        }
    }
    drop(listener);
    let _ = std::fs::remove_file(socket_path);
}

#[cfg(any(unix, windows))]
async fn handle_zap_connection<S>(mut conn: S, svc: Arc<SiAtHomeService>) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    while let Some(raw_frame) = si_at_home_zap::read_stream_frame(&mut conn).await? {
        let Some(resp_frame) = si_at_home_zap::dispatch(Some(svc.as_ref()), &raw_frame) else {
            // Pure binary SI @ Home ZAP socket only serves opcodes 0x50..=0x5D (fail-closed).
            return Ok(());
        };
        si_at_home_zap::write_stream_frame(&mut conn, &resp_frame).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::si_at_home_zap::{
        decode_frame, read_stream_frame, write_stream_frame, SiStatusRequest, SiStatusResponse,
        STATUS_OK, ZAP_OP_SI_STATUS_RESP,
    };

    const VALID_EVM_WALLET: &str = "0x1111111111111111111111111111111111111111";

    fn argv(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn parses_exact_nixos_unit_argv_and_overrides_config_json() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("si-at-home.json");
        let wallet_path = tmp.path().join("wallet-address");
        let data_dir = tmp.path().join("data");

        std::fs::write(
            &cfg_path,
            serde_json::json!({
                "profile": "auto",
                "mainnetUrl": "https://fallback.hanzo.ai",
                "workClasses": ["inference"],
                "modelTier": "zen7-nano",
                "localApiBind": "127.0.0.1:36901",
                "onlyWhenOnAC": false,
                "pauseOnGameProcess": false,
                "dataDir": "/var/lib/hanzo-from-json",
                "powerLimitWatts": 140
            })
            .to_string(),
        )
        .unwrap();
        std::fs::write(&wallet_path, format!("{VALID_EVM_WALLET}\n")).unwrap();

        let args = argv(&[
            "--config",
            cfg_path.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--profile",
            "bc250",
            "--model-tier",
            "zen7-mini",
            "--local-api-bind",
            "127.0.0.1:36900",
            "--mainnet-url",
            "https://api.hanzo.ai",
            "--engine-bin",
            "/var/lib/hanzo/bin/hanzo-engine",
            "--work-classes",
            "inference,rlvr-rollout,blind-eval",
            "--only-on-ac",
            "--pause-on-game-process",
            "--wallet-address-file",
            wallet_path.to_str().unwrap(),
        ]);

        let parsed = parse_args(&args).expect("exact NixOS argv must parse cleanly");
        assert_eq!(parsed.mode, SiAtHomeMode::Daemon);
        assert_eq!(parsed.config_path.as_deref(), Some(cfg_path.as_path()));
        assert_eq!(parsed.data_dir, data_dir);
        assert_eq!(parsed.profile, ProfileHint::Bc250);
        assert_eq!(parsed.model_tier, ModelTierHint::Zen7Mini);
        assert_eq!(parsed.local_api_bind, "127.0.0.1:36900");
        assert_eq!(parsed.mainnet_url, "https://api.hanzo.ai");
        assert_eq!(
            parsed.engine_bin,
            Some(PathBuf::from("/var/lib/hanzo/bin/hanzo-engine"))
        );
        assert_eq!(
            parsed.work_classes,
            vec![
                WorkClass::OpenInference,
                WorkClass::RlvrRolloutVerify,
                WorkClass::BlindEval,
            ]
        );
        assert!(parsed.only_on_ac);
        assert!(parsed.pause_on_game_process);
        assert_eq!(parsed.wallet_address_file.as_deref(), Some(wallet_path.as_path()));
        assert_eq!(parsed.settlement_contract, POUI_SETTLEMENT_MAINNET_ADDRESS);
        assert_eq!(parsed.zap_socket, data_dir.join("hanzod.zap.sock"));
        assert_eq!(parsed.power_limit_watts, Some(140));

        // Also verify nullspace-delta + --status + --print-qr + --settlement-contract + --zap-socket
        let custom_sock = tmp.path().join("custom.zap.sock");
        let status_args = argv(&[
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--profile",
            "rog-ally-x",
            "--model-tier",
            "zen7-35b-a3b",
            "--work-classes",
            "inference,rlvr-rollout,blind-eval,nullspace-delta",
            "--settlement-contract",
            POUI_SETTLEMENT_MAINNET_ADDRESS,
            "--zap-socket",
            custom_sock.to_str().unwrap(),
            "--status",
        ]);
        let st_cfg = parse_args(&status_args).unwrap();
        assert_eq!(st_cfg.mode, SiAtHomeMode::Status);
        assert_eq!(st_cfg.profile, ProfileHint::RogAllyX);
        assert_eq!(st_cfg.model_tier, ModelTierHint::Zen7_35bA3b);
        assert_eq!(st_cfg.work_classes, WorkClass::default_open_classes());
        assert_eq!(st_cfg.zap_socket, custom_sock);

        let qr_cfg = parse_args(&argv(&["--print-qr", "--profile=gaming-pc"])).unwrap();
        assert_eq!(qr_cfg.mode, SiAtHomeMode::PrintQr);
        assert_eq!(qr_cfg.profile, ProfileHint::GamingPc);
    }

    #[test]
    fn unknown_flag_and_invalid_values_fail_closed() {
        let err = parse_args(&argv(&["--bogus-flag"])).unwrap_err();
        assert!(err.contains("unknown flag"), "unexpected err: {err}");

        let err = parse_args(&argv(&["positional-junk"])).unwrap_err();
        assert!(err.contains("unknown flag"), "unexpected err: {err}");

        assert!(parse_args(&argv(&["--profile", "ps3"])).is_err());
        assert!(parse_args(&argv(&["--model-tier", "gpt4"])).is_err());
        assert!(parse_args(&argv(&["--work-classes", "inference,invalid"])).is_err());
        assert!(parse_args(&argv(&["--local-api-bind", "not-an-addr"])).is_err());
        assert!(parse_args(&argv(&["--mainnet-url", "ftp://bad.example"])).is_err());
        assert!(parse_args(&argv(&[
            "--settlement-contract",
            "0x0000000000000000000000000000000000000000"
        ]))
        .is_err());
        assert!(parse_args(&argv(&[
            "--evo-registry",
            "0x0000000000000000000000000000000000000000"
        ]))
        .is_err());
        assert!(parse_args(&argv(&["--evo-registry", "not-an-address"])).is_err());
        assert!(parse_args(&argv(&[
            "--bind-calldata",
            "0x0000000000000000000000000000000000000000"
        ]))
        .is_err());
        assert!(parse_args(&argv(&["--bind-calldata", "bad"])).is_err());
        assert!(parse_args(&argv(&["--status", "--print-qr"])).is_err());
        assert!(parse_args(&argv(&["--status", "--evo-status"])).is_err());
        assert!(parse_args(&argv(&["--evo-status", "--print-qr"])).is_err());
        assert!(parse_args(&argv(&["--chain-status", "--evo-status"])).is_err());
        assert!(parse_args(&argv(&["--market-rates", "--free-plan"])).is_err());
        assert!(parse_args(&argv(&["--status", "--market-rates"])).is_err());
        assert!(parse_args(&argv(&["--status", "--free-plan"])).is_err());
        assert!(parse_args(&argv(&["--status", "--quorum-status"])).is_err());
        assert!(parse_args(&argv(&["--quorum-status", "--free-plan"])).is_err());
        assert!(parse_args(&argv(&["--status", "--bind-calldata", VALID_EVM_WALLET])).is_err());
        assert!(parse_args(&argv(&["--data-dir"])).is_err());
    }

    #[test]
    fn evo_status_flag_parses_and_formats_subspace_and_settlement_contract() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        let cfg = parse_args(&argv(&[
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--evo-status",
        ]))
        .expect("--evo-status must parse cleanly");
        assert_eq!(cfg.mode, SiAtHomeMode::EvoStatus);
        assert_eq!(cfg.settlement_contract, POUI_SETTLEMENT_MAINNET_ADDRESS);
        assert_eq!(cfg.evo_registry, EVO_EPOCH_REGISTRY_MAINNET);

        let (svc, node_id) = init_service(&cfg).unwrap();
        let out = format_evo_status(&cfg, &svc, &node_id);
        assert!(out.contains(EVO_SUBSPACE_HIERARCHY));
        assert!(out.contains("subspace_tensors:     57"));
        assert!(out.contains("expert_diffs_allowed: 0"));
        assert!(out.contains("max_ortho_leak_ppm:   10"));
        assert!(out.contains("0x5C (OP_EVO_COMMIT_REQ) -> 0x5D (OP_EVO_COMMIT_RESP)"));
        assert!(out.contains(POUI_SETTLEMENT_MAINNET_ADDRESS));
        assert!(out.contains(EVO_EPOCH_REGISTRY_MAINNET));
    }

    #[test]
    fn bind_calldata_and_chain_status_flags_emit_verified_abi_calldata_and_pins() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        let custom_registry = "0x2222222222222222222222222222222222222222";
        let wallet = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";

        let bind_cfg = parse_args(&argv(&[
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--evo-registry",
            custom_registry,
            "--bind-calldata",
            wallet,
        ]))
        .expect("--bind-calldata must parse cleanly");
        assert_eq!(bind_cfg.mode, SiAtHomeMode::BindCalldata);
        assert_eq!(bind_cfg.evo_registry, custom_registry);
        assert_eq!(bind_cfg.bind_calldata_wallet.as_deref(), Some(wallet));

        let bind_out = format_bind_calldata(&bind_cfg, "bc250-home-01", wallet).unwrap();
        assert!(bind_out.contains(&format!("target:              {POUI_SETTLEMENT_MAINNET_ADDRESS}")));
        assert!(bind_out.contains("selector:            0x6a9620c4"));
        assert!(bind_out.contains("node_id:             bc250-home-01"));
        assert!(bind_out.contains(
            "calldata:            0x6a9620c4000000000000000000000000000000000000000000000000000000000000004000000000000000000000000070997970c51812dc3a010c7d01b50e0d17dc79c8000000000000000000000000000000000000000000000000000000000000000d62633235302d686f6d652d303100000000000000000000000000000000000000"
        ));

        let chain_cfg = parse_args(&argv(&[
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--chain-status",
        ]))
        .expect("--chain-status must parse cleanly");
        assert_eq!(chain_cfg.mode, SiAtHomeMode::ChainStatus);
        assert_eq!(chain_cfg.evo_registry, EVO_EPOCH_REGISTRY_MAINNET);
        let chain_out = format_chain_status(&chain_cfg, "bc250-home-01");
        assert!(chain_out.contains(POUI_SETTLEMENT_MAINNET_ADDRESS));
        assert!(chain_out.contains(EVO_EPOCH_REGISTRY_MAINNET));
        assert!(chain_out.contains(SAFE_SINGLETON_FACTORY));
        assert!(chain_out.contains("0xf0ebc5f1"));
        assert!(chain_out.contains("0x6a9620c4"));
        assert!(chain_out.contains("0x3b9f9b4b"));
        assert!(chain_out.contains("0x049faa74"));
    }

    #[test]
    fn market_rates_and_free_plan_flags_parse_and_format_hip0310_constitution() {
        let rates_cfg = parse_args(&argv(&["--market-rates"]))
            .expect("--market-rates must parse cleanly");
        assert_eq!(rates_cfg.mode, SiAtHomeMode::MarketRates);
        let rates_out = format_market_rates(&rates_cfg);
        assert!(rates_out.contains("hanzo-open-ai-market-rates/v1"));
        assert!(rates_out.contains("0.0250"));
        assert!(rates_out.contains("0.0120"));
        assert!(rates_out.contains("0.0800"));
        assert!(rates_out.contains("0.0025"));
        assert!(rates_out.contains("0.0008"));
        assert!(rates_out.contains("0.0500"));
        assert!(rates_out.contains("0.0150"));
        assert!(rates_out.contains("+/-15%"));
        assert!(rates_out.contains("1:1 discovery/falsification parity"));

        let free_cfg = parse_args(&argv(&["--free-plan"]))
            .expect("--free-plan must parse cleanly");
        assert_eq!(free_cfg.mode, SiAtHomeMode::FreePlan);
        let free_out = format_free_plan(&free_cfg);
        assert!(free_out.contains("default_reward_mode:      off"));
        assert!(free_out.contains("free_plan_higher_limits (wallet_required=false"));
        assert!(free_out.contains("free_plan_credits (wallet_required=false"));
        assert!(free_out.contains("mine_ai_and_auto_stake_si | split_credits_and_ai (wallet_required=true"));
        assert!(free_out.contains("zenlm,zoo-labs,hanzo-oss"));
        assert!(free_out.contains("03:00-09:00 local (180..540, winddown=15m"));

        let quorum_cfg = parse_args(&argv(&["--quorum-status"]))
            .expect("--quorum-status must parse cleanly");
        assert_eq!(quorum_cfg.mode, SiAtHomeMode::QuorumStatus);
        let quorum_out = format_quorum_status(&quorum_cfg);
        assert!(quorum_out.contains("hanzo-open-si-epoch-cert/v1"));
        assert!(quorum_out.contains("ML-DSA-65"));
        assert!(quorum_out.contains("floor(2n/3) + 1"));
        assert!(quorum_out.contains("n=4 -> k=3, n=7 -> k=5, n=10 -> k=7"));
        assert!(quorum_out.contains("floor(n/3) + 1"));
        assert!(quorum_out.contains("12/12"));
        assert!(quorum_out.contains("0.005 (0.5%)"));
        assert!(quorum_out.contains("2.0sigma"));
        assert!(quorum_out.contains("zero base-weight reload"));
    }

    #[test]
    fn wallet_address_file_autobinds_and_rejects_missing_or_invalid_fail_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        let wallet_path = tmp.path().join("wallet-address");
        std::fs::write(&wallet_path, format!("  {VALID_EVM_WALLET} \n")).unwrap();

        let cfg = parse_args(&argv(&[
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--profile",
            "bc250",
            "--wallet-address-file",
            wallet_path.to_str().unwrap(),
            "--status",
        ]))
        .unwrap();

        let (svc, node_id) = init_service(&cfg).expect("valid wallet file must auto-bind");
        let snap = svc.status_snapshot();
        assert_eq!(snap.bound_wallet.as_deref(), Some(VALID_EVM_WALLET));
        assert_eq!(snap.node_id.as_deref(), Some(node_id.as_str()));
        assert_eq!(snap.chain_id, POUI_SETTLEMENT_MAINNET_CHAIN_ID);

        let status_text = format_status(&cfg, &svc, &node_id);
        assert!(status_text.contains(POUI_SETTLEMENT_MAINNET_ADDRESS));
        assert!(status_text.contains(VALID_EVM_WALLET));
        assert!(status_text.contains("hanzo://si-at-home/bind?"));

        // Missing file -> fail closed.
        let missing_cfg = parse_args(&argv(&[
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--wallet-address-file",
            tmp.path().join("does-not-exist").to_str().unwrap(),
        ]))
        .unwrap();
        assert!(init_service(&missing_cfg).is_err());

        // Secret / private key accidentally placed in file -> fail closed AND never echoed in error.
        let secret_sentinel = "sk-live-super-secret-private-key-do-not-log";
        let bad_wallet_path = tmp.path().join("bad-wallet");
        std::fs::write(&bad_wallet_path, secret_sentinel).unwrap();
        let bad_cfg = parse_args(&argv(&[
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--wallet-address-file",
            bad_wallet_path.to_str().unwrap(),
        ]))
        .unwrap();
        let err = match init_service(&bad_cfg) {
            Ok(_) => panic!("secret material in wallet file must be rejected"),
            Err(e) => e,
        };
        assert!(
            !err.contains(secret_sentinel),
            "error message must never echo secret material: {err}"
        );

        // 32-byte hex private key -> rejected fail-closed and never echoed.
        let priv_hex = "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
        std::fs::write(&bad_wallet_path, priv_hex).unwrap();
        let err = read_wallet_address_file(&bad_wallet_path).unwrap_err();
        assert!(!err.contains(priv_hex));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn end_to_end_pure_binary_zap_socket_status_exchange_and_clean_shutdown() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("state");
        let sock_path = tmp.path().join("si-at-home.zap.sock");
        let wallet_path = tmp.path().join("wallet-address");
        std::fs::write(&wallet_path, format!("{VALID_EVM_WALLET}\n")).unwrap();

        let cfg = parse_args(&argv(&[
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--profile",
            "bc250",
            "--model-tier",
            "zen7-mini",
            "--mainnet-url",
            "https://api.hanzo.ai",
            "--wallet-address-file",
            wallet_path.to_str().unwrap(),
            "--zap-socket",
            sock_path.to_str().unwrap(),
        ]))
        .unwrap();

        let (svc, node_id) = init_service(&cfg).unwrap();
        let listener = bind_zap_socket(&sock_path).await.unwrap();

        // Socket must be created with strict 0600 permissions.
        let mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let server_sock = sock_path.clone();
        let server = tokio::spawn(async move {
            serve_zap_socket(listener, server_sock, svc, shutdown_rx).await;
        });

        // Connect over Unix socket and send pure binary 0x50 SiStatusRequest -> expect 0x51 SiStatusResponse.
        let mut client = UnixStream::connect(&sock_path).await.unwrap();
        let req_frame = SiStatusRequest.to_frame();
        write_stream_frame(&mut client, &req_frame).await.unwrap();

        let resp_raw = read_stream_frame(&mut client)
            .await
            .unwrap()
            .expect("must receive binary ZAP 0x51 response frame");
        let (op, payload) = decode_frame(&resp_raw).expect("valid ZAP v2 frame");
        assert_eq!(op, ZAP_OP_SI_STATUS_RESP);

        let status = SiStatusResponse::decode(payload).expect("valid SiStatusResponse payload");
        assert_eq!(status.status, STATUS_OK);
        assert_eq!(status.chain_id, POUI_SETTLEMENT_MAINNET_CHAIN_ID as u32);
        assert_eq!(
            status.hw_class,
            si_at_home_zap::hardware_class_to_wire(HardwareClass::Bc250Ps5Apu)
        );
        assert_eq!(
            status.model_tier,
            si_at_home_zap::model_tier_to_wire(ModelTier::Zen7Mini)
        );
        assert_eq!(status.node_id, node_id);
        assert_eq!(status.bound_wallet, VALID_EVM_WALLET);
        assert_eq!(status.relay_endpoint, "https://api.hanzo.ai");
        assert!(status.can_mine());
        assert!(!status.slashed());

        drop(client);
        let _ = shutdown_tx.send(());
        server.await.unwrap();

        // Clean shutdown must remove the socket file.
        assert!(
            !sock_path.exists(),
            "socket file {} should be removed on shutdown",
            sock_path.display()
        );
    }

    #[test]
    fn resolve_windows_zap_pipe_name_honors_valid_override_and_fails_closed() {
        assert_eq!(WINDOWS_ZAP_PIPE_NAME, r"\\.\pipe\hanzo-hanzod-zap");
        assert_eq!(
            resolve_windows_zap_pipe_name_from(None),
            WINDOWS_ZAP_PIPE_NAME
        );
        assert_eq!(
            resolve_windows_zap_pipe_name_from(Some("")),
            WINDOWS_ZAP_PIPE_NAME
        );
        assert_eq!(
            resolve_windows_zap_pipe_name_from(Some("   ")),
            WINDOWS_ZAP_PIPE_NAME
        );
        assert_eq!(
            resolve_windows_zap_pipe_name_from(Some("/tmp/hanzod.zap.sock")),
            WINDOWS_ZAP_PIPE_NAME
        );
        assert_eq!(
            resolve_windows_zap_pipe_name_from(Some("hanzo-hanzod-zap")),
            WINDOWS_ZAP_PIPE_NAME
        );
        assert_eq!(
            resolve_windows_zap_pipe_name_from(Some(r"\\remote\pipe\hanzo-zap")),
            WINDOWS_ZAP_PIPE_NAME
        );
        assert_eq!(
            resolve_windows_zap_pipe_name_from(Some(r"\\.\pipe\")),
            WINDOWS_ZAP_PIPE_NAME
        );
        assert_eq!(
            resolve_windows_zap_pipe_name_from(Some(r"\\.\pipe\..\escape")),
            WINDOWS_ZAP_PIPE_NAME
        );
        assert_eq!(
            resolve_windows_zap_pipe_name_from(Some(r"\\.\pipe\bad name")),
            WINDOWS_ZAP_PIPE_NAME
        );
        assert_eq!(
            resolve_windows_zap_pipe_name_from(Some("\\\\.\\pipe\\bad\nname")),
            WINDOWS_ZAP_PIPE_NAME
        );
        assert_eq!(
            resolve_windows_zap_pipe_name_from(Some(r"\\.\pipe\hanzo-custom-zap")),
            r"\\.\pipe\hanzo-custom-zap"
        );
        assert_eq!(
            resolve_windows_zap_pipe_name_from(Some(r"  \\.\pipe\hanzo-custom-2  ")),
            r"\\.\pipe\hanzo-custom-2"
        );

        // Exercise live HANZO_ZAP_PIPE environment lookup with RAII restore guard.
        struct EnvGuard(Option<String>);
        impl Drop for EnvGuard {
            fn drop(&mut self) {
                match &self.0 {
                    Some(prev) => std::env::set_var("HANZO_ZAP_PIPE", prev),
                    None => std::env::remove_var("HANZO_ZAP_PIPE"),
                }
            }
        }
        let _guard = EnvGuard(std::env::var("HANZO_ZAP_PIPE").ok());

        std::env::remove_var("HANZO_ZAP_PIPE");
        assert_eq!(resolve_windows_zap_pipe_name(), WINDOWS_ZAP_PIPE_NAME);

        std::env::set_var("HANZO_ZAP_PIPE", "not-a-pipe");
        assert_eq!(resolve_windows_zap_pipe_name(), WINDOWS_ZAP_PIPE_NAME);

        std::env::set_var("HANZO_ZAP_PIPE", r"\\.\pipe\hanzo-si-at-home-test");
        assert_eq!(
            resolve_windows_zap_pipe_name(),
            r"\\.\pipe\hanzo-si-at-home-test"
        );
    }

    #[test]
    fn detect_game_process_from_names_matches_game_runtimes_without_false_positives() {
        // Positive cases: Steam, Gamescope, Proton, Wine, DXVK, VKD3D.
        for positive in [
            "gamescope",
            "gamescopereaper",
            "gamescope-wl",
            "/usr/bin/gamescope",
            "reaper",
            "steam_app_1245620",
            "steam-launch-wrapper",
            "pressure-vessel",
            "pv-bwrap",
            "fossilize_replay",
            "proton",
            "proton-experimental",
            "Proton_9.0",
            "wine",
            "wineserver",
            "wine64-preloader",
            r"C:\Program Files\Wine\wine64.exe",
            "dxvk",
            "dxvk-native",
            "vkd3d",
            "vkd3d-proton",
            "umu-run",
        ] {
            assert!(
                detect_game_process_from_names(&[positive]),
                "expected game runtime match for '{positive}'"
            );
        }

        // Mixed process list containing a game runtime.
        assert!(detect_game_process_from_names(&[
            "systemd",
            "hanzod",
            "hanzo-engine",
            "vkd3d-proton",
            "sshd",
        ]));

        // Negative cases: empty list, OS daemons, dev tools, idle helpers, Proton VPN/Mail, twine.
        assert!(!detect_game_process_from_names(&[]));
        assert!(!detect_game_process_from_names(&[
            "systemd",
            "hanzod",
            "hanzo-engine",
            "sshd",
            "bash",
            "zsh",
            "cargo",
            "rustc",
            "firefox",
            "chrome",
            "code",
            "pipewire",
            "dbus-daemon",
            "steamwebhelper",
            "gamemoded",
            "twine",
            "protonvpn-app",
            "protonmail-bridge",
            "proton-bridge",
            "",
            "   ",
        ]));
    }

    #[test]
    fn detect_on_ac_power_from_dir_parses_linux_power_supply_sysfs() {
        let tmp = tempfile::tempdir().unwrap();
        let ps_dir = tmp.path().join("power_supply");

        // Missing directory defaults to true (desktop / BC-250).
        assert!(detect_on_ac_power_from_dir(&ps_dir));

        // Empty directory defaults to true.
        std::fs::create_dir_all(&ps_dir).unwrap();
        assert!(detect_on_ac_power_from_dir(&ps_dir));

        // Battery only + AC offline -> false.
        let bat = ps_dir.join("BAT0");
        let ac = ps_dir.join("AC0");
        std::fs::create_dir_all(&bat).unwrap();
        std::fs::create_dir_all(&ac).unwrap();
        std::fs::write(bat.join("type"), "Battery\n").unwrap();
        std::fs::write(bat.join("online"), "1\n").unwrap();
        std::fs::write(ac.join("type"), "Mains\n").unwrap();
        std::fs::write(ac.join("online"), "0\n").unwrap();
        assert!(!detect_on_ac_power_from_dir(&ps_dir));

        // Secondary USB-C PD charger plugged in -> true.
        let usb = ps_dir.join("USB0");
        std::fs::create_dir_all(&usb).unwrap();
        std::fs::write(usb.join("type"), "USB\n").unwrap();
        std::fs::write(usb.join("online"), "1\n").unwrap();
        assert!(detect_on_ac_power_from_dir(&ps_dir));
    }

    #[tokio::test]
    async fn engine_supervisor_noops_when_unconfigured_or_missing_binary() {
        let mut none_sup = EngineSupervisor::new(None, DEFAULT_LOCAL_API_BIND.to_string());
        none_sup.sync_with_guard(true).await.unwrap();
        assert!(!none_sup.is_running());
        none_sup.sync_with_guard(false).await.unwrap();
        assert!(!none_sup.is_running());

        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("does-not-exist-engine");
        let mut missing_sup =
            EngineSupervisor::new(Some(missing), DEFAULT_LOCAL_API_BIND.to_string());
        missing_sup.sync_with_guard(true).await.unwrap();
        assert!(!missing_sup.is_running());
        missing_sup.shutdown().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn engine_supervisor_spawns_evicts_sub_second_and_respawns() {
        let tmp = tempfile::tempdir().unwrap();
        let args_file = tmp.path().join("engine-args.txt");
        let script = tmp.path().join("fake-engine.sh");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" > '{}'\nexec sleep 60\n",
                args_file.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut sup = EngineSupervisor::new(Some(script), "127.0.0.1:36999".to_string());
        assert!(!sup.is_running());

        // Guard allows mining -> spawns engine child with `--bind 127.0.0.1:36999`.
        sup.sync_with_guard(true).await.unwrap();
        assert!(sup.is_running());
        let pid1 = sup.child_pid().expect("spawned child must have PID");

        // Wait briefly for the child script to flush its argv marker.
        let mut recorded_args = String::new();
        for _ in 0..50 {
            if let Ok(contents) = std::fs::read_to_string(&args_file) {
                if !contents.trim().is_empty() {
                    recorded_args = contents;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(recorded_args.trim(), "--bind 127.0.0.1:36999");

        // Guard denies mining -> must evict child strictly in < 1000 ms.
        let evict_start = tokio::time::Instant::now();
        sup.sync_with_guard(false).await.unwrap();
        let evict_elapsed_ms = evict_start.elapsed().as_millis();
        assert!(!sup.is_running());
        assert!(
            evict_elapsed_ms < 1_000,
            "eviction exceeded 1000ms SLA: {evict_elapsed_ms}ms"
        );
        assert!(
            sup.last_eviction_ms().is_some_and(|ms| ms < 1_000),
            "recorded last_eviction_ms must be < 1000ms: {:?}",
            sup.last_eviction_ms()
        );

        // Guard allows mining again -> clean respawn with a fresh PID.
        sup.sync_with_guard(true).await.unwrap();
        assert!(sup.is_running());
        let pid2 = sup.child_pid().expect("respawned child must have PID");
        assert_ne!(pid1, pid2);

        // Shutdown cleans up the child cleanly.
        sup.shutdown().await;
        assert!(!sup.is_running());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn engine_supervisor_force_kills_sigterm_ignoring_child_within_sla() {
        let tmp = tempfile::tempdir().unwrap();
        let ready_file = tmp.path().join("ready");
        let script = tmp.path().join("stubborn-engine.sh");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\ntrap '' TERM\ntouch '{}'\nwhile :; do sleep 1; done\n",
                ready_file.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut sup = EngineSupervisor::new(Some(script), "127.0.0.1:36998".to_string());
        sup.sync_with_guard(true).await.unwrap();
        assert!(sup.is_running());

        for _ in 0..50 {
            if ready_file.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(ready_file.exists(), "stubborn test child failed to start");

        // Even when child ignores SIGTERM, 800ms grace cap + SIGKILL must finish in < 1000ms.
        let evict_start = tokio::time::Instant::now();
        sup.sync_with_guard(false).await.unwrap();
        let evict_elapsed_ms = evict_start.elapsed().as_millis();
        assert!(!sup.is_running());
        assert!(
            evict_elapsed_ms < 1_000,
            "forced eviction exceeded 1000ms SLA: {evict_elapsed_ms}ms"
        );
    }
}
