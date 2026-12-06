use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use grid_core::{ChannelMode, FieldSchema, FixedLayout, ProgramId, ProofSystem, SectorId};
use grid_net::NetworkConfig;
use grid_programs_interlink::InterlinkDescriptor;
use grid_programs_zid::ZidDescriptor;
use grid_rpc::RpcConfig;
use grid_service::ServiceId;
use grid_storage::StorageConfig;

/// Toggle default programs (ZID, Interlink) on or off.
///
/// Both are enabled by default. Disabling a program removes it from the
/// effective topic list so the Zode will neither subscribe to nor serve
/// requests for that program.
#[derive(Debug, Clone)]
pub struct DefaultProgramsConfig {
    /// Enable the ZID (Zero Identity) program. Default: `true`.
    pub zid: bool,
    /// Enable the Interlink program. Default: `true`.
    pub interlink: bool,
}

impl Default for DefaultProgramsConfig {
    fn default() -> Self {
        Self {
            zid: true,
            interlink: true,
        }
    }
}

impl DefaultProgramsConfig {
    /// Collect the ProgramIds of all enabled default programs.
    pub fn enabled_program_ids(&self) -> HashSet<ProgramId> {
        let mut set = HashSet::new();
        if self.zid {
            if let Ok(pid) = ZidDescriptor::v1().program_id() {
                set.insert(pid);
            }
        }
        if self.interlink {
            if let Ok(pid) = InterlinkDescriptor::v2().program_id() {
                set.insert(pid);
            }
        }
        set
    }
}

/// Per-Zode filter controlling which sectors are served.
///
/// Applied after the program-level topic check. `All` means every sector
/// under a subscribed program is accepted. `AllowList` restricts to an
/// explicit set of sector IDs.
#[derive(Debug, Clone, Default)]
pub enum SectorFilter {
    #[default]
    All,
    AllowList(HashSet<SectorId>),
}

/// Configuration for the service registry.
#[derive(Debug, Clone, Default)]
pub struct ServiceRegistryConfig {
    /// Explicitly enabled service IDs.
    pub enabled_services: HashSet<ServiceId>,
    /// Toggle built-in default services.
    pub default_services: DefaultServicesConfig,
}

/// Toggle default built-in services on or off.
#[derive(Debug, Clone, Default)]
pub struct DefaultServicesConfig {
    /// Enable the Identity service. Default: `false` (not yet implemented).
    pub identity: bool,
    /// Enable the Interlink service. Default: `false` (not yet implemented).
    pub interlink: bool,
}

/// Full Zode configuration.
#[derive(Debug, Clone)]
pub struct ZodeConfig {
    /// RocksDB storage configuration.
    pub storage: StorageConfig,
    /// Toggle default programs on or off.
    pub default_programs: DefaultProgramsConfig,
    /// Additional (non-default) program topics to subscribe to.
    pub topics: HashSet<ProgramId>,
    /// Sector-specific limits.
    pub sector_limits: SectorLimitsConfig,
    /// Per-sector filter (default: accept all).
    pub sector_filter: SectorFilter,
    /// Network (z2z) configuration. The Zode installs its own gossip
    /// policy in front of any `gossip_policy` set here.
    pub network: NetworkConfig,
    /// JSON-RPC HTTP server configuration.
    pub rpc: RpcConfig,
    /// Service registry configuration.
    pub services: ServiceRegistryConfig,
    /// Per-service configuration keyed by service name (e.g. `"ZEPHYR"`).
    pub service_configs: HashMap<String, serde_json::Value>,
}

impl ZodeConfig {
    /// Compute the effective set of subscribed programs:
    /// enabled default programs **union** explicit `topics`.
    pub fn effective_topics(&self) -> HashSet<ProgramId> {
        let mut set = self.default_programs.enabled_program_ids();
        set.extend(&self.topics);
        set
    }
}

/// Sector protocol storage limits.
#[derive(Debug, Clone)]
pub struct SectorLimitsConfig {
    /// Maximum payload size per sector entry (bytes). Default: 256 KB.
    pub max_slot_size_bytes: u64,
    /// Maximum bytes of log entries stored per program. Default:
    /// [`DEFAULT_MAX_PER_PROGRAM_BYTES`]. `None` disables the quota and lets
    /// any peer fill the disk through one program; use it only for tests or
    /// closed deployments.
    pub max_per_program_bytes: Option<u64>,
}

/// Default per-program storage quota: 1 GiB.
pub const DEFAULT_MAX_PER_PROGRAM_BYTES: u64 = 1024 * 1024 * 1024;

impl Default for SectorLimitsConfig {
    fn default() -> Self {
        Self {
            max_slot_size_bytes: 256 * 1024,
            max_per_program_bytes: Some(DEFAULT_MAX_PER_PROGRAM_BYTES),
        }
    }
}

/// Returns the ProgramIds of all known programs with human-readable names.
///
/// These are the standard programs a Zode subscribes to out of the box.
/// Each entry is `(human_name, program_id)`.
pub fn default_program_ids() -> Vec<(&'static str, ProgramId)> {
    let mut out = Vec::with_capacity(4);
    if let Ok(pid) = ZidDescriptor::v1().program_id() {
        out.push(("ZID v1", pid));
    }
    if let Ok(pid) = ZidDescriptor::v2().program_id() {
        out.push(("ZID v2", pid));
    }
    if let Ok(pid) = InterlinkDescriptor::v1().program_id() {
        out.push(("Interlink v1", pid));
    }
    if let Ok(pid) = InterlinkDescriptor::v2().program_id() {
        out.push(("Interlink v2", pid));
    }
    out
}

impl Default for ZodeConfig {
    fn default() -> Self {
        Self {
            storage: StorageConfig::new(PathBuf::from(".zode/data")),
            default_programs: DefaultProgramsConfig::default(),
            topics: HashSet::new(),
            sector_limits: SectorLimitsConfig::default(),
            sector_filter: SectorFilter::default(),
            network: NetworkConfig::default(),
            rpc: RpcConfig::default(),
            services: ServiceRegistryConfig::default(),
            service_configs: HashMap::new(),
        }
    }
}

/// Who may append to a program's sectors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WritePolicy {
    /// Any writer with a valid ML-DSA-87 writer signature.
    Authenticated,
    /// Only the owner: the sector id must be
    /// `grid_programs_zid::sector_id_for_owner(writer_did)`, and a public
    /// entry must be a ZID record whose `owner_did` is the writer.
    OwnerOnly,
}

/// The channel modes a program accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AllowedModes {
    /// Ciphertext under a channel key.
    pub encrypted: bool,
    /// Plaintext checked against the program's field schemas.
    pub public: bool,
}

impl AllowedModes {
    /// Both modes, chosen per channel.
    pub const BOTH: Self = Self {
        encrypted: true,
        public: true,
    };
    /// Encrypted only.
    pub const ENCRYPTED_ONLY: Self = Self {
        encrypted: true,
        public: false,
    };
    /// Public only.
    pub const PUBLIC_ONLY: Self = Self {
        encrypted: false,
        public: true,
    };

    /// Whether `mode` is accepted.
    pub fn allows(self, mode: ChannelMode) -> bool {
        match mode {
            ChannelMode::Encrypted => self.encrypted,
            ChannelMode::Public => self.public,
        }
    }
}

/// Per-program write rules enforced by the sector handler.
#[derive(Debug, Clone)]
pub struct ProgramRules {
    /// Who may write.
    pub write_policy: WritePolicy,
    /// Which channel modes are accepted.
    pub allowed_modes: AllowedModes,
    /// A public entry must match at least one of these schemas. Empty means
    /// public entries are not schema-checked.
    pub schemas: Vec<FieldSchema>,
    /// Shape proof required on encrypted entries, if any.
    pub proof_system: Option<ProofSystem>,
    /// Fixed layout the plaintext of encrypted entries must conform to;
    /// the shape proof shows it. Only with a proof system.
    pub layout: Option<FixedLayout>,
}

impl Default for ProgramRules {
    /// Programs without explicit rules: any authenticated writer, both
    /// modes, no schema and no proof.
    fn default() -> Self {
        Self {
            write_policy: WritePolicy::Authenticated,
            allowed_modes: AllowedModes::BOTH,
            schemas: Vec::new(),
            proof_system: None,
            layout: None,
        }
    }
}

/// Write rules for the standard programs.
///
/// - ZID v1: owner only, public records under the ZID schema.
/// - ZID v2: owner only, encrypted.
/// - Interlink v1 and v2: any authenticated writer, mode chosen per
///   channel; public entries are checked against the Interlink schemas, and
///   encrypted v2 entries need a STARK shape proof of the Interlink fixed
///   layout.
pub fn default_program_rules() -> HashMap<ProgramId, ProgramRules> {
    let mut rules = HashMap::new();
    let mut add = |pid: Result<ProgramId, grid_core::GridError>, program_rules| {
        if let Ok(pid) = pid {
            rules.insert(pid, program_rules);
        }
    };
    add(
        ZidDescriptor::v1().program_id(),
        ProgramRules {
            write_policy: WritePolicy::OwnerOnly,
            allowed_modes: AllowedModes::PUBLIC_ONLY,
            schemas: vec![ZidDescriptor::field_schema()],
            proof_system: None,
            layout: None,
        },
    );
    add(
        ZidDescriptor::v2().program_id(),
        ProgramRules {
            write_policy: WritePolicy::OwnerOnly,
            allowed_modes: AllowedModes::ENCRYPTED_ONLY,
            schemas: Vec::new(),
            proof_system: None,
            layout: None,
        },
    );
    for (descriptor, proof_system, layout) in [
        (InterlinkDescriptor::v1(), None, None),
        (
            InterlinkDescriptor::v2(),
            Some(ProofSystem::Stark),
            Some(InterlinkDescriptor::fixed_layout()),
        ),
    ] {
        add(
            descriptor.program_id(),
            ProgramRules {
                write_policy: WritePolicy::Authenticated,
                allowed_modes: AllowedModes::BOTH,
                schemas: interlink_public_schemas(),
                proof_system,
                layout,
            },
        );
    }
    rules
}

/// Schemas of Interlink public entries.
fn interlink_public_schemas() -> Vec<FieldSchema> {
    vec![
        InterlinkDescriptor::field_schema(),
        grid_programs_interlink::ChannelKeyRecord::field_schema(),
    ]
}
