mod bind;
pub mod lkg;
pub mod schema;
mod toml_parser;
mod validate;
pub mod vault;

pub use lkg::{
    LKG_MAGIC, LKG_VERSION, decode_lkg, encode_lkg, load_lkg, load_with_lkg_fallback, save_lkg,
};
pub use schema::{
    IdentityConfig, NodeConfig, ObservabilityConfig, PeerConfigEntry, RuntimeKnobs, StorageConfig,
    StreamConfig, StreamSinkConfig, TlsConfig, TopologyConfig, TransportConfig, WalFileConfig,
    ZenonConfig,
};
pub use vault::ConfigVault;

#[cfg(test)]
mod tests;
