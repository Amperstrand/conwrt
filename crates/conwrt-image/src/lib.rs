//! # conwrt-image
//!
//! ASU (Attended SysUpgrade) firmware-image client for conwrt — Rust
//! parity for `scripts/firmware-manager.py`, vanilla OpenWrt image
//! sourcing from `downloads.openwrt.org` (`scripts/conwrt/image_source.py`),
//! and the flash-method-aware image selection of
//! `scripts/conwrt/firmware.py` — following the strangler-fig migration
//! (ADR-0001): library first, no CLI yet.
//!
//! The crate is std-only (no `no_std` requirement) and performs no I/O at
//! import time; every network interaction goes through the [`AsuClient`]
//! and [`DownloadsClient`](downloads::DownloadsClient) seams, so tests run
//! entirely against mocks — never the real ASU service or download host.

#![cfg_attr(docsrs, feature(doc_auto_cfg))]

pub mod cache;
pub mod clean;
pub mod client;
pub mod downloads;
pub mod error;
pub mod fleet_gate;
pub mod http;
pub mod metadata;
pub mod select;
pub mod timestamp;
pub mod types;
pub mod vanilla;
pub mod workflow;

pub use cache::{defaults_sha256, request_cache_key, sha256_hex};
pub use clean::{CleanOptions, CleanReport, clean_cache};
pub use client::{AsuClient, AsuEndpoints, DEFAULT_ASU_BASE, PollConfig, USER_AGENT};
pub use downloads::{
    DOWNLOADS_USER_AGENT, DownloadsClient, FetchOptions, FetchedImage, ReqwestDownloadsClient,
    fetch_image,
};
pub use error::ImageError;
pub use fleet_gate::{
    ENV_ALLOW_FLEET_SECRET_IN_PUBLIC_ASU, ENV_SELF_HOSTED_ASU, FLEET_SECRET_MARKER, FleetGate,
    Origin, PUBLIC_ASU_ORIGINS, asu_is_self_hosted, check_fleet_secrets,
    defaults_carry_fleet_secret, origin_of_url,
};
pub use http::ReqwestAsuClient;
pub use metadata::{
    CachedImage, CachedMetadata, ListEntry, METADATA_FILENAME, find_cached, find_cached_build,
    list_entries, read_metadata, show_metadata,
};
pub use select::{
    INITRAMFS_FLASH_METHODS, RECOVERY_FLASH_METHODS, SelectedImage, preferred_image_types,
    select_image,
};
pub use types::{
    BuildManifest, BuildRequest, BuildStatus, ImageType, ManifestImage, StatusValue, SubmitResponse,
};
pub use vanilla::{
    ALLOW_UNSUPPORTED_OPENWRT_ENV, DEFAULT_DOWNLOADS_BASE, DEFAULT_IMAGE_SUFFIX, DEFAULT_RELEASE,
    DEPRECATION_DOC, MIN_SUPPORTED_RELEASE, ReleaseOverrides, ReleaseStanding, SuffixOverrides,
    VanillaModel, allow_unsupported_value, image_filename, image_url, is_full_release,
    parse_sha256sums, release_standing, resolve_image_suffix, resolve_release, target_dir_url,
    unsupported_openwrt_allowed, unsupported_release_refusal, unsupported_release_warning,
};
pub use workflow::{RequestExtras, RequestOutcome, request_and_cache};
