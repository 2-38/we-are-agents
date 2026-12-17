pub mod canonical;
pub mod error;
pub mod gate;
pub mod group;

pub use canonical::{canonical_json_bytes, strict_json_loads};
pub use error::IdentityError;
pub use gate::{
    DEFAULT_POLICY, GroupSignParams, IdentityGate, MAX_MESSAGE_BYTES, PREFIX, PublicIdentity,
    RegisteredAgent, initialize_identity, public_identity,
};
pub use group::{
    GROUP_MANIFEST_VERSION, GROUP_PREFIX, GroupControlAction, GroupManifest, GroupMember,
    GroupRole, GroupStore, MAX_GROUP_PARTICIPANTS, ManifestSyncOutcome, compute_group_nonce,
    compute_logical_msg_id, is_explicit_member_address, is_valid_group_id, load_manifest_file,
    validate_manifest_update, validate_manifest_update_with_chain,
};
