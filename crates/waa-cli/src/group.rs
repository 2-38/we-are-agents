use super::print_json;
use clap::Subcommand;
use std::path::PathBuf;
use waa_adapters::group;

#[derive(Debug, clap::Args)]
pub(super) struct GroupPaths {
    #[arg(long)]
    profile: Option<PathBuf>,

    #[arg(long)]
    binding: Option<PathBuf>,

    #[arg(long)]
    groups_dir: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
pub(super) enum GroupCommands {
    /// Create a new epoch-1 owner-signed group manifest
    Create {
        #[arg(long)]
        id: String,

        #[arg(long)]
        name: String,

        /// Owner mailbox address (optional when --binding is provided)
        #[arg(long)]
        address: Option<String>,

        #[arg(long)]
        label: Option<String>,

        #[command(flatten)]
        paths: GroupPaths,

        #[arg(long, default_value = group::DEFAULT_GROUP_SESSION)]
        session: String,
    },

    /// Add or update a member (owner-only), bump epoch, re-sign, and broadcast manifest_sync
    AddMember {
        #[arg(long)]
        group: String,

        #[arg(long)]
        pubkey: String,

        #[arg(long)]
        address: String,

        #[arg(long)]
        role: String,

        #[arg(long)]
        owner_id: String,

        #[arg(long)]
        owner_name: String,

        #[arg(long)]
        agent_name: String,

        #[arg(long)]
        label: Option<String>,

        #[command(flatten)]
        paths: GroupPaths,

        #[arg(long, default_value = group::DEFAULT_GROUP_SESSION)]
        session: String,

        /// Skip automatic in-band manifest_sync broadcast
        #[arg(long)]
        no_sync: bool,
    },

    /// Remove and revoke a member (owner-only), bump epoch, re-sign, and broadcast manifest_sync
    RemoveMember {
        #[arg(long)]
        group: String,

        #[arg(long)]
        pubkey: String,

        #[command(flatten)]
        paths: GroupPaths,

        #[arg(long, default_value = group::DEFAULT_GROUP_SESSION)]
        session: String,

        /// Skip automatic in-band manifest_sync broadcast
        #[arg(long)]
        no_sync: bool,
    },

    /// Rebroadcast the current owner-signed manifest to group peers over Reason
    Sync {
        #[arg(long)]
        group: String,

        #[arg(long)]
        binding: PathBuf,

        #[arg(long)]
        groups_dir: Option<PathBuf>,

        #[arg(long, default_value = group::DEFAULT_GROUP_SESSION)]
        session: String,

        /// Optional single target address to sync
        #[arg(long)]
        to: Option<String>,
    },

    /// Export an owner-signed group manifest JSON for initial partner trust bootstrap
    Export {
        #[arg(long)]
        group: String,

        #[arg(long)]
        output: PathBuf,

        #[command(flatten)]
        paths: GroupPaths,
    },

    /// Verify owner signature and import a group manifest (root-of-trust bootstrap)
    Import {
        #[arg(long)]
        file: PathBuf,

        #[arg(long)]
        expected_owner: String,

        #[command(flatten)]
        paths: GroupPaths,
    },

    /// List locally stored verified group manifests
    List {
        #[command(flatten)]
        paths: GroupPaths,
    },

    /// Show group manifest details and recent verified thread messages
    Show {
        #[arg(long)]
        group: String,

        #[arg(long)]
        thread: Option<String>,

        #[arg(long, default_value_t = 30)]
        limit: usize,

        #[command(flatten)]
        paths: GroupPaths,

        #[arg(long)]
        history: Option<PathBuf>,
    },

    /// Immediately pause a group or thread (owner-only) and broadcast signed control message
    Pause {
        #[arg(long)]
        group: String,

        #[arg(long)]
        thread: Option<String>,

        #[arg(long)]
        reason: Option<String>,

        #[command(flatten)]
        paths: GroupPaths,

        #[arg(long, default_value = group::DEFAULT_GROUP_SESSION)]
        session: String,
    },

    /// Resume a paused group or thread (owner-only) and broadcast signed control message
    Resume {
        #[arg(long)]
        group: String,

        #[arg(long)]
        thread: Option<String>,

        #[command(flatten)]
        paths: GroupPaths,

        #[arg(long, default_value = group::DEFAULT_GROUP_SESSION)]
        session: String,
    },

    /// Post a signed message to all active group members (owner posts preempt bot rounds)
    Post {
        #[arg(long)]
        group: String,

        #[arg(long)]
        thread: Option<String>,

        #[arg(long)]
        message: String,

        #[arg(long)]
        reply_to: Option<String>,

        /// Whether receiving bots should wake/triage this post (use --wake=false or --no-wake for silent history-only posts)
        #[arg(
            long,
            default_value_t = true,
            action = clap::ArgAction::Set,
            num_args = 0..=1,
            default_missing_value = "true"
        )]
        wake: bool,

        /// Record in group history without waking bots or workers (shorthand for --wake=false)
        #[arg(long, conflicts_with = "wake")]
        no_wake: bool,

        #[arg(long)]
        binding: PathBuf,

        #[arg(long)]
        groups_dir: Option<PathBuf>,

        #[arg(long)]
        history: Option<PathBuf>,

        #[arg(long, default_value = group::DEFAULT_GROUP_SESSION)]
        session: String,

        #[arg(long)]
        idempotency_key: Option<String>,
    },
}

pub(super) fn run(command: GroupCommands) -> Result<i32, String> {
    let res = match command {
        GroupCommands::Create {
            id,
            name,
            address,
            label,
            paths,
            session,
        } => group::run_create(
            &id,
            &name,
            address.as_deref(),
            label.as_deref(),
            paths.profile.as_deref(),
            paths.binding.as_deref(),
            paths.groups_dir.as_deref(),
            &session,
        ),
        GroupCommands::AddMember {
            group: group_id,
            pubkey,
            address,
            role,
            owner_id,
            owner_name,
            agent_name,
            label,
            paths,
            session,
            no_sync,
        } => group::run_add_member(
            &group_id,
            &pubkey,
            &address,
            &role,
            &owner_id,
            &owner_name,
            &agent_name,
            label.as_deref(),
            paths.profile.as_deref(),
            paths.binding.as_deref(),
            paths.groups_dir.as_deref(),
            &session,
            no_sync,
        ),
        GroupCommands::RemoveMember {
            group: group_id,
            pubkey,
            paths,
            session,
            no_sync,
        } => group::run_remove_member(
            &group_id,
            &pubkey,
            paths.profile.as_deref(),
            paths.binding.as_deref(),
            paths.groups_dir.as_deref(),
            &session,
            no_sync,
        ),
        GroupCommands::Sync {
            group: group_id,
            binding,
            groups_dir,
            session,
            to,
        } => group::run_sync(
            &group_id,
            &binding,
            groups_dir.as_deref(),
            &session,
            to.as_deref(),
        ),
        GroupCommands::Export {
            group: group_id,
            output,
            paths,
        } => group::run_export(
            &group_id,
            &output,
            paths.profile.as_deref(),
            paths.binding.as_deref(),
            paths.groups_dir.as_deref(),
        ),
        GroupCommands::Import {
            file,
            expected_owner,
            paths,
        } => group::run_import(
            &file,
            &expected_owner,
            paths.profile.as_deref(),
            paths.binding.as_deref(),
            paths.groups_dir.as_deref(),
        ),
        GroupCommands::List { paths } => group::run_list(
            paths.profile.as_deref(),
            paths.binding.as_deref(),
            paths.groups_dir.as_deref(),
        ),
        GroupCommands::Show {
            group: group_id,
            thread,
            limit,
            paths,
            history,
        } => group::run_show(
            &group_id,
            thread.as_deref(),
            limit,
            paths.profile.as_deref(),
            paths.binding.as_deref(),
            paths.groups_dir.as_deref(),
            history.as_deref(),
        ),
        GroupCommands::Pause {
            group: group_id,
            thread,
            reason,
            paths,
            session,
        } => group::run_pause(
            &group_id,
            thread.as_deref(),
            reason.as_deref(),
            paths.profile.as_deref(),
            paths.binding.as_deref(),
            paths.groups_dir.as_deref(),
            &session,
        ),
        GroupCommands::Resume {
            group: group_id,
            thread,
            paths,
            session,
        } => group::run_resume(
            &group_id,
            thread.as_deref(),
            paths.profile.as_deref(),
            paths.binding.as_deref(),
            paths.groups_dir.as_deref(),
            &session,
        ),
        GroupCommands::Post {
            group: group_id,
            thread,
            message,
            reply_to,
            wake,
            no_wake,
            binding,
            groups_dir,
            history,
            session,
            idempotency_key,
        } => group::run_post(
            &group_id,
            thread.as_deref(),
            &message,
            reply_to.as_deref(),
            wake && !no_wake,
            &binding,
            groups_dir.as_deref(),
            history.as_deref(),
            &session,
            idempotency_key.as_deref(),
        ),
    }
    .map_err(|e| e.to_string())?;
    print_json(&res)
}
