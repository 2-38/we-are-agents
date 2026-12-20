use std::path::Path;
use std::sync::Arc;

use waa_core::{NetworkClient, NetworkTransport};
use waa_mailbox::{
    AdapterKind, AgentMailbox, MailboxBinding, MailboxError, McpServer,
    SIGNED_MAILBOX_INSTRUCTIONS, build_signed_mailbox_server,
};

pub const DEFAULT_MCP_SESSION: &str = "default";

/// Builds a signed generic stdio MCP server (`waa mcp`) for Claude Code, Codex, Cursor,
/// or any other MCP client.
///
/// Enforces mandatory Ed25519 signing, local `team.json` verification, replay ledger admission,
/// explicit `offered`-ID acknowledgment, and quarantine framing without leaking quarantined bodies.
pub fn create_signed_mcp_server<R: NetworkTransport + 'static>(
    binding: MailboxBinding,
    session: &str,
    reason: R,
) -> Result<(Arc<AgentMailbox<R>>, McpServer), MailboxError> {
    if binding.identity.is_none() {
        return Err(MailboxError::msg(
            "Signed MCP server requires a local signed identity profile",
        ));
    }
    let mailbox = Arc::new(AgentMailbox::new(
        binding,
        session,
        reason,
        AdapterKind::Mcp,
    )?);
    let server = build_signed_mailbox_server(
        Arc::clone(&mailbox),
        "we-are-agents-mcp",
        SIGNED_MAILBOX_INSTRUCTIONS,
    )?;
    Ok((mailbox, server))
}

/// Runs the signed generic stdio MCP server (`waa mcp --binding <path> [--session <id>]`).
///
/// All diagnostic errors are printed to stderr by the CLI; stdout carries strictly
/// newline-delimited JSON-RPC 2.0 MCP frames.
pub fn run_mcp(binding_path: &Path, session: &str) -> Result<(), MailboxError> {
    let binding = MailboxBinding::load(binding_path, "MCP")?;
    if binding.identity.is_none() {
        return Err(MailboxError::msg(
            "Signed MCP server requires a local signed identity profile",
        ));
    }
    let reason = NetworkClient::connect(&binding.network_state)?;
    let (mailbox, server) = create_signed_mcp_server(binding, session, reason)?;
    mailbox.register()?;
    server.run_stdio()
}
