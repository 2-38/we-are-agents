use waa_core::NetworkTransport;
use waa_identity::GroupManifest;
use waa_mailbox::{AgentMailbox, GroupFanoutResult, MailboxError};
use waa_policy::{AutonomyMode, GroupHistoryEntry, JudgeConfidence, JudgeVerdict, utc_now_iso8601};

// The group policy, rather than a direct peer's autonomy, governs group fanout.
pub(super) fn can_auto_post(
    verdict: JudgeVerdict,
    confidence: JudgeConfidence,
    autonomy: AutonomyMode,
) -> bool {
    verdict == JudgeVerdict::Allow
        && confidence == JudgeConfidence::High
        && autonomy != AutonomyMode::AlwaysAsk
}

// Use the same message, thread and wake flag for signed fanout and local history.
// Callers decide how to handle partial delivery and history write failures.
pub(super) struct GroupPost<'a> {
    pub group_id: &'a str,
    pub thread_id: &'a str,
    pub turn_seq: u64,
    pub body: &'a str,
    pub reply_to: Option<&'a str>,
    pub wake: bool,
}

impl GroupPost<'_> {
    pub fn send<R: NetworkTransport>(
        &self,
        mailbox: &AgentMailbox<R>,
        manifest: &GroupManifest,
        key: &str,
    ) -> Result<GroupFanoutResult, MailboxError> {
        mailbox.send_group_message(
            manifest,
            self.thread_id,
            self.turn_seq,
            self.body,
            self.reply_to,
            self.wake,
            key,
        )
    }

    pub fn history(
        &self,
        manifest: &GroupManifest,
        fanout: &GroupFanoutResult,
        sender_pubkey: &str,
        sender_address: String,
        sender_label: &str,
    ) -> GroupHistoryEntry {
        GroupHistoryEntry {
            group_id: self.group_id.into(),
            thread_id: self.thread_id.into(),
            turn_seq: self.turn_seq,
            logical_msg_id: fanout.logical_msg_id.clone(),
            group_epoch: manifest.group_epoch,
            sender_pubkey: sender_pubkey.into(),
            sender_address,
            sender_role: "project_bot".into(),
            sender_label: sender_label.into(),
            kind: "message".into(),
            reply_to: self.reply_to.map(str::to_owned),
            wake: self.wake,
            body: self.body.into(),
            recorded_at: utc_now_iso8601(),
        }
    }
}
