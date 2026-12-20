//! Only the person at a separate local terminal can draft and confirm a reply.
//! No MCP tool ever accepts a destination, message, approval or signing input.
use super::*;
use waa_policy::{
    DlpScanner, EvaluationKind, JudgeConfidence, JudgeInput, JudgeVerdict, LlmDriver,
    OutboundDecision, build_driver_from_policy, evaluate_outbound,
};

fn allowed(decision: OutboundDecision) -> bool {
    matches!(
        decision,
        OutboundDecision::AutoSend {
            verdict: JudgeVerdict::Allow,
            confidence: JudgeConfidence::High,
            ..
        } | OutboundDecision::AskOwner {
            verdict: JudgeVerdict::Allow,
            confidence: JudgeConfidence::High,
            ..
        }
    )
}

fn verify_id(link: &Link, ctx: &Context, mb: &AgentMailbox<NetworkClient>, id: &str) -> Result<()> {
    let directory = mb.call("list_team", &Default::default())?;
    require(
        unique_route(&directory, &link.from),
        "Target is offline, ambiguous or changed.",
    )?;
    let mail = mb.call("check_inbox", &Default::default())?;
    require(
        link.selected(ctx, &mail)?.iter().any(|m| m["id"] == id),
        "No matching signed message from the pinned peer.",
    )
}

pub(super) fn unique_route(directory: &Value, address: &str) -> bool {
    let Some((base, machine)) = address.split_once('@') else {
        return false;
    };
    let Some(items) = directory["sessions"].as_array() else {
        return false;
    };
    let mut matches = items
        .iter()
        .filter(|s| s["address"] == base || s["address"] == address);
    matches.next().is_some_and(|s| s["machine"] == machine) && matches.next().is_none()
}

fn offered(seen: &Value, instance: &str, id: &str) -> bool {
    let hash = sha256_hex(id.as_bytes());
    seen["instance"] == instance
        && seen["ids"]
            .as_array()
            .is_some_and(|ids| ids.iter().any(|v| v == &hash))
}

pub(super) fn run(dir: &Path, id: &str, show: bool, permit: bool) -> Result<()> {
    tty()?;
    let link = Link::load(dir)?;
    require(
        link.replies && waa_core::validation::is_valid_message_id(id),
        "Replies unavailable.",
    )?;
    let instance = read(dir, "instance")?;
    let ctx = link.active(dir, &instance)?;
    require(
        offered(
            &serde_json::from_str(&read(dir, "read.json")?)?,
            &instance,
            id,
        ),
        "Read this message in the approved process first.",
    )?;
    let claim = dir.join(format!("reply-{}", sha256_hex(id.as_bytes())));
    require(
        !claim.try_exists()?,
        "Already submitted or uncertain. Check delivery before taking any action.",
    )?;
    let mb = link.mailbox(&ctx)?;
    verify_id(&link, &ctx, &mb, id)?;
    let p = &ctx.policy;
    let peer = p.resolve_peer(&ctx.key);
    let tier = peer.tier_config.as_ref().ok_or(Stop("No tier."))?;
    let driver = build_driver_from_policy(p)?;
    require(
        driver.verified(p),
        "A verified Judge is required. Check waa orca diagnose.",
    )?;
    eprintln!(
        "Reply to {:?} / message {id:?}. Enter one line. This text is not yet sent.",
        link.from
    );
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let text = line.trim();
    let dlp = DlpScanner::from_policy(p)?;
    let audit = AuditLog::open(&p.audit_log_path())?;
    let record = |outcome: &str| {
        audit.record(&AuditEntry::new("local_owner_reply", outcome).with_body_hash(text))
    };
    if text.is_empty()
        || text.len() > p.max_outbound_bytes
        || dlp.scan(text).is_err()
        || ((show || permit) && watch::safe(&ctx, text).is_err())
    {
        record("blocked")?;
        return Err(Stop("Static policy blocked this reply.").into());
    }
    let mut rules = peer.rules.clone();
    if !peer.allowed_topics.is_empty() {
        rules.push(format!(
            "Only these topics are permitted: {:?}",
            peer.allowed_topics
        ));
    }
    let input = JudgeInput {
        candidate_text: text.to_owned(),
        recipient_label: peer.label.clone(),
        tier_name: peer.tier,
        tier_description: tier.description.clone(),
        peer_rules: rules,
        never_share: p.never_share.clone(),
        autonomy: peer.autonomy,
        kind: EvaluationKind::OutboundReply,
    };
    confirm(&format!(
        "Review {text:?} with the configured Judge? This may send the draft and policy context to external providers and incur costs."
    ))?;
    link.active(dir, &instance)?;
    let rt = tokio::runtime::Runtime::new()?;
    let decision = rt.block_on(evaluate_outbound(&driver, p, Some(&peer), &input, &dlp));
    if !allowed(decision) {
        record("held")?;
        return Err(Stop("Judge did not explicitly allow this reply. Nothing sent.").into());
    }
    let consent = if permit {
        Some(watch::permission(&ctx, text)?)
    } else {
        None
    };
    let extra = if permit {
        "This recipient may display this reply on their own Watch."
    } else {
        ""
    };
    confirm(&format!(
        "{extra} Send this one signed reply with wake=false?\nRecipient {:?}\nMessage {id:?}\nBody {text:?}",
        link.from
    ))?;
    verify_id(&link, &ctx, &mb, id)?;
    let _lock = control(dir)?;
    let latest = link.active(dir, &instance)?;
    require(
        driver.verified(&latest.policy)
            && DlpScanner::from_policy(&latest.policy)?.scan(text).is_ok(),
        "Policy changed.",
    )?;
    // Any ambiguous failure after this point burns the claim. Never resend silently.
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(claim)?
        .sync_all()?;
    record("submitted")?;
    let key = sha256_hex(format!("{}:{id}", link.id).as_bytes());
    let args = json!({"to":link.from,"reply_to":id,"message":text,"wake":false,"idempotency_key":format!("local-{key}")});
    let fields = args.as_object().ok_or("invalid reply")?;
    let receipt = match consent {
        Some(ref challenge) => mb.watch_direct("send_message", fields, challenge, None),
        None => mb.call("send_message", fields),
    }
    .map_err(|_| Stop("Delivery unknown. Do not resend automatically."))?;
    drop(_lock);
    let Ok(sent_id) = watch::receipt_id(&receipt) else {
        record("uncertain")?;
        return Err(Stop("Delivery unknown. Do not resend automatically.").into());
    };
    record("accepted")?;
    println!(
        "Signed reply accepted by the transport. This does not confirm that the peer read it."
    );
    if show && watch::outgoing(dir, &link, &instance, &mb, sent_id, text).is_err() {
        return Err(Stop("Reply already submitted. Watch not confirmed. Do not resend.").into());
    }
    Ok(())
}

#[test]
fn reply_needs_the_current_read_and_a_unique_pinned_destination() {
    let address = "alice/session@device";
    let session = json!({"address":"alice/session","machine":"device"});
    assert!(unique_route(&json!({"sessions":[session]}), address));
    assert!(!unique_route(
        &json!({"sessions":[session,session]}),
        address
    ));
    assert!(!unique_route(
        &json!({"sessions":[session]}),
        "alice/session@elsewhere"
    ));
    let seen = json!({"instance":"one","ids":[sha256_hex(b"read")]});
    assert!(offered(&seen, "one", "read"));
    assert!(!offered(&seen, "two", "read"));
    assert!(!offered(&seen, "one", "other"));
    for (verdict, ok) in [
        (JudgeVerdict::Allow, true),
        (JudgeVerdict::AskOwner, false),
        (JudgeVerdict::Block, false),
    ] {
        assert_eq!(
            allowed(OutboundDecision::AskOwner {
                verdict,
                confidence: JudgeConfidence::High,
                violated_rules: vec![],
                reason_ja: String::new(),
                latency_ms: 0
            }),
            ok
        );
    }
}
