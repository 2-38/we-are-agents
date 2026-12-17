//! Owner-terminal-only reconciliation. No mailbox, notification or approval action.
use super::*;
use std::time::{Duration, Instant, SystemTime};
use waa_policy::outbox::review::{ReviewItem, ReviewKind, ReviewQueue};

fn description(row: &ReviewItem) -> String {
    let kind = match row.kind {
        ReviewKind::Notice => "固定通知",
        ReviewKind::Send if row.reply => "返信",
        ReviewKind::Send => "新規送信",
    };
    let tag = waa_policy::sha256_hex(row.id.as_bytes());
    let status = if row.reviewed {
        "照合記録あり"
    } else {
        "未照合"
    };
    format!(
        "{kind} 作成 {:?} 端末処理終了 {:?} 区別用 {} 結果不明・{status}",
        row.created,
        row.finished,
        &tag[..8]
    )
}

fn prompt(row: &ReviewItem, bot: &str, waiting: usize) -> String {
    match row.kind {
        ReviewKind::Notice => format!(
            "固定通知先 {bot:?} の待機は {waiting} 件。この1件の通知は再送しません。後続の待機分や新着の固定通知で Bot の処理が始まる可能性があります。結果不明のまま照合を記録し、この1件による後続通知の保留を解く"
        ),
        ReviewKind::Send => "送信も再試行もせず、配達不明のままこの1件の照合だけを記録する".into(),
    }
}

fn current(elapsed: Duration, wall: Option<Duration>) -> bool {
    elapsed < Duration::from_secs(300)
        && wall.is_some_and(|d| {
            d < Duration::from_secs(300) && d.abs_diff(elapsed) < Duration::from_secs(2)
        })
}

pub(super) fn run(
    out: &mut OutboxStore,
    queue: &ReviewQueue,
    target: &Target,
    bot: &str,
    validate: impl Fn() -> Result<()>,
    authorized: impl FnOnce(&str) -> bool,
) -> Result<()> {
    if queue.items.is_empty() {
        println!(
            "照合を記録できる対象はありません。処理中や終了記録のない案件は再送せず保留してください。"
        );
        return Ok(());
    }
    let start = Instant::now();
    let wall = SystemTime::now();
    println!(
        "相手 {:?}。照合記録は配達・失敗・承認の証明にはなりません。",
        target.label
    );
    for (i, row) in queue.items.iter().enumerate() {
        println!("{}  {}", i + 1, description(row));
    }
    let choice = line("本人が照合した1件の番号を入力。Enter で中止")?;
    if choice.is_empty() {
        return Ok(());
    }
    let index = choice.parse::<usize>()?.checked_sub(1).ok_or("index")?;
    let row = queue.items.get(index).ok_or("index")?;
    if row.reviewed {
        println!("照合は記録済みです。結果は不明のままです。");
        return Ok(());
    }
    validate()?;
    println!("対象 {}  {}", index + 1, description(row));
    if !confirm(&target.label, &prompt(row, bot, queue.waiting()))? {
        return Ok(());
    }
    validate()?;
    if out
        .record_review(queue, index, || {
            authorized(&row.id) && current(start.elapsed(), wall.elapsed().ok())
        })
        .is_err()
    {
        eprintln!(
            "状態変更または期限切れの可能性があります。端末を開き直して対象と待機件数を再確認してください。"
        );
        return Err("review stopped".into());
    }
    println!("この1件の照合を記録しました。結果不明のままです。再送・承認はしていません。");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stale_or_rolled_back_clock_never_authorizes_review() {
        let sec = Duration::from_secs;
        assert!(current(sec(1), Some(sec(1))));
        assert!(!current(sec(11), Some(sec(5))));
        assert!(!current(sec(11), None));
        assert!(!current(sec(300), Some(sec(300))));
        assert!(!current(sec(10), Some(sec(320))));
    }
}
