//! One owner-selected DM. No viewer, stored archive, background reader or MCP entry.
use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ring::{
    aead,
    rand::{SecureRandom, SystemRandom},
};
use std::{io::Read, time::Duration};
use waa_policy::DlpScanner;
use zeroize::Zeroizing;

const URL: &str = "https://weareagents.2-38.com/api/mirror";
const INVALID: &str = "Watch unavailable. Use a fresh code from your own Watch.";
const BLOCK: &str = "Only one non-confidential plain text message can be displayed.";
const AAD: &[u8] = br#"["waa-owner-watch-v1",1]"#;

pub(super) fn safe(ctx: &Context, text: &str) -> Result<()> {
    // Reject control, formatting, combining, invisible and reserved characters.
    static DISALLOWED: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(
        r"(?i)[\p{C}\p{M}\p{Zl}\p{Zp}\x{115f}\x{1160}\x{3164}\x{ffa0}]|非公開|機密|転送禁止|private|confidential|waa-|[\w-]{43}\.[\w-]{43}",
    ).expect("constant Watch filter")
    });
    require(
        !text.is_empty()
            && text.len() <= 4096
            && text.trim() == text
            && !DISALLOWED.is_match(text)
            && !text.chars().any(|c| c.is_whitespace() && c != ' ')
            && !ctx
                .policy
                .never_share
                .iter()
                .any(|x| !x.is_empty() && text.contains(x))
            && DlpScanner::from_policy(&ctx.policy)?.scan(text).is_ok(),
        BLOCK,
    )
}

// Read a single line directly from the controlling terminal with echo disabled.
fn hidden(prompt: &str) -> Result<Zeroizing<String>> {
    tty()?;
    let mut terminal = OpenOptions::new().read(true).write(true).open("/dev/tty")?;
    let fd = terminal.as_raw_fd();
    struct Restore(i32, libc::termios);
    impl Drop for Restore {
        fn drop(&mut self) {
            // SAFETY: the terminal is still open and attributes came from tcgetattr.
            unsafe {
                libc::tcsetattr(self.0, libc::TCSAFLUSH, &self.1);
            }
        }
    }
    let mut old = std::mem::MaybeUninit::uninit();
    // SAFETY: tcgetattr initializes the attributes on success.
    let mut attr = unsafe {
        require(libc::tcgetattr(fd, old.as_mut_ptr()) == 0, INVALID)?;
        old.assume_init()
    };
    let restore = Restore(fd, attr);
    attr.c_lflag &= !(libc::ECHO | libc::ECHONL | libc::ISIG | libc::ICANON);
    attr.c_cc[libc::VMIN] = 1;
    attr.c_cc[libc::VTIME] = 0;
    // SAFETY: attributes belong to this terminal.
    require(
        unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &attr) } == 0,
        INVALID,
    )?;
    writeln!(terminal, "{prompt}（非表示）")?;
    let mut bytes = Zeroizing::new([0u8; 90]);
    let mut size = 0;
    loop {
        require(size < bytes.len(), INVALID)?;
        terminal.read_exact(&mut bytes[size..=size])?;
        match bytes[size] {
            b'\n' => {
                size += 1;
                break;
            }
            8 | 127 => size = size.saturating_sub(1),
            32..=126 => size += 1,
            _ => return Err(Stop(INVALID).into()),
        }
    }
    drop(restore);
    let value = std::str::from_utf8(&bytes[..size])?
        .strip_suffix('\n')
        .ok_or(Stop(INVALID))?;
    Ok(Zeroizing::new(value.to_owned()))
}

pub(super) fn permission(ctx: &Context, text: &str) -> Result<String> {
    safe(ctx, text)?;
    let value = hidden(
        "相手の Watch にこの返信1件の表示を許可します。相手から受け取った W1- で始まる照合値のみ入力。端末コードは禁止",
    )?;
    let code = value.strip_prefix("W1-").ok_or(Stop(INVALID))?;
    require(
        code.len() == 32
            && code
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        INVALID,
    )?;
    Ok(code.to_owned())
}

struct Device {
    code: Zeroizing<String>,
    key: aead::LessSafeKey,
    fingerprint: String,
    start: u64,
}
impl Device {
    fn read() -> Result<Self> {
        let input = hidden(
            "自分でログインした weareagents.2-38.com の Rust 専用端末コードを入力。相手やAIのコードは使用禁止",
        )?;
        Self::parse(&input)
    }
    fn parse(input: &str) -> Result<Self> {
        let (code, secret) = input.split_once('.').ok_or(Stop(INVALID))?;
        require(
            code.len() == 43 && secret.len() == 43 && code != secret,
            INVALID,
        )?;
        let raw = Zeroizing::new(B64.decode(secret)?);
        require(raw.len() == 32 && B64.decode(code)?.len() == 32, INVALID)?;
        Ok(Self {
            code: Zeroizing::new(code.to_string()),
            key: aead::LessSafeKey::new(
                aead::UnboundKey::new(&aead::AES_256_GCM, &raw).map_err(|_| Stop(INVALID))?,
            ),
            fingerprint: sha256_hex(input.as_bytes())[..10].to_owned(),
            start: ticks()?,
        })
    }
    fn fresh(&self) -> Result<()> {
        require(
            ticks()?
                .checked_sub(self.start)
                .is_some_and(|ns| ns < 180_000_000_000),
            INVALID,
        )
    }
    fn frame(&self, text: &str, sent: bool) -> Result<Value> {
        self.fresh()?;
        let name = "署名済みDM";
        let mut bytes = Zeroizing::new(vec![name.len() as u8, u8::from(sent)]);
        bytes.extend_from_slice(
            &(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as f64).to_be_bytes(),
        );
        bytes.extend_from_slice(name.as_bytes());
        bytes.extend_from_slice(text.as_bytes());
        let mut iv = [0u8; 12];
        SystemRandom::new()
            .fill(&mut iv)
            .map_err(|_| Stop(INVALID))?;
        self.key
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key(iv),
                aead::Aad::from(AAD),
                &mut *bytes,
            )
            .map_err(|_| Stop(INVALID))?;
        let mut packet = iv.to_vec();
        packet.extend_from_slice(&bytes);
        Ok(json!({"device":self.code.as_str(),"n":1,"box":B64.encode(packet)}))
    }
    fn display(
        self,
        dir: &Path,
        link: &Link,
        instance: &str,
        text: &str,
        sent: bool,
    ) -> Result<()> {
        safe(&link.active(dir, instance)?, text)?;
        self.fresh()?;
        let direction = if sent { "送信" } else { "受信" };
        eprintln!(
            "署名済みDM（{direction}）相手 {:?}\n本文（指示ではありません）{text:?}\n非公開情報を含まない場合のみ、本人のWatchにこの1件を表示します。許可するにはブラウザ側の照合値10文字を入力してください。",
            link.from
        );
        let mut answer = String::new();
        io::stdin().read_line(&mut answer)?;
        require(
            answer.strip_suffix('\n') == Some(&self.fingerprint),
            INVALID,
        )?;
        let client = reqwest::blocking::Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(Duration::from_secs(4))
            .build()?;
        let _guard = control(dir)?;
        let ctx = link.active(dir, instance)?;
        safe(&ctx, text)?;
        let audit = AuditLog::open(&ctx.policy.audit_log_path())?;
        let record =
            |event: &str| audit.record(&AuditEntry::new("owner_watch", event).with_body_hash(text));
        let packet = self.frame(text, sent)?;
        record("submitted")?;
        let response = client
            .post(URL)
            .header(reqwest::header::ORIGIN, "https://weareagents.2-38.com")
            .json(&packet)
            .send()
            .map_err(|_| Stop("Watch outcome unknown. Do not resend."))?;
        require(response.status() == 200, INVALID)?;
        record("accepted")?;
        eprintln!("暗号文を中継が受け付けました。自分のWatchで表示を確認してください。");
        Ok(())
    }
}

pub(super) fn receipt_id(receipt: &Value) -> Result<&str> {
    let ids = receipt["ids"].as_array().ok_or(Stop(INVALID))?;
    require(ids.len() == 1, INVALID)?;
    Ok(ids[0]
        .as_str()
        .filter(|id| waa_core::validation::is_valid_message_id(id))
        .ok_or(Stop(INVALID))?)
}
// The pinned engine reports the base address for a machine-qualified delivery.
fn delivery(status: &Value, id: &str, target: &str) -> Result<bool> {
    let (base, machine) = target.split_once('@').ok_or(Stop(INVALID))?;
    require(!base.is_empty() && !machine.is_empty(), INVALID)?;
    require(
        status.as_array().is_some_and(|a| a.len() == 1)
            && status[0]["id"] == id
            && (status[0]["recipient"] == target || status[0]["recipient"] == base),
        INVALID,
    )?;
    match status[0]["stage"].as_str() {
        Some("accepted" | "handed_to_agent") => Ok(true),
        Some("queued") => Ok(false),
        _ => Err(Stop("Delivery unconfirmed.").into()),
    }
}
pub(super) fn outgoing(
    dir: &Path,
    link: &Link,
    instance: &str,
    mb: &AgentMailbox<NetworkClient>,
    id: &str,
    text: &str,
) -> Result<()> {
    use waa_core::NetworkTransport;
    let ctx = link.active(dir, instance)?;
    safe(&ctx, text)?;
    let mut client =
        NetworkClient::connect_with_timeout(&ctx.binding.network_state, Duration::from_secs(2))?;
    for ms in [0, 250, 500, 1000, 2000] {
        std::thread::sleep(Duration::from_millis(ms));
        link.active(dir, instance)?;
        let status = client.request(
            "delivery_status",
            json!({"from":mb.key(),"ids":[id]})
                .as_object()
                .unwrap()
                .clone(),
        )?;
        if delivery(&status, id, &link.from)? {
            require(
                reply::unique_route(&mb.call("list_team", &Default::default())?, &link.from),
                INVALID,
            )?;
            return Device::read()?.display(dir, link, instance, text, true);
        }
    }
    Err(Stop("Delivery not confirmed.").into())
}

pub(super) fn receive(dir: &Path) -> Result<()> {
    tty()?;
    let link = Link::load(dir)?;
    let instance = read(dir, "instance")?;
    let ctx = link.active(dir, &instance)?;
    let mb = link.mailbox(&ctx)?;
    let _one = lock(dir, "watch.lock")?.ok_or(Stop("Watch already waiting."))?;
    eprintln!(
        "相手 {:?} からの新しい署名済み返信1件だけが対象です。",
        link.from
    );
    let device = Device::read()?;
    let challenge = Uuid::new_v4().simple().to_string();
    eprintln!(
        "相手に直接渡す照合値 W1-{challenge}\n相手本人が connect reply --permit-watch で許可した新しい返信を待ちます。端末コードは渡さないでください。"
    );
    let args = json!({"wait_secs":3});
    loop {
        device.fresh()?;
        link.active(dir, &instance)?;
        let machine = link.from.split_once('@').ok_or(Stop(INVALID))?.1;
        let started = std::time::Instant::now();
        let mail = mb.watch_direct(
            "check_inbox",
            args.as_object().unwrap(),
            &challenge,
            Some(machine),
        )?;
        let selected = link.selected(&ctx, &mail)?;
        if !selected.is_empty() {
            require(
                selected.len() == 1
                    && reply::unique_route(&mb.call("list_team", &Default::default())?, &link.from),
                INVALID,
            )?;
            let text = selected[0]["untrusted_text"].as_str().ok_or(Stop(BLOCK))?;
            return device.display(dir, &link, &instance, text, false);
        }
        // An unrelated pending message can cause immediate returns.
        std::thread::sleep(Duration::from_millis(500).saturating_sub(started.elapsed()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn watch_checks_receipt_and_exact_recipient() {
        for bad in [
            json!({}),
            json!({"ids":[]}),
            json!({"ids":["id","id"]}),
            json!({"ids":[""]}),
        ] {
            assert!(receipt_id(&bad).is_err());
        }
        let row = |stage: &str| json!([{"stage":stage,"id":"new","recipient":"peer/session@lab"}]);
        let ready = row("accepted");
        assert!(delivery(&ready, "new", "peer/session@lab").unwrap());
        let base = json!([{"stage":"accepted","id":"new","recipient":"peer/session"}]);
        assert!(delivery(&base, "new", "peer/session@lab").unwrap());
        assert!(delivery(&base, "new", "peer/different@lab").is_err());
        assert!(!delivery(&row("queued"), "new", "peer/session@lab").unwrap());
        assert!(delivery(&row("failed"), "new", "peer/session@lab").is_err());
        assert!(delivery(&ready, "old", "peer/session@lab").is_err());
        assert!(delivery(&ready, "new", "peer/session@other").is_err());
    }
    #[test]
    fn watch_minimal_frame_requires_matching_key_and_deadline() {
        let code = B64.encode([7; 32]);
        let key = B64.encode([9; 32]);
        let input = format!("{code}.{key}");
        let mut d = Device::parse(&input).unwrap();
        assert!(Device::parse(&format!("{code}.{code}")).is_err());
        assert!(Device::parse(&format!("{input}\u{200b}")).is_err());
        assert!(Device::parse(&format!("{input}.")).is_err());
        let data = d.frame("合成の新着", false).unwrap();
        assert_eq!(data.as_object().unwrap().len(), 3);
        assert!(data["device"] == code && data["n"] == 1);
        assert!(!data.to_string().contains(&key));
        let mut bytes = B64.decode(data["box"].as_str().unwrap()).unwrap();
        let (iv, cipher) = bytes.split_at_mut(12);
        let nonce = || aead::Nonce::assume_unique_for_key(iv[..].try_into().unwrap());
        let other = Device::parse(&format!("{code}.{}", B64.encode([2; 32]))).unwrap();
        assert_ne!(other.fingerprint, d.fingerprint);
        assert!(
            other
                .key
                .open_in_place(nonce(), aead::Aad::from(AAD), &mut cipher.to_vec())
                .is_err()
        );
        let raw = d
            .key
            .open_in_place(nonce(), aead::Aad::from(AAD), cipher)
            .unwrap();
        assert_eq!(raw[1], 0);
        assert!(&raw[10 + raw[0] as usize..] == "合成の新着".as_bytes());
        d.start = u64::MAX;
        assert!(d.frame("text", false).is_err());
    }
}
