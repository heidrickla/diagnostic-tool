//! Scenario 14 of the end-to-end plan: a canary recovery key goes through the relay, and its 48
//! digits are searched for in everything the run stored. The search is a tool of its own, checked
//! against planted keys, so an empty result means the key was absent from places it can see.
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use support_wire::ids::SessionId;

use crate::harness::{Front, Seen};
use crate::rig::{run, Rig, LIMIT};

/// Eight six-digit groups, each a multiple of 11 below 720896, as a recovery key is.
pub const GROUPS: [&str; 8] = [
    "135795", "258016", "380237", "502458", "624679", "071973", "194194", "316415",
];

pub fn dashed() -> String {
    GROUPS.join("-")
}

pub fn contiguous() -> String {
    GROUPS.concat()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Form {
    Contiguous,
    Separated,
}

/// The groups in order with nothing between them, or with 1 to 4 bytes of ASCII that are neither
/// letters nor digits (a dash, a space, a line break) between any two.
fn follows(mut rest: &[u8]) -> Option<Form> {
    let mut form = Form::Contiguous;
    for group in &GROUPS[1..] {
        let group = group.as_bytes();
        if let Some(after) = rest.strip_prefix(group) {
            rest = after;
            continue;
        }
        let gap = (1..=4).find(|&n| {
            rest.len() > n
                && rest[..n]
                    .iter()
                    .all(|byte| byte.is_ascii() && !byte.is_ascii_alphanumeric())
                && rest[n..].starts_with(group)
        })?;
        rest = &rest[gap + group.len()..];
        form = Form::Separated;
    }
    Some(form)
}

fn scan(hay: &[u8]) -> Option<Form> {
    let first = GROUPS[0].as_bytes();
    (0..hay.len())
        .filter(|&at| hay[at..].starts_with(first))
        .find_map(|at| follows(&hay[at + first.len()..]))
}

/// The bytes as stored, without the zero bytes of UTF-16 text, and with JSON's escaped line
/// breaks as the characters they stand for: the key is looked for in each.
fn views(bytes: &[u8]) -> [Vec<u8>; 3] {
    let narrow = bytes.iter().copied().filter(|&byte| byte != 0).collect();
    let mut unescaped = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        match (bytes[at], bytes.get(at + 1)) {
            (b'\\', Some(b'r')) => unescaped.push(b'\r'),
            (b'\\', Some(b'n')) => unescaped.push(b'\n'),
            (b'\\', Some(b't')) => unescaped.push(b'\t'),
            (byte, _) => {
                unescaped.push(byte);
                at += 1;
                continue;
            }
        }
        at += 2;
    }
    [bytes.to_vec(), narrow, unescaped]
}

pub fn find(bytes: &[u8]) -> Option<Form> {
    views(bytes).iter().find_map(|view| scan(view))
}

/// Where to look.
pub enum Source {
    Bytes(Vec<u8>),
    File(PathBuf),
    /// Every file below a folder.
    Tree(PathBuf),
    /// A PDF's extracted text, whole and with its line breaks removed.
    Pdf(PathBuf),
    /// Files of one folder by name, written since `since`.
    Matching {
        dir: PathBuf,
        prefix: &'static str,
        suffix: &'static str,
        since: SystemTime,
    },
}

pub struct Searched {
    pub place: String,
    pub files: usize,
    pub bytes: usize,
    pub names: Vec<String>,
    pub hits: Vec<(String, Form)>,
}

impl Searched {
    fn new(place: &str) -> Searched {
        Searched {
            place: place.to_owned(),
            files: 0,
            bytes: 0,
            names: Vec::new(),
            hits: Vec::new(),
        }
    }

    fn look(&mut self, label: &str, bytes: &[u8]) {
        self.files += 1;
        self.bytes += bytes.len();
        self.names.push(label.to_owned());
        if let Some(form) = find(bytes) {
            self.hits.push((label.to_owned(), form));
        }
    }
}

fn walk(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk(&path, found);
        } else {
            found.push(path);
        }
    }
}

fn pdf_text(path: &Path) -> [String; 2] {
    let bytes = fs::read(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    let document = printpdf::PdfDocument::parse(&bytes, &Default::default(), &mut Vec::new())
        .unwrap_or_else(|error| {
            panic!(
                "{} is not a PDF the search can read: {error}",
                path.display()
            )
        });
    let text = document.extract_text().concat();
    [text.join("\n"), text.concat()]
}

pub fn search(place: &str, source: Source) -> Searched {
    let mut searched = Searched::new(place);
    match source {
        Source::Bytes(bytes) => searched.look(place, &bytes),
        Source::File(path) => {
            let bytes =
                fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
            searched.look(&path.display().to_string(), &bytes);
        }
        Source::Tree(dir) => {
            let mut files = Vec::new();
            walk(&dir, &mut files);
            for path in files {
                if let Ok(bytes) = fs::read(&path) {
                    let label = path
                        .strip_prefix(&dir)
                        .unwrap_or(&path)
                        .display()
                        .to_string();
                    searched.look(&label, &bytes);
                }
            }
        }
        Source::Pdf(path) => {
            for text in pdf_text(&path) {
                searched.look(&path.display().to_string(), text.as_bytes());
            }
            searched.files = 1;
        }
        Source::Matching {
            dir,
            prefix,
            suffix,
            since,
        } => {
            for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                let fresh = entry
                    .metadata()
                    .and_then(|meta| meta.modified())
                    .is_ok_and(|at| at >= since);
                if name.starts_with(prefix) && name.ends_with(suffix) && fresh {
                    if let Ok(bytes) = fs::read(entry.path()) {
                        searched.look(&name, &bytes);
                    }
                }
            }
        }
    }
    searched
}

/// One line per place: what was read and what was found.
pub fn coverage(searched: &[Searched]) -> String {
    searched
        .iter()
        .map(|place| {
            format!(
                "{}: {} file(s) {:?}, {} bytes, {} hit(s){}",
                place.place,
                place.files,
                &place.names[..place.names.len().min(8)],
                place.bytes,
                place.hits.len(),
                place
                    .hits
                    .iter()
                    .map(|(file, form)| format!(" [{file}: {form:?}]"))
                    .collect::<String>()
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn hits(searched: &[Searched]) -> Vec<String> {
    searched
        .iter()
        .flat_map(|place| {
            place
                .hits
                .iter()
                .map(|(file, form)| format!("{} ({file}, {form:?})", place.place))
        })
        .collect()
}

/// A PDF page with `text` on it, as a report's text is, for the search's own checks.
fn write_pdf(path: &Path, text: &str) {
    use printpdf::{
        BuiltinFont, Mm, Op, PdfDocument, PdfFontHandle, PdfPage, PdfSaveOptions, Point, Pt,
        TextItem,
    };
    let ops = vec![
        Op::StartTextSection,
        Op::SetTextCursor {
            pos: Point::new(Mm(10.0), Mm(280.0)),
        },
        Op::SetFont {
            font: PdfFontHandle::Builtin(BuiltinFont::Helvetica),
            size: Pt(10.0),
        },
        Op::ShowText {
            items: vec![TextItem::Text(text.to_owned())],
        },
        Op::EndTextSection,
    ];
    let bytes = PdfDocument::new("canary check")
        .with_pages(vec![PdfPage::new(Mm(210.0), Mm(297.0), ops)])
        .save(&PdfSaveOptions::default(), &mut Vec::new());
    fs::write(path, bytes).unwrap();
}

#[test]
fn the_search_finds_the_key_in_every_kind_of_place_it_covers() {
    let dir = crate::harness::scratch("canary-self");
    let (dashed, contiguous) = (dashed(), contiguous());
    let wide: Vec<u8> = dashed.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let tree = dir.join("data").join("store");
    fs::create_dir_all(&tree).unwrap();
    fs::write(
        tree.join("console.json"),
        format!("{{\"data\":\"x {dashed} y\"}}"),
    )
    .unwrap();
    fs::write(dir.join("relay.log"), format!("[relay] {contiguous}\n")).unwrap();
    fs::write(dir.join("journal.jsonl"), &wide).unwrap();
    fs::write(
        dir.join("browser.har"),
        format!("{{\"data\":\"{}\\r\\n{}\"}}", &dashed[..27], &dashed[28..]),
    )
    .unwrap();
    fs::write(
        dir.join("Diagnostic-Tool-crash-1.txt"),
        format!("note {dashed}"),
    )
    .unwrap();
    // The key as a report would print it, broken over two lines of the page.
    write_pdf(
        &dir.join("report.pdf"),
        &format!("{} {}", &dashed[..28], &dashed[28..]),
    );
    let since = SystemTime::now() - std::time::Duration::from_secs(60);
    let found = [
        search("relay data", Source::Tree(dir.join("data"))),
        search("relay log", Source::File(dir.join("relay.log"))),
        search("journal", Source::File(dir.join("journal.jsonl"))),
        search("har", Source::File(dir.join("browser.har"))),
        search(
            "crash notes",
            Source::Matching {
                dir: dir.clone(),
                prefix: "Diagnostic-Tool-crash-",
                suffix: ".txt",
                since,
            },
        ),
        search("report", Source::Pdf(dir.join("report.pdf"))),
        search(
            "bytes",
            Source::Bytes(format!("a{contiguous}b").into_bytes()),
        ),
    ];
    for place in &found {
        assert!(
            !place.hits.is_empty(),
            "no hit for the key planted in {}",
            place.place
        );
    }
    assert_eq!(found[1].hits[0].1, Form::Contiguous);
    assert_eq!(found[2].hits[0].1, Form::Separated, "UTF-16 text");
    assert_eq!(
        found[3].hits[0].1,
        Form::Separated,
        "a split over an escaped line break"
    );
    assert_eq!(found[6].hits[0].1, Form::Contiguous);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn the_search_passes_near_misses_and_unrelated_digits() {
    let mut other = GROUPS;
    other[4] = "624690";
    let samples = [
        other.join("-"),
        GROUPS[..7].join("-"),
        GROUPS.join("-").replace("-258016", "ab258016"),
        "0123456789".repeat(8),
        format!("{}-{}", GROUPS[..4].join("-"), "x".repeat(30)),
    ];
    for sample in &samples {
        assert_eq!(find(sample.as_bytes()), None, "{sample}");
    }
    assert_eq!(find(b""), None);
}

fn friend_to_relay(front: &Front) -> Vec<u8> {
    front
        .frames()
        .into_iter()
        .filter(|frame| frame.to_relay)
        .filter_map(|frame| match frame.seen {
            Seen::Text(text) => Some(text),
            Seen::Close(_) => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
        .into_bytes()
}

/// Runs the add-on's e2e spec in a browser that reaches the operator origin through the front.
async fn browser(rig: &Rig, session: SessionId, har: &Path) -> String {
    let browser_dir = crate::harness::rig_setting(
        "E2E_BROWSER_DIR",
        "the folder of the add-on's Playwright specs, with `npm ci` run there",
    );
    assert!(
        Path::new(&browser_dir).join("node_modules").is_dir(),
        "run `npm ci` in {browser_dir} first"
    );
    let channel = std::env::var("E2E_BROWSER_CHANNEL").unwrap_or_else(|_| "chrome".into());
    let mut command = std::process::Command::new("node");
    command
        .args([
            "node_modules/@playwright/test/cli.js",
            "test",
            "-c",
            "playwright.e2e.config.js",
        ])
        .current_dir(&browser_dir)
        .env("E2E_FRONT", rig.front.addr.to_string())
        .env("E2E_SPKI", &rig.front.spki_sha256)
        .env("E2E_TOKEN", rig.relay.token("valid"))
        .env("E2E_SESSION", session.to_hex())
        .env("E2E_CANARY", dashed())
        .env("E2E_HAR", har)
        .env("E2E_BROWSER_CHANNEL", channel);
    // The front runs on this runtime, so the browser is waited for off it.
    let output = tokio::task::spawn_blocking(move || command.output())
        .await
        .unwrap()
        .expect("node runs");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let shown = |text: &str| {
        text.replace(&dashed(), "[canary]")
            .replace(&contiguous(), "[canary]")
    };
    assert!(
        output.status.success(),
        "the browser spec failed:\n{}",
        shown(&text)
    );
    shown(&text)
}

/// Puts the canary into one searched place, to show the live search finds it there.
fn plant(place: &str, target: &Path) {
    use std::io::Write;
    let key = format!("PLANTED {}\n", dashed());
    if target.is_dir() {
        fs::write(target.join("planted.txt"), key).unwrap();
    } else {
        fs::OpenOptions::new()
            .append(true)
            .open(target)
            .unwrap_or_else(|error| panic!("{place}: {error}"))
            .write_all(key.as_bytes())
            .unwrap();
    }
}

/// The places the run stored things in. `E2E_CANARY_PLANT` names one to plant the key into first.
struct Stored {
    data: PathBuf,
    log: PathBuf,
    journal: PathBuf,
    report: PathBuf,
    har: Option<PathBuf>,
}

fn search_everything(
    stored: &Stored,
    front: &Front,
    since: SystemTime,
    extra: Vec<(String, Source)>,
) -> Vec<Searched> {
    if let Ok(place) = std::env::var("E2E_CANARY_PLANT") {
        let target = match place.as_str() {
            "relay_data" => stored.data.clone(),
            "relay_log" => stored.log.clone(),
            "journal" => stored.journal.clone(),
            "har" => stored.har.clone().expect("this run recorded no HAR"),
            other => panic!("E2E_CANARY_PLANT names no plantable place: {other}"),
        };
        plant(&place, &target);
    }
    let mut places = vec![
        ("relay data".to_owned(), Source::Tree(stored.data.clone())),
        ("relay log".to_owned(), Source::File(stored.log.clone())),
        (
            "report PDF text".to_owned(),
            Source::Pdf(stored.report.clone()),
        ),
        ("journal".to_owned(), Source::File(stored.journal.clone())),
        (
            "crash notes".to_owned(),
            Source::Matching {
                dir: diagnostics::report::documents_folder().expect("the Documents folder"),
                prefix: "Diagnostic-Tool-crash-",
                suffix: ".txt",
                since,
            },
        ),
        (
            "friend to relay frames".to_owned(),
            Source::Bytes(friend_to_relay(front)),
        ),
    ];
    if let Some(har) = &stored.har {
        places.push(("har".to_owned(), Source::File(har.clone())));
    }
    places.extend(extra);
    places
        .into_iter()
        .map(|(place, source)| search(&place, source))
        .collect()
}

#[test]
#[ignore = "needs E2E=1, WSL Debian, the t15-1 relay example, Chrome, and `npm ci` in the add-on's tests/browser"]
fn e2e_14_a_sealed_canary_key_is_forwarded_then_refused_and_found_in_no_stored_place() {
    run(async {
        let mut rig = Rig::start("14-canary").await;
        let since = SystemTime::now();
        let mut paired = rig.pair().await;
        let session = paired.session;
        paired.dash.subscribe(session, None).await;
        let har = rig.dir.join("browser.har");
        let spec = browser(&rig, session, &har).await;
        rig.evidence.note(format!("browser spec: {}", spec.trim()));

        // The wire: the browser's frame holds the sealed field only; the relay forwards it once;
        // the app refuses it as phase 1 specifies; the dashboard is told forwarded, then refused.
        let from_browser = rig.front.bodies_of("/operator/ws", true, "unlock_key");
        assert_eq!(from_browser.len(), 1, "unlock_key frames from the browser");
        let frame = &from_browser[0].1;
        let mut fields: Vec<_> = frame.as_object().unwrap().keys().cloned().collect();
        fields.sort();
        assert_eq!(
            fields,
            [
                "exec_id",
                "machine",
                "sealed",
                "session_id",
                "type",
                "volume"
            ],
            "the browser's frame carries a field beyond the sealed key"
        );
        assert!(find(frame.to_string().as_bytes()).is_none());
        let to_friend = rig.front.bodies_of("/friend/ws", false, "unlock_key");
        assert_eq!(to_friend.len(), 1, "unlock_key frames the relay forwarded");
        let acks = rig.front.bodies_of("/friend/ws", true, "unlock_ack");
        assert_eq!(acks.len(), 1);
        assert_eq!(acks[0].1["result"], "refused", "{}", acks[0].1);
        assert_eq!(acks[0].1["reason"], "no unlock engine in this build");
        let told: Vec<_> = rig
            .front
            .bodies_of("/operator/ws", false, "unlock_state")
            .into_iter()
            .filter(|(conn, _)| *conn == from_browser[0].0)
            .map(|(_, body)| body["delivery"].as_str().unwrap_or("").to_owned())
            .collect();
        rig.evidence
            .note(format!("the dashboard was told, in order: {told:?}"));
        assert_eq!(told, ["forwarded", "refused"]);

        // Everything the run stored.
        let out = rig.dir.join("out");
        fs::create_dir_all(&out).unwrap();
        let (journal, report) = (out.join("journal.jsonl"), out.join("report.pdf"));
        rig.friend.save("journal", &journal);
        rig.friend.save("report", &report);
        let data = out.join("relay");
        rig.relay.copy_data(&data);
        fs::write(out.join("relay.log"), rig.relay.log()).unwrap();
        let journal_text = fs::read_to_string(&journal).unwrap();
        assert!(
            journal_text.contains("bitlocker.unlock"),
            "the journal holds no row for the unlock: {journal_text}"
        );
        let stored = Stored {
            data: data.join("store"),
            log: out.join("relay.log"),
            journal,
            report,
            har: Some(har),
        };
        let found = search_everything(&stored, &rig.front, since, Vec::new());
        rig.evidence
            .note(format!("canary search coverage:\n{}", coverage(&found)));
        for place in &found {
            assert!(
                place.files >= 1 || place.place == "crash notes",
                "{} was not read",
                place.place
            );
        }
        assert!(
            found
                .iter()
                .any(|place| place.place == "har" && place.bytes > 10_000),
            "the HAR holds no page traffic"
        );
        assert!(
            hits(&found).is_empty(),
            "the canary key was found: {:?}",
            hits(&found)
        );
        // The HAR's socket entry holds the browser's frame, with a sealed field of three hex strings.
        let har_file = stored.har.as_ref().unwrap();
        let har: serde_json::Value = serde_json::from_slice(&fs::read(har_file).unwrap()).unwrap();
        let frames: Vec<serde_json::Value> = har["log"]["entries"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|entry| entry["_webSocketMessages"].as_array().into_iter().flatten())
            .filter(|message| message["type"] == "send")
            .filter_map(|message| serde_json::from_str(message["data"].as_str()?).ok())
            .collect();
        let unlock: Vec<_> = frames
            .iter()
            .filter(|frame| frame["body"]["type"] == "unlock_key")
            .collect();
        assert_eq!(unlock.len(), 1, "unlock_key frames in the HAR");
        let sealed = unlock[0]["body"]["sealed"]
            .as_object()
            .expect("a sealed field");
        let mut names: Vec<_> = sealed.keys().map(String::as_str).collect();
        names.sort();
        assert_eq!(names, ["ciphertext", "ephemeral", "nonce"]);
        assert!(
            sealed.values().all(|part| part
                .as_str()
                .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))),
            "the sealed field holds something other than hex"
        );
        rig.evidence.note(format!(
            "HAR: {} bytes, {} socket frames sent by the browser, one unlock_key whose key material is the sealed field only",
            fs::metadata(har_file).unwrap().len(),
            frames.len()
        ));
        rig.finish();
    });
}

/// The key's two halves, as a console prints them one second apart.
fn halves() -> (String, String) {
    (format!("{}-", GROUPS[..4].join("-")), GROUPS[4..].join("-"))
}

/// Types one console line and waits for its row to finish.
async fn type_line(dash: &mut crate::harness::Dashboard, session: SessionId, line: &str) {
    let n = crate::console::lines_so_far(dash, session);
    dash.type_text(session, &format!("{line}\r")).await;
    let row = crate::console::wait_line(dash, session, n, LIMIT, |row| row.state.is_final()).await;
    assert_eq!(
        row.state,
        support_wire::action::ActionState::Done,
        "{row:?}"
    );
}

/// Saves what the friend and the relay stored, for the search.
fn collect(rig: &mut Rig) -> Stored {
    let out = rig.dir.join("out");
    fs::create_dir_all(&out).unwrap();
    let (journal, report) = (out.join("journal.jsonl"), out.join("report.pdf"));
    rig.friend.save("journal", &journal);
    rig.friend.save("report", &report);
    let data = out.join("relay");
    rig.relay.copy_data(&data);
    fs::write(out.join("relay.log"), rig.relay.log()).unwrap();
    Stored {
        data: data.join("store"),
        log: out.join("relay.log"),
        journal,
        report,
        har: None,
    }
}

#[test]
#[ignore = "needs E2E=1, WSL Debian, the t15-1 relay example and an elevated harness"]
fn e2e_14_a_key_printed_in_two_halves_by_the_console_is_withheld_and_found_in_no_stored_place() {
    run(async {
        let mut rig = Rig::start_console("14-console-key").await;
        let since = SystemTime::now();
        let mut paired = rig.pair().await;
        let session = paired.session;
        rig.open_console(&mut paired.dash, session).await;
        let dash = &mut paired.dash;
        let (first, second) = halves();
        // Joined on one line, a second apart: the filter holds the first half until the second arrives.
        type_line(
            dash,
            session,
            &format!(
                "Write-Host -NoNewline '{first}'; Start-Sleep -Seconds 1; Write-Host '{second}'"
            ),
        )
        .await;
        dash.pump_for(std::time::Duration::from_secs(1)).await;
        let one_line = dash.console_text(session);
        rig.evidence.attach("console.txt", &one_line);
        assert!(
            one_line.contains("[recovery key withheld]"),
            "the filter left no mark where the key was printed"
        );
        // With Write-Output each half ends its line; the halves are separate output a second apart.
        type_line(
            dash,
            session,
            &format!("Write-Output '{first}'; Start-Sleep -Seconds 1; Write-Output '{second}'"),
        )
        .await;
        dash.pump_for(std::time::Duration::from_secs(1)).await;
        rig.evidence
            .note("both halves printed one second apart: on one line, then as two lines");

        let stored = collect(&mut rig);
        let rows = format!("{:?}", dash.logs[&session]).into_bytes();
        let found = search_everything(
            &stored,
            &rig.front,
            since,
            vec![
                (
                    "dashboard console text (one line)".into(),
                    Source::Bytes(one_line.into_bytes()),
                ),
                ("dashboard action rows".into(), Source::Bytes(rows)),
            ],
        );
        rig.evidence
            .note(format!("canary search coverage:\n{}", coverage(&found)));
        assert!(
            hits(&found).is_empty(),
            "the canary key reached a stored place: {:?}",
            hits(&found)
        );
        rig.finish();
    });
}

#[test]
#[ignore = "needs E2E=1, WSL Debian, the t15-1 relay example and an elevated harness"]
fn e2e_14_a_key_printed_by_write_output_in_two_halves_is_withheld_from_the_dashboard() {
    run(async {
        let mut rig = Rig::start_console("14-write-output").await;
        let mut paired = rig.pair().await;
        let session = paired.session;
        rig.open_console(&mut paired.dash, session).await;
        let dash = &mut paired.dash;
        let (first, second) = halves();
        type_line(
            dash,
            session,
            &format!("Write-Output '{first}'; Start-Sleep -Seconds 1; Write-Output '{second}'"),
        )
        .await;
        dash.pump_for(std::time::Duration::from_secs(1)).await;
        let text = dash.console_text(session);
        rig.evidence.attach("console.txt", &text);
        let found = [search(
            "dashboard console text",
            Source::Bytes(text.into_bytes()),
        )];
        assert!(
            hits(&found).is_empty(),
            "the key reached the dashboard: {:?}",
            hits(&found)
        );
        rig.finish();
    });
}
