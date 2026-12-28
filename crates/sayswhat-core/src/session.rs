//! The commands of the window. The page asks by name with JSON, and gets JSON.

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::authority::{Authority, is_host};
use crate::browser::{self, Browser};
use crate::curl::curl;
use crate::filter::Filter;
use crate::har;
use crate::head::Fields;
use crate::media::{Media, UNPACKED, unpack};
use crate::places::Places;
use crate::proxy::{Edited, Engine, Release, Repeat, Scope};
use crate::rules::{Rule, Rules};
use crate::system::{self, Hold};
use crate::text::{visible, visible_bytes};
use crate::traffic::{Exchange, Kind, Message, Side, Source, State, Traffic, Version};
use crate::trust;
use crate::view::{Form, View};

/// A search in bodies goes on in the next call after this time.
const TURN: Duration = Duration::from_millis(80);
/// A page that waits for news asks again after this time.
const PATIENCE: Duration = Duration::from_secs(25);
/// The page hears of news at most this often.
const PACE: Duration = Duration::from_millis(100);
/// Bodies that stay laid out, for scrolling through them.
const VIEWS: usize = 4;
const PAGE: usize = 1000;
/// The largest body that can be changed by hand.
const EDITABLE: u64 = 8 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct Refused(String);

impl Refused {
    pub fn new(why: impl Into<String>) -> Self {
        Self(why.into())
    }
}

fn refused(why: impl std::fmt::Display) -> Refused {
    Refused(why.to_string())
}

type Answer = Result<Value, Refused>;

#[derive(Debug, Default)]
struct List {
    words: String,
    filter: Filter,
    /// The numbers that fit, in order.
    found: Vec<u64>,
    revision: u64,
    cleared: u64,
    /// Numbers whose bodies have to be searched still.
    left: Vec<u64>,
}

type ViewKey = (u64, u64, Side, Option<usize>, &'static str);

/// Everything the window works with.
#[derive(Debug)]
pub struct Session {
    engine: Arc<Engine>,
    places: Places,
    list: Mutex<List>,
    system: Mutex<Option<Hold>>,
    browser: Mutex<Option<Browser>>,
    views: Mutex<Vec<(ViewKey, Arc<View>)>>,
}

#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Column {
    #[default]
    Id,
    Method,
    Host,
    Path,
    Status,
    Type,
    Size,
    Time,
}

#[derive(Debug, Deserialize)]
struct ListQuestion {
    #[serde(default)]
    filter: String,
    #[serde(default)]
    column: Column,
    #[serde(default)]
    down: bool,
    from: usize,
    count: usize,
}

#[derive(Debug, Clone, Copy, Deserialize)]
struct WaitQuestion {
    revision: u64,
}

#[derive(Debug, Deserialize)]
struct Switch {
    on: bool,
}

#[derive(Debug, Deserialize)]
struct Device {
    address: IpAddr,
    allowed: bool,
}

#[derive(Debug, Deserialize)]
struct RenewQuestion {
    only: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct One {
    id: u64,
}

#[derive(Debug, Deserialize)]
struct BodyQuestion {
    id: u64,
    side: Side,
    /// The number of a message of a WebSocket.
    frame: Option<usize>,
    form: Form,
    from: usize,
    count: usize,
}

#[derive(Debug, Deserialize)]
struct FindQuestion {
    id: u64,
    side: Side,
    frame: Option<usize>,
    form: Form,
    from: usize,
    text: String,
}

#[derive(Debug, Deserialize)]
struct FrameQuestion {
    id: u64,
    from: usize,
    count: usize,
}

#[derive(Debug, Deserialize)]
struct CurlQuestion {
    id: u64,
    secrets: bool,
}

/// A request or an answer as a person typed it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Draft {
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub status: u16,
    pub headers: Vec<(String, String)>,
    /// Nothing when the body is not a text, or too large to change.
    pub body: Option<String>,
    #[serde(default)]
    pub http2: bool,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "do", rename_all = "lowercase")]
enum ReleaseQuestion {
    Go { id: u64 },
    Drop { id: u64 },
    Change { id: u64, draft: Draft },
}

#[derive(Debug, Deserialize)]
struct RulesQuestion {
    rules: Vec<Rule>,
}

#[derive(Debug, Deserialize)]
struct RepeatQuestion {
    /// The request it comes from, for a body that is not a text.
    id: Option<u64>,
    draft: Draft,
}

fn parse<T: DeserializeOwned>(question: Value) -> Result<T, Refused> {
    serde_json::from_value(question).map_err(refused)
}

fn no_such() -> Refused {
    refused("this request is not in the list any more")
}

impl Drop for Session {
    fn drop(&mut self) {
        self.close();
    }
}

/// The scheme, host and port of an address, in lower case.
fn origin(url: &str) -> String {
    let start = url.find("://").map_or(0, |at| at + 3);
    let end = url[start..].find('/').map_or(url.len(), |at| start + at);
    if start == 0 {
        return String::new();
    }
    url[..end].to_ascii_lowercase()
}

impl Session {
    /// Takes over a running proxy, and follows the rules that were kept.
    pub fn new(engine: Arc<Engine>, places: Places) -> Result<Self, Refused> {
        let session = Self {
            engine,
            places,
            list: Mutex::default(),
            system: Mutex::default(),
            browser: Mutex::default(),
            views: Mutex::default(),
        };
        system::recover(&session.places.state).map_err(refused)?;
        let path = session.rules_file();
        if path.exists() {
            session
                .engine
                .set_rules(Rules::load(&path).map_err(refused)?);
        }
        Ok(session)
    }

    pub fn engine(&self) -> &Arc<Engine> {
        &self.engine
    }

    pub fn places(&self) -> &Places {
        &self.places
    }

    fn rules_file(&self) -> PathBuf {
        self.places.config.join("rules.json")
    }

    fn traffic(&self) -> &Traffic {
        self.engine.traffic()
    }

    /// Does what the page asks for.
    pub async fn call(&self, name: &str, question: Value) -> Answer {
        match name {
            "state" => self.state(),
            "list" => self.list(&parse(question)?),
            "exchange" => self.exchange(parse::<One>(question)?.id),
            "body" => self.body(&parse(question)?),
            "find" => self.find(&parse(question)?),
            "frames" => self.frames(&parse(question)?),
            "draft" => self.draft(parse::<One>(question)?.id),
            "repeat" => self.repeat(parse(question)?).await,
            "release" => self.release(parse(question)?),
            "curl" => self.curl(&parse(question)?),
            "wait" => self.wait(parse(question)?).await,
            "clear" => {
                self.engine.holds().release_all();
                self.traffic().clear();
                Ok(Value::Null)
            }
            "rules" => Ok(json!(self.engine.rules().list())),
            "set_rules" => self.set_rules(parse(question)?),
            "set_scope" => {
                self.engine.set_scope(parse::<Scope>(question)?);
                Ok(Value::Null)
            }
            "setup" => self.setup(),
            "trust" => {
                let authority = self.engine.authority();
                trust::trust(&authority, &self.places.data).map_err(refused)?;
                self.setup()
            }
            "distrust" => {
                trust::distrust(&self.engine.authority()).map_err(refused)?;
                self.setup()
            }
            "renew" => self.renew(&parse::<RenewQuestion>(question)?.only),
            "system" => self.use_system(parse::<Switch>(question)?.on),
            "network" => self.use_network(parse::<Switch>(question)?.on).await,
            "allow" => {
                let Device { address, allowed } = parse(question)?;
                self.engine.allow(address, allowed);
                Ok(Value::Null)
            }
            "browser" => self.open_browser(),
            other => Err(refused(format!("there is no command {other}"))),
        }
    }

    /// What takes longer to find out than the state, and changes less.
    fn setup(&self) -> Answer {
        let authority = self.engine.authority();
        Ok(json!({
            "trusted": trust::is_trusted(&authority).map_err(refused)?,
            "card": authority.card().map_err(refused)?,
            "system": self.lock_system().is_some(),
            "browser": browser::find().is_some(),
            "network": self.engine.network().map(|address| address.to_string()),
        }))
    }

    fn lock_system(&self) -> std::sync::MutexGuard<'_, Option<Hold>> {
        self.system.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn use_system(&self, on: bool) -> Answer {
        let mut hold = self.lock_system();
        if on && hold.is_none() {
            *hold = Some(Hold::new(&self.places.state, self.engine.address()).map_err(refused)?);
        } else if !on && let Some(hold) = hold.take() {
            hold.end().map_err(refused)?;
        }
        Ok(Value::Null)
    }

    async fn use_network(&self, on: bool) -> Answer {
        if on {
            let address = own_address().ok_or_else(|| refused("this machine is in no network"))?;
            self.engine.join_network(address).await.map_err(refused)?;
        } else {
            self.engine.leave_network();
        }
        Ok(Value::Null)
    }

    fn open_browser(&self) -> Answer {
        let program = browser::find()
            .ok_or_else(|| refused("no Chrome, Chromium, Edge or Brave was found"))?;
        let key = self.engine.authority().leaf_key_hash();
        let started = Browser::start(&program, self.engine.address(), &key);
        let started =
            started.map_err(|error| refused(format!("{}: {error}", program.display())))?;
        // An earlier one ends here.
        *self.browser.lock().unwrap_or_else(PoisonError::into_inner) = Some(started);
        Ok(Value::Null)
    }

    /// Makes a new certificate in place of the old one, which leaves the list of the system first.
    fn renew(&self, only: &[String]) -> Answer {
        if let Some(wrong) = only
            .iter()
            .find(|host| !is_host(host) && host.parse::<IpAddr>().is_err())
        {
            return Err(refused(format!(
                "{} is not the name of a host",
                visible(wrong)
            )));
        }
        let old = self.engine.authority();
        if trust::is_left(&old).map_err(refused)? {
            trust::distrust(&old).map_err(refused)?;
        }
        Authority::remove(&self.places.data).map_err(refused)?;
        let authority = Authority::create(&self.places.data, only).map_err(refused)?;
        self.engine.set_authority(authority);
        self.setup()
    }

    /// Puts everything back before the program ends.
    pub fn close(&self) {
        self.engine.holds().release_all();
        // What fails here is done by the guard, or at the next start.
        _ = self.use_system(false);
        self.browser
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
    }

    /// Answers when there is something new after this revision, or after a while.
    async fn wait(&self, question: WaitQuestion) -> Answer {
        let mut changes = self.traffic().watch();
        let news = changes.wait_for(|revision| *revision > question.revision);
        _ = tokio::time::timeout(PATIENCE, news).await;
        tokio::time::sleep(PACE).await;
        Ok(json!(self.traffic().counts()))
    }

    fn state(&self) -> Answer {
        let card = self.engine.authority().card().map_err(refused)?;
        let mut held = Vec::new();
        self.traffic().visit(|row| {
            if matches!(row.state, State::Held(_)) {
                held.push(row.id);
            }
        });
        Ok(json!({
            "version": env!("CARGO_PKG_VERSION"),
            "system": std::env::consts::OS,
            "address": self.engine.address().to_string(),
            "network": self.engine.network().map(|address| address.to_string()),
            "devices": self.engine.devices(),
            "authority": card,
            "counts": self.traffic().counts(),
            "held": held,
            "system_proxy": self.lock_system().is_some(),
            "scope": &*self.engine.scope(),
            "rules": self.engine.rules().list().iter().filter(|rule| rule.on).count(),
        }))
    }

    fn list(&self, question: &ListQuestion) -> Answer {
        let traffic = self.traffic();
        let mut known = self.list.lock().unwrap_or_else(PoisonError::into_inner);
        let counts = traffic.counts();
        if known.words != question.filter || known.cleared != counts.cleared {
            let filter = Filter::new(&question.filter).map_err(refused)?;
            *known = List {
                words: question.filter.clone(),
                filter,
                cleared: counts.cleared,
                ..List::default()
            };
        }
        known.refresh(traffic);
        let found = &known.found;
        let mut sorted;
        let ids = if matches!(question.column, Column::Id) {
            found
        } else {
            sorted = sort(traffic, found, question.column);
            if question.down {
                sorted.reverse();
            }
            &sorted
        };
        let count = question.count.min(PAGE);
        let last = ids.len().saturating_sub(question.from);
        let wanted: Vec<u64> = if question.down && matches!(question.column, Column::Id) {
            ids[..last].iter().rev().take(count).copied().collect()
        } else {
            ids.iter()
                .skip(question.from)
                .take(count)
                .copied()
                .collect()
        };
        let rows: Vec<Value> = wanted
            .iter()
            .filter_map(|id| traffic.get(*id))
            .map(|row| summary(&row))
            .collect();
        Ok(json!({
            "from": question.from,
            "rows": rows,
            "found": ids.len(),
            "searching": known.left.len(),
            "counts": counts,
        }))
    }

    fn get(&self, id: u64) -> Result<Exchange, Refused> {
        self.traffic().get(id).ok_or_else(no_such)
    }

    fn exchange(&self, id: u64) -> Answer {
        let row = self.get(id)?;
        let mut shown = summary(&row);
        shown["url"] = visible(&row.url()).into();
        shown["times"] = json!(row.times);
        shown["tls"] = json!(row.tls.as_ref().map(|tls| json!({
            "version": tls.version,
            "cipher": tls.cipher,
            "subject": visible(&tls.subject),
            "issuer": visible(&tls.issuer),
            "until": tls.until,
        })));
        shown["server"] = json!(row.server.map(|server| server.to_string()));
        shown["client"] = json!(row.client.map(|client| client.to_string()));
        shown["rules"] = row
            .changed
            .iter()
            .map(|name| Value::from(visible(name)))
            .collect();
        shown["frames"] = row.frames.len().into();
        shown["frames_dropped"] = row.frames_dropped.into();
        shown["query"] = pairs(row.path.split_once('?').map_or("", |(_, query)| query));
        shown["request"] = self.message(&row.request)?;
        shown["answer"] = self.message(&row.answer)?;
        Ok(shown)
    }

    fn message(&self, message: &Message) -> Answer {
        let head = self.traffic().head(&message.head).map_err(refused)?;
        let first = visible_bytes(&head.first);
        let original = match &message.original {
            Some(stored) => {
                let head = self.traffic().head(stored).map_err(refused)?;
                json!({ "first": visible_bytes(&head.first), "fields": shown(&head.fields) })
            }
            None => Value::Null,
        };
        let trailers = match &message.trailers {
            Some(stored) => {
                let bytes = self.traffic().read(stored, usize::MAX).map_err(refused)?;
                visible_lines(&bytes)
            }
            None => Vec::new(),
        };
        Ok(json!({
            "first": first,
            "fields": shown(&head.fields),
            "original": original,
            "trailers": trailers,
            "cookies": cookies(&head.fields),
            "size": message.body.length,
            "kept": message.body.kept,
            "coding": visible(&head.fields.text("content-encoding")),
        }))
    }

    fn view(
        &self,
        id: u64,
        side: Side,
        frame: Option<usize>,
        form: Form,
    ) -> Result<Arc<View>, Refused> {
        let row = self.get(id)?;
        let message = match side {
            Side::Request => &row.request,
            Side::Answer => &row.answer,
        };
        let stored = match frame {
            Some(at) => &row.frames.get(at).ok_or_else(no_such)?.body,
            None => &message.body,
        };
        let name = match form {
            Form::Readable => "readable",
            Form::Plain => "plain",
            Form::Bytes => "bytes",
        };
        let key = (id, stored.kept, side, frame, name);
        let mut views = self.views.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((_, view)) = views.iter().find(|(known, _)| *known == key) {
            return Ok(Arc::clone(view));
        }
        let fields = self.traffic().head(&message.head).map_err(refused)?.fields;
        let body = self.traffic().read(stored, usize::MAX).map_err(refused)?;
        let mut view = if frame.is_some() {
            View::new(body, "", "", "", form)
        } else {
            let (packed, inner) = (
                fields.text("content-encoding"),
                fields.text("grpc-encoding"),
            );
            View::new(body, &message.media, &packed, &inner, form)
        };
        if stored.is_cut() && row.kind == Kind::Http {
            view.problem = Some("only the first part was kept".into());
        }
        let view = Arc::new(view);
        views.insert(0, (key, Arc::clone(&view)));
        views.truncate(VIEWS);
        Ok(view)
    }

    fn body(&self, question: &BodyQuestion) -> Answer {
        let view = self.view(question.id, question.side, question.frame, question.form)?;
        Ok(json!(view.part(question.from, question.count.min(PAGE))))
    }

    fn find(&self, question: &FindQuestion) -> Answer {
        let view = self.view(question.id, question.side, question.frame, question.form)?;
        let text = question.text.to_lowercase();
        Ok(json!(if text.is_empty() {
            None
        } else {
            view.find(&text, question.from)
        }))
    }

    /// An image with one of the types that a page may show, or nothing.
    pub fn image(&self, id: u64, side: Side) -> Option<(&'static str, Vec<u8>)> {
        let row = self.traffic().get(id)?;
        let message = match side {
            Side::Request => &row.request,
            Side::Answer => &row.answer,
        };
        let body = self.unpacked(message)?;
        match Media::of(&message.media, &body) {
            Media::Image(kind) => Some((kind, body)),
            _ => None,
        }
    }

    /// The body as it can be saved, without its coding.
    pub fn unpacked_body(&self, id: u64, side: Side) -> Option<Vec<u8>> {
        let row = self.traffic().get(id)?;
        self.unpacked(match side {
            Side::Request => &row.request,
            Side::Answer => &row.answer,
        })
    }

    fn unpacked(&self, message: &Message) -> Option<Vec<u8>> {
        let packed = self
            .traffic()
            .head(&message.head)
            .ok()?
            .fields
            .text("content-encoding");
        let body = self.traffic().read(&message.body, usize::MAX).ok()?;
        Some(unpack(&packed, body, UNPACKED).bytes)
    }

    fn frames(&self, question: &FrameQuestion) -> Answer {
        let row = self.get(question.id)?;
        let mut shown = Vec::new();
        for (at, frame) in row
            .frames
            .iter()
            .enumerate()
            .skip(question.from)
            .take(question.count.min(PAGE))
        {
            let start = self.traffic().read(&frame.body, 300).map_err(refused)?;
            shown.push(json!({
                "at": at,
                "sent": frame.from_client,
                "kind": frame.kind,
                "time": frame.at,
                "size": frame.body.length,
                "start": if frame.kind == crate::traffic::FrameKind::Binary { crate::authority::hex(&start[..start.len().min(60)], " ") } else { visible_bytes(&start) },
            }));
        }
        Ok(json!({ "from": question.from, "total": row.frames.len(), "frames": shown }))
    }

    fn draft(&self, id: u64) -> Answer {
        let row = self.get(id)?;
        let side = if row.state == State::Held(Side::Answer) {
            &row.answer
        } else {
            &row.request
        };
        Ok(json!(self.draft_of(&row, side)?))
    }

    fn draft_of(&self, row: &Exchange, message: &Message) -> Result<Draft, Refused> {
        let fields = self.traffic().head(&message.head).map_err(refused)?.fields;
        let body = if message.body.length > EDITABLE || message.body.is_cut() {
            None
        } else {
            let body = self.unpacked(message).ok_or_else(no_such)?;
            String::from_utf8(body)
                .ok()
                .filter(|text| !text.contains('\0'))
        };
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
        Ok(Draft {
            method: row.method.to_string(),
            url: row.url(),
            status: row.status,
            headers: fields
                .0
                .iter()
                .map(|field| (text(&field.name), text(&field.value)))
                .collect(),
            body,
            http2: row.version == Version::Http2,
        })
    }

    async fn repeat(&self, question: RepeatQuestion) -> Answer {
        let draft = question.draft;
        let (mut headers, mut body) = (draft.headers, draft.body.map(String::into_bytes));
        if let (None, Some(id)) = (&body, question.id) {
            let row = self.get(id)?;
            if row.request.body.is_cut() {
                return Err(refused(
                    "the body was not kept whole, so it cannot be sent again",
                ));
            }
            body = Some(
                self.traffic()
                    .read(&row.request.body, usize::MAX)
                    .map_err(refused)?,
            );
        } else {
            // A body from the editor has no coding.
            headers.retain(|(name, _)| !name.eq_ignore_ascii_case("content-encoding"));
        }
        let repeat = Repeat {
            method: draft.method,
            url: draft.url,
            headers,
            body: body.unwrap_or_default(),
            http2: draft.http2,
        };
        self.engine
            .repeat(repeat)
            .await
            .map(Value::from)
            .map_err(refused)
    }

    fn release(&self, question: ReleaseQuestion) -> Answer {
        let (id, release) = match question {
            ReleaseQuestion::Go { id } => (id, Release::Go),
            ReleaseQuestion::Drop { id } => (id, Release::Drop),
            ReleaseQuestion::Change { id, draft } => {
                let row = self.get(id)?;
                (id, Release::Change(Box::new(self.edited(&row, draft)?)))
            }
        };
        if self.engine.holds().release(id, release) {
            Ok(Value::Null)
        } else {
            Err(refused("this request does not wait any more"))
        }
    }

    fn edited(&self, row: &Exchange, draft: Draft) -> Result<Edited, Refused> {
        let of_answer = row.state == State::Held(Side::Answer);
        let message = if of_answer { &row.answer } else { &row.request };
        for (name, value) in &draft.headers {
            let bare = name.strip_prefix(':').unwrap_or(name);
            if !crate::head::is_name(bare.as_bytes()) || !crate::head::is_value(value.as_bytes()) {
                return Err(refused(format!("header {} is not valid", visible(name))));
            }
        }
        // An untouched body goes on as it came, with its coding.
        let before = self.draft_of(row, message)?;
        let body = draft
            .body
            .filter(|body| before.body.as_ref() != Some(body))
            .map(String::into_bytes);
        let line = if of_answer {
            None
        } else {
            if origin(&draft.url) != origin(&row.url()) {
                return Err(refused(
                    "the scheme, host or port of the address cannot be changed here. Only the path and the query can. Send the request again from the changed address instead",
                ));
            }
            let start = draft.url.find("://").map_or(0, |at| at + 3);
            let path = draft.url[start..]
                .find('/')
                .map_or("/", |at| &draft.url[start + at..]);
            if !crate::head::is_name(draft.method.as_bytes())
                || path.bytes().any(|byte| byte <= b' ' || byte == 0x7f)
            {
                return Err(refused("the method or the address is not valid"));
            }
            Some((draft.method, path.to_owned()))
        };
        if of_answer && !(200..=599).contains(&draft.status) {
            return Err(refused("the status is not between 200 and 599"));
        }
        Ok(Edited {
            line,
            status: of_answer.then_some(draft.status),
            headers: draft.headers,
            body,
        })
    }

    fn curl(&self, question: &CurlQuestion) -> Answer {
        let row = self.get(question.id)?;
        let fields = self
            .traffic()
            .head(&row.request.head)
            .map_err(refused)?
            .fields;
        let body = self
            .traffic()
            .read(&row.request.body, usize::MAX)
            .map_err(refused)?;
        Ok(json!(curl(&row, &fields, &body, !question.secrets)))
    }

    fn set_rules(&self, question: RulesQuestion) -> Answer {
        let rules = Rules::new(question.rules).map_err(refused)?;
        let text = rules.to_json().map_err(refused)?;
        write_private(&self.rules_file(), &text)
            .map_err(|error| refused(format!("the rules could not be kept: {error}")))?;
        self.engine.set_rules(rules);
        Ok(Value::Null)
    }

    /// Writes what the filter finds to a file.
    pub fn save_har(
        &self,
        path: &std::path::Path,
        words: &str,
        secrets: har::Secrets,
    ) -> Result<har::Written, Refused> {
        let filter = Filter::new(words).map_err(refused)?;
        let mut wanted = Vec::new();
        self.traffic().visit(|row| {
            if filter.fits(row) {
                wanted.push(row.id);
            }
        });
        if filter.reads() {
            wanted.retain(|id| {
                self.traffic()
                    .get(*id)
                    .is_some_and(|row| filter.fits_stored(&row, self.traffic()))
            });
        }
        let fits = |row: &Exchange| wanted.binary_search(&row.id).is_ok();
        har::write_file(self.traffic(), &fits, path, secrets).map_err(refused)
    }

    pub fn load_har(&self, path: &std::path::Path) -> Result<har::Loaded, Refused> {
        har::load(self.traffic(), path).map_err(refused)
    }
}

/// The address of this machine in its network. Asking for the way there sends nothing.
fn own_address() -> Option<IpAddr> {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("192.0.2.1:9").ok()?;
    let address = socket.local_addr().ok()?.ip();
    (!address.is_loopback() && !address.is_unspecified()).then_some(address)
}

/// Writes a file at once, readable by its owner only.
pub fn write_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let directory = path.parent().unwrap_or(std::path::Path::new("."));
    crate::authority::private_directory(directory)?;
    let mut file = tempfile::NamedTempFile::new_in(directory)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|error| error.error)?;
    Ok(())
}

impl List {
    /// Looks at everything that changed since the last time.
    fn refresh(&mut self, traffic: &Traffic) {
        let mut first = u64::MAX;
        let since = self.revision;
        let mut newest = since;
        let mut changed = Vec::new();
        traffic.visit(|row| {
            first = first.min(row.id);
            if row.revision > since {
                newest = newest.max(row.revision);
                changed.push((row.id, self.filter.fits(row)));
            }
        });
        self.revision = newest;
        let gone = self.found.partition_point(|id| *id < first);
        self.found.drain(..gone);
        if self.filter.reads() {
            for (id, fits) in changed {
                if fits {
                    if self.left.binary_search(&id).is_err() {
                        let at = self.left.partition_point(|other| *other < id);
                        self.left.insert(at, id);
                    }
                } else {
                    self.set(id, false);
                }
            }
            let clock = Instant::now();
            let mut done = 0;
            for id in self.left.clone() {
                let fits = traffic
                    .get(id)
                    .is_some_and(|row| self.filter.fits_stored(&row, traffic));
                self.set(id, fits);
                done += 1;
                if clock.elapsed() > TURN {
                    break;
                }
            }
            self.left.drain(..done);
        } else {
            for (id, fits) in changed {
                self.set(id, fits);
            }
        }
    }

    fn set(&mut self, id: u64, fits: bool) {
        match (self.found.binary_search(&id), fits) {
            (Err(at), true) => self.found.insert(at, id),
            (Ok(at), false) => _ = self.found.remove(at),
            _ => {}
        }
    }
}

fn sort(traffic: &Traffic, found: &[u64], column: Column) -> Vec<u64> {
    let mut texts: Vec<(Box<str>, u64)> = Vec::new();
    let mut numbers: Vec<(u64, u64)> = Vec::new();
    let mut at = 0;
    traffic.visit(|row| {
        while found.get(at).is_some_and(|id| *id < row.id) {
            at += 1;
        }
        if found.get(at) != Some(&row.id) {
            return;
        }
        let number = match column {
            Column::Method => return texts.push((row.method.clone(), row.id)),
            Column::Host => return texts.push((row.host.clone(), row.id)),
            Column::Path => return texts.push((row.path.clone(), row.id)),
            Column::Type => return texts.push((row.answer.media.clone(), row.id)),
            Column::Id => row.id,
            Column::Status => u64::from(row.status),
            Column::Size => row.answer.body.length,
            Column::Time => u64::from(row.times.done.unwrap_or_else(|| row.elapsed()).to_bits()),
        };
        numbers.push((number, row.id));
    });
    texts.sort();
    numbers.sort_unstable();
    let texts = texts.into_iter().map(|(_, id)| id);
    texts.chain(numbers.into_iter().map(|(_, id)| id)).collect()
}

/// What the list shows of an exchange.
fn summary(row: &Exchange) -> Value {
    let media = row
        .answer
        .media
        .split(';')
        .next()
        .unwrap_or_default()
        .trim();
    let scheme = match (row.kind, row.scheme) {
        (Kind::WebSocket, "https") => "wss",
        (Kind::WebSocket, _) => "ws",
        (_, scheme) => scheme,
    };
    let host = row
        .origin()
        .split_once("://")
        .map_or_default(|(_, host)| host.to_owned());
    json!({
        "id": row.id,
        "started": row.started,
        "kind": row.kind,
        "source": if row.source == Source::Client { "client" } else if row.source == Source::Repeat { "repeat" } else { "file" },
        "method": visible(&row.method),
        "scheme": scheme,
        "host": visible(&host),
        "path": visible(&row.path),
        "version": row.version,
        "status": row.status,
        "state": match &row.state {
            State::Active => json!({ "is": "active" }),
            State::Held(side) => json!({ "is": "held", "side": side }),
            State::Done => json!({ "is": "done" }),
            State::Failed(why) => json!({ "is": "failed", "why": visible(why) }),
        },
        "media": visible(media),
        "sent": row.request.body.length,
        "size": row.answer.body.length,
        "time": row.times.done.unwrap_or_else(|| row.elapsed()),
        "changed": !row.changed.is_empty(),
    })
}

fn shown(fields: &Fields) -> Vec<(String, String)> {
    fields
        .0
        .iter()
        .map(|field| (visible_bytes(&field.name), visible_bytes(&field.value)))
        .collect()
}

fn visible_lines(bytes: &[u8]) -> Vec<(String, String)> {
    let text = String::from_utf8_lossy(bytes);
    let pairs = text.lines().filter_map(|line| line.split_once(':'));
    pairs
        .map(|(name, value)| {
            (
                visible(name).into_owned(),
                visible(value.trim()).into_owned(),
            )
        })
        .collect()
}

fn pairs(query: &str) -> Value {
    let plain =
        |text: &str| visible(&crate::redact::unpercent(&text.replace('+', " "))).into_owned();
    let pairs = query.split('&').filter(|pair| !pair.is_empty());
    pairs
        .map(|pair| pair.split_once('=').unwrap_or((pair, "")))
        .map(|(name, value)| json!([plain(name), plain(value)]))
        .collect()
}

/// Name, value and the rest of every cookie.
fn cookies(fields: &Fields) -> Value {
    let one = |pair: &str, rest: &str| {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        json!([
            visible(name.trim()),
            visible(value.trim()),
            visible(rest.trim())
        ])
    };
    let mut all = Vec::new();
    for value in fields.all("cookie") {
        let text = String::from_utf8_lossy(value).into_owned();
        all.extend(
            text.split(';')
                .filter(|pair| !pair.trim().is_empty())
                .map(|pair| one(pair, "")),
        );
    }
    for value in fields.all("set-cookie") {
        let text = String::from_utf8_lossy(value).into_owned();
        let (pair, rest) = text.split_once(';').unwrap_or((&text, ""));
        all.push(one(pair, rest));
    }
    all.into()
}
