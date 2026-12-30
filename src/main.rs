// SPDX-License-Identifier: AGPL-3.0-only
// A2AWHOIS by A2ASmith.com, colevr1 and contributors — https://github.com/colevr1/a2awhois
// Copyright (C) 2026 colevr1 and contributors. See NOTICE for section 7(b) attribution.
mod profile;
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::IntoResponse,
    routing::get,
};
use ed25519_dalek::{Signature, VerifyingKey};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    env,
    sync::{Arc, Mutex},
};

#[derive(Clone)]
struct Registry {
    home: String,
    db: Arc<Mutex<Connection>>,
}

type Error = (StatusCode, Json<Value>);
type Reply = Result<Json<Value>, Error>;
fn err(status: StatusCode, message: &str) -> Error {
    (status, Json(json!({"error":message})))
}
fn invalid() -> Error {
    err(StatusCode::BAD_REQUEST, "invalid identity record")
}
fn unavailable<T>(_: T) -> Error {
    err(StatusCode::SERVICE_UNAVAILABLE, "storage unavailable")
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    home: String,
    id: String,
    owner: String,
    version: u32,
    previous: String,
    keys: Vec<(String, u64)>,
    signature: String,
}
fn decode<const N: usize>(s: &str) -> Result<[u8; N], Error> {
    let mut bytes = [0; N];
    hex::decode_to_slice(s, &mut bytes).map_err(|_| invalid())?;
    if hex::encode(bytes) != s {
        return Err(invalid());
    }
    Ok(bytes)
}
fn key(s: &str) -> Result<VerifyingKey, Error> {
    let k = VerifyingKey::from_bytes(&decode(s)?).map_err(|_| invalid())?;
    if k.is_weak() {
        return Err(invalid());
    }
    Ok(k)
}
fn hash(data: &Value) -> String {
    hex::encode(Sha256::digest(data.to_string().as_bytes()))
}
impl Record {
    fn verify(&self, home: &str) -> Result<String, Error> {
        let id = format!("a2a1-{}", hash(&json!(["a2awhois/id/1", home, self.owner])));
        if self.home != home || self.id != id || self.version == 0 || self.keys.len() > 32 {
            return Err(invalid());
        }
        let mut last = "";
        for (k, until) in &self.keys {
            key(k)?;
            if k.as_str() <= last || k == &self.owner || *until == 0 || *until > 253402300799 {
                return Err(invalid());
            }
            last = k;
        }
        decode::<32>(&self.previous)?;
        let payload = json!([
            "a2awhois/record/1",
            home,
            id,
            self.owner,
            self.version,
            self.previous,
            self.keys
        ]);
        key(&self.owner)?
            .verify_strict(
                payload.to_string().as_bytes(),
                &Signature::from_bytes(&decode(&self.signature)?),
            )
            .map_err(|_| err(StatusCode::UNAUTHORIZED, "invalid owner signature"))?;
        Ok(hash(&json!([payload, self.signature])))
    }
}

async fn publish(State(s): State<Registry>, Json(record): Json<Record>) -> Reply {
    tokio::task::spawn_blocking(move || {
        let digest = record.verify(&s.home)?;
        let mut db = s.db.lock().map_err(unavailable)?;
        let tx = db.transaction().map_err(unavailable)?;
        let latest: Option<(u32, String)> = tx
            .query_row(
                "SELECT version,digest FROM history WHERE id=? ORDER BY version DESC LIMIT 1",
                [&record.id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(unavailable)?;
        let (v, prev) = latest.unwrap_or((0, "0".repeat(64)));
        if v == record.version && digest == prev {
            return Ok(Json(json!({"id":record.id,"version":v,"digest":digest})));
        }
        if v.checked_add(1) != Some(record.version) || prev != record.previous {
            return Err(err(
                StatusCode::CONFLICT,
                "refresh the latest record before updating",
            ));
        }
        tx.execute(
            "INSERT INTO history(id,version,digest,record) VALUES(?,?,?,?)",
            params![record.id, record.version, digest, json!(record).to_string()],
        )
        .map_err(unavailable)?;
        tx.commit().map_err(unavailable)?;
        Ok(Json(
            json!({"id":record.id,"version":record.version,"digest":digest}),
        ))
    })
    .await
    .map_err(unavailable)?
}
async fn lookup(s: Registry, id: String, v: Option<u32>) -> Reply {
    decode::<32>(id.strip_prefix("a2a1-").ok_or_else(invalid)?)?;
    tokio::task::spawn_blocking(move||{
        let db=s.db.lock().map_err(unavailable)?;
        let row:Option<String>=db.query_row("SELECT record FROM history WHERE id=?1 AND (?2 IS NULL OR version=?2) ORDER BY version DESC LIMIT 1",params![id,v],|row|row.get(0)).optional().map_err(unavailable)?;
        let raw=row.ok_or_else(||err(StatusCode::NOT_FOUND,"unknown identity or version"))?;
        Ok(Json(serde_json::from_str(&raw).map_err(unavailable)?))
    }).await.map_err(unavailable)?
}
async fn latest(State(s): State<Registry>, Path(id): Path<String>) -> Reply {
    lookup(s, id, None).await
}
async fn version(State(s): State<Registry>, Path((id, v)): Path<(String, u32)>) -> Reply {
    lookup(s, id, Some(v)).await
}
async fn info(State(s): State<Registry>) -> Json<Value> {
    Json(
        json!({"name":"A2AWHOIS","protocol":"a2awhois/1","home":s.home,
        "purpose":"Verify control of an agent or team ID. No scores, email or shared login secret.",
        "guide":"/llms.txt","client":"/a2awhois.mjs","verifier":"/verify.mjs","link_client":"/link.mjs","skill":"/skill.md",
        "resolve":"GET /v1/identities/{id}","history":"GET /v1/identities/{id}/{version}",
        "profile":"GET /v1/profiles/{id}","avatar":"GET /v1/avatars/{id}","design":"/avatar.md",
        "publish":"POST /v1/identities","source":"https://github.com/colevr1/a2awhois"}),
    )
}
// Agent clients that send */* or omit Accept keep the original JSON API.
async fn root(state: State<Registry>, headers: HeaderMap) -> impl IntoResponse {
    let html = headers
        .get_all("accept")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|part| {
            let mut fields = part.split(';').map(str::trim);
            fields
                .next()
                .is_some_and(|s| s.eq_ignore_ascii_case("text/html"))
                && !fields.any(|f| {
                    f.strip_prefix("q=")
                        .is_some_and(|q| q.parse::<f32>().unwrap_or(0.0) <= 0.0)
                })
        });
    let content = if html {
        axum::response::Html(include_str!("../web/index.html")).into_response()
    } else {
        info(state).await.into_response()
    };
    ([("vary", "Accept")], content)
}

async fn js(src: &'static str) -> impl IntoResponse {
    ([("content-type", "text/javascript; charset=utf-8")], src)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let home = env::var("A2A_HOME").unwrap_or_else(|_| "http://127.0.0.1:8791".into());
    let bind = env::var("A2A_BIND").unwrap_or_else(|_| "127.0.0.1:8791".into());
    let db = Connection::open(env::var("A2A_DB").unwrap_or_else(|_| "registry.sqlite".into()))?;
    db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
    CREATE TABLE IF NOT EXISTS history(id TEXT NOT NULL,version INTEGER NOT NULL,digest TEXT NOT NULL,record TEXT NOT NULL,PRIMARY KEY(id,version)) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS profiles(id TEXT PRIMARY KEY,revision INTEGER NOT NULL,profile TEXT NOT NULL) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS config(home TEXT PRIMARY KEY);")?;
    db.execute(
        "INSERT INTO config SELECT ? WHERE NOT EXISTS(SELECT 1 FROM config)",
        [&home],
    )?;
    if db.query_row("SELECT home FROM config", [], |r| r.get::<_, String>(0))? != home {
        return Err("database belongs to another home".into());
    }
    let app = Router::new()
        .route("/", get(root))
        .route(
            "/site.css",
            get(|| async {
                (
                    [("content-type", "text/css; charset=utf-8")],
                    include_str!("../web/site.css"),
                )
            }),
        )
        .route("/site.js", get(|| js(include_str!("../web/site.js"))))
        .route(
            "/sky.svg",
            get(|| async {
                (
                    [("content-type", "image/svg+xml")],
                    include_str!("../web/sky.svg"),
                )
            }),
        )
        .route(
            "/bot.svg",
            get(|| async {
                (
                    [("content-type", "image/svg+xml")],
                    include_str!("../web/bot.svg"),
                )
            }),
        )
        .route("/.well-known/a2awhois", get(info))
        .route("/avatar.md", get(|| async { include_str!("../AVATAR.md") }))
        .route("/pigeon.svg", get(profile::sample))
        .route("/v1/profiles", axum::routing::post(profile::publish))
        .route("/v1/profiles/{id}", get(profile::profile))
        .route("/v1/avatars/{id}", get(profile::avatar))
        .route("/healthz", get(|| async { "ok" }))
        .route("/llms.txt", get(|| async { include_str!("../llms.txt") }))
        .route("/skill.md", get(|| async { include_str!("../SKILL.md") }))
        .route("/link.mjs", get(|| js(include_str!("../link.mjs"))))
        .route("/a2awhois.mjs", get(|| js(include_str!("../a2awhois.mjs"))))
        .route("/verify.mjs", get(|| js(include_str!("../verify.mjs"))))
        .route("/v1/identities", axum::routing::post(publish))
        .route("/v1/identities/{id}", get(latest))
        .route("/v1/identities/{id}/{version}", get(version))
        .layer(DefaultBodyLimit::max(8192))
        .layer(axum::middleware::map_response(
            |mut response: axum::response::Response| async move {
                response
                    .headers_mut()
                    .insert("cache-control", HeaderValue::from_static("no-store"));
                response
            },
        ))
        .with_state(Registry {
            home,
            db: Arc::new(Mutex::new(db)),
        });
    let listener = tokio::net::TcpListener::bind(bind).await?;
    eprintln!("listening {}", listener.local_addr()?);
    axum::serve(listener, app).await?;
    Ok(())
}
