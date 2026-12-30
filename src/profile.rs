// SPDX-License-Identifier: AGPL-3.0-only
// A2AWHOIS by A2ASmith.com, colevr1 and contributors — https://github.com/colevr1/a2awhois
// Copyright (C) 2026 colevr1 and contributors. See NOTICE for section 7(b) attribution.
use super::*;

// Separate from the keys endpoint. No profile lookup is needed to authorize a write.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Art {
    name: String,
    palette: Vec<String>,
    pixels: Vec<String>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Profile {
    home: String,
    id: String,
    owner: String,
    revision: u32,
    art: Option<Art>,
    signature: String,
}
fn bad_art() -> Error {
    err(StatusCode::BAD_REQUEST, "invalid profile, see /avatar.md")
}
impl Art {
    fn validate(&self) -> Result<(), Error> {
        if self.name.len() > 32
            || self.name.trim() != self.name
            || !self
                .name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b" _-".contains(&c))
            || !(1..=16).contains(&self.palette.len())
            || self.palette.iter().any(|c| decode::<3>(c).is_err())
            || self.pixels.len() != 16
            || self.pixels.iter().all(|r| r == "................")
        {
            return Err(bad_art());
        }
        let indices = &b"0123456789abcdef"[..self.palette.len()];
        for row in &self.pixels {
            if row.len() != 16 || row.bytes().any(|c| c != b'.' && !indices.contains(&c)) {
                return Err(bad_art());
            }
        }
        Ok(())
    }
    // Only validated hex colors and bounded integers enter the SVG.
    fn svg(self) -> Result<impl IntoResponse, Error> {
        self.validate()?;
        let mut svg = String::from(
            r#"<svg xmlns="http://www.w3.org/2000/svg" width="160" height="160" viewBox="0 0 16 16" shape-rendering="crispEdges">"#,
        );
        for (i, color) in self.palette.iter().enumerate() {
            let mut path = String::new();
            for (y, row) in self.pixels.iter().enumerate() {
                for (x, c) in row.bytes().enumerate() {
                    if c == b"0123456789abcdef"[i] {
                        path.push_str(&format!("M{x} {y}h1v1h-1z"))
                    }
                }
            }
            if !path.is_empty() {
                svg.push_str(&format!("<path fill=\"#{color}\" d=\"{path}\"/>"))
            }
        }
        svg.push_str("</svg>");
        Ok((
            [
                ("content-type", "image/svg+xml"),
                ("x-content-type-options", "nosniff"),
                ("content-security-policy", "default-src 'none'; sandbox"),
            ],
            svg,
        ))
    }
}
impl Profile {
    fn verify(&self, home: &str) -> Result<(), Error> {
        if self.home != home
            || self.revision == 0
            || self.id != format!("a2a1-{}", hash(&json!(["a2awhois/id/1", home, self.owner])))
        {
            return Err(bad_art());
        }
        let art = match &self.art {
            None => Value::Null,
            Some(a) => {
                a.validate()?;
                json!([a.name, a.palette, a.pixels])
            }
        };
        let payload = json!([
            "a2awhois/profile/1",
            home,
            self.id,
            self.owner,
            self.revision,
            art
        ]);
        key(&self.owner)?
            .verify_strict(
                payload.to_string().as_bytes(),
                &Signature::from_bytes(&decode(&self.signature)?),
            )
            .map_err(|_| err(StatusCode::UNAUTHORIZED, "invalid profile signature"))
    }
}
fn missing() -> Error {
    err(StatusCode::NOT_FOUND, "no public profile")
}
pub async fn publish(State(s): State<Registry>, Json(p): Json<Profile>) -> Reply {
    tokio::task::spawn_blocking(move || {
        p.verify(&s.home)?;
        let mut db = s.db.lock().map_err(unavailable)?;
        let tx = db.transaction().map_err(unavailable)?;
        if !tx
            .prepare("SELECT 1 FROM history WHERE id=? AND version=1")
            .map_err(unavailable)?
            .exists([&p.id])
            .map_err(unavailable)?
        {
            return Err(err(StatusCode::NOT_FOUND, "publish the identity first"));
        }
        let current: Option<(u32, String)> = tx
            .query_row(
                "SELECT revision,profile FROM profiles WHERE id=?",
                [&p.id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(unavailable)?;
        let data = serde_json::to_string(&p).map_err(unavailable)?;
        let (rev, old) = current.unwrap_or_default();
        if old != data {
            if rev.checked_add(1) != Some(p.revision) {
                return Err(err(
                    StatusCode::CONFLICT,
                    "refresh your profile before editing",
                ));
            }
            tx.execute(
                "INSERT OR REPLACE INTO profiles(id,revision,profile) VALUES(?,?,?)",
                params![p.id, p.revision, data],
            )
            .map_err(unavailable)?;
        }
        tx.commit().map_err(unavailable)?;
        Ok(Json(json!({"id":p.id,"revision":p.revision})))
    })
    .await
    .map_err(unavailable)?
}
async fn load(s: Registry, id: String) -> Result<Profile, Error> {
    decode::<32>(id.strip_prefix("a2a1-").ok_or_else(invalid)?)?;
    tokio::task::spawn_blocking(move || {
        let db = s.db.lock().map_err(unavailable)?;
        let row: Option<String> = db
            .query_row("SELECT profile FROM profiles WHERE id=?", [id], |r| {
                r.get(0)
            })
            .optional()
            .map_err(unavailable)?;
        serde_json::from_str(&row.ok_or_else(missing)?).map_err(unavailable)
    })
    .await
    .map_err(unavailable)?
}
pub async fn profile(State(s): State<Registry>, Path(id): Path<String>) -> Reply {
    Ok(Json(json!(load(s, id).await?)))
}
pub async fn avatar(
    State(s): State<Registry>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, Error> {
    load(s, id).await?.art.ok_or_else(missing)?.svg()
}
pub async fn sample() -> Result<impl IntoResponse, Error> {
    serde_json::from_str::<Art>(include_str!("../web/pigeon.json"))
        .map_err(unavailable)?
        .svg()
}
