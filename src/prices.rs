//! Daily price lookup against Kassalapp (https://kassal.app/api) for the household's grocery items,
//! limited to chains that have a store near the household, with a good/normal/high verdict per item.
//!
//! Kassalapp prices are per chain, not per branch, and cover Meny, Spar, Joker, Oda, Bunnpris, Europris and a few
//! more (not Rema 1000 or Coop). The feature is off unless `KASSAL_API_KEY` is set.

use crate::{App, db, key};
use rusqlite::{Connection, params};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::time::Duration;

/// Klepp, Rogaland.
const DEFAULT_LAT: f64 = 58.7685;
const DEFAULT_LNG: f64 = 5.6372;
const DEFAULT_KM: f64 = 12.0;
/// At most this many products are looked up per day (Hobby plan: 10 000 calls a month, 60 a minute).
const MAX_PRODUCTS: usize = 80;
/// Pause between API calls, to stay under 60 calls a minute.
const CALL_GAP: Duration = Duration::from_millis(1100);
/// A price this far below/above the product's own typical price counts as good/high.
const GOOD_RATIO: f64 = 0.90;
const HIGH_RATIO: f64 = 1.10;
/// Fewer recorded prices than this and we don't judge.
const MIN_HISTORY: usize = 4;
const RUN_FROM_UTC_HOUR: i64 = 9; // Kassalapp refreshes prices around 09:00 Norwegian time

pub struct Config {
    key: String,
    base: String,
    lat: f64,
    lng: f64,
    km: f64,
    /// Optional fixed chain list (`PRICE_CHAINS=KIWI,MENY_NO`) instead of looking up stores near us.
    chains: Option<Vec<String>>,
}

impl Config {
    pub fn from_env() -> Option<Config> {
        let key = std::env::var("KASSAL_API_KEY").ok().filter(|k| !k.trim().is_empty())?;
        let num = |name: &str, default: f64| std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default);
        Some(Config {
            key: key.trim().into(),
            base: std::env::var("KASSAL_BASE").unwrap_or_else(|_| "https://kassal.app/api/v1".into()),
            lat: num("PRICE_LAT", DEFAULT_LAT),
            lng: num("PRICE_LNG", DEFAULT_LNG),
            km: num("PRICE_KM", DEFAULT_KM),
            chains: std::env::var("PRICE_CHAINS").ok().map(|v| v.split(',').map(|c| c.trim().to_uppercase()).filter(|c| !c.is_empty()).collect()).filter(|v: &Vec<String>| !v.is_empty()),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Good,
    Normal,
    High,
}

impl Verdict {
    fn as_str(self) -> &'static str {
        match self {
            Verdict::Good => "good",
            Verdict::Normal => "normal",
            Verdict::High => "high",
        }
    }
}

/// Judge `current` against the product's recorded prices. `None` when there is too little history.
pub fn verdict(current: f64, history: &[f64]) -> Option<(Verdict, f64)> {
    if history.len() < MIN_HISTORY {
        return None;
    }
    let mut h = history.to_vec();
    h.sort_by(|a, b| a.total_cmp(b));
    let median = if h.len() % 2 == 1 { h[h.len() / 2] } else { (h[h.len() / 2 - 1] + h[h.len() / 2]) / 2.0 };
    if median <= 0.0 {
        return None;
    }
    let ratio = current / median;
    let v = if ratio <= GOOD_RATIO { Verdict::Good } else if ratio >= HIGH_RATIO { Verdict::High } else { Verdict::Normal };
    Some((v, median))
}

#[derive(Debug, PartialEq)]
pub struct Pick {
    pub product: String,
    pub store: String,
    pub price: f64,
    pub unit_price: Option<f64>,
    pub history: Vec<f64>,
}

/// From a `/products` response, the cheapest (per unit when known) product sold by one of `chains`
/// whose name contains every word of the item name.
pub fn pick(item: &str, response: &Value, chains: &HashSet<String>) -> Option<Pick> {
    let words: Vec<String> = key(item).split(' ').map(str::to_string).collect();
    let mut best: Option<Pick> = None;
    for p in response.get("data")?.as_array()? {
        let name = p.get("name").and_then(Value::as_str).unwrap_or("");
        let lower = name.to_lowercase();
        let code = p.pointer("/store/code").and_then(Value::as_str).unwrap_or("");
        let price = p.get("current_price").and_then(Value::as_f64).unwrap_or(0.0);
        if price <= 0.0
            || !chains.contains(code)
            || p.get("is_medicine").and_then(Value::as_bool) == Some(true)
            || !words.iter().all(|w| lower.contains(w.as_str()))
        {
            continue;
        }
        let unit_price = p.get("current_unit_price").and_then(Value::as_f64).filter(|u| *u > 0.0);
        let cand = Pick {
            product: name.into(),
            store: p.pointer("/store/name").and_then(Value::as_str).unwrap_or(code).into(),
            price,
            unit_price,
            history: p
                .get("price_history")
                .and_then(Value::as_array)
                .map(|h| h.iter().filter_map(|r| r.get("price").and_then(Value::as_f64)).filter(|x| *x > 0.0).collect())
                .unwrap_or_default(),
        };
        let better = match &best {
            None => true,
            // Compare per unit when both have one, otherwise by shelf price.
            Some(b) => match (cand.unit_price, b.unit_price) {
                (Some(x), Some(y)) => x < y,
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (None, None) => cand.price < b.price,
            },
        };
        if better {
            best = Some(cand);
        }
    }
    best
}

pub fn init(db: &Connection) {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS prices(
            name_key TEXT PRIMARY KEY, name TEXT NOT NULL, product TEXT NOT NULL, store TEXT NOT NULL,
            price REAL NOT NULL, unit_price REAL, median REAL, verdict TEXT,
            updated_at INTEGER NOT NULL DEFAULT (unixepoch()));",
    )
    .expect("migrate prices");
}

#[derive(Serialize)]
pub struct PriceInfo {
    product: String,
    store: String,
    price: f64,
    unit_price: Option<f64>,
    typical: Option<f64>,
    verdict: Option<&'static str>,
}

#[derive(Serialize)]
pub struct Prices {
    pub enabled: bool,
    pub updated_at: Option<i64>,
    pub items: std::collections::HashMap<String, PriceInfo>,
}

pub fn load(db: &Connection, enabled: bool) -> rusqlite::Result<Prices> {
    let mut st = db.prepare("SELECT name_key,product,store,price,unit_price,median,verdict,updated_at FROM prices")?;
    let mut items = std::collections::HashMap::new();
    let mut updated_at = None;
    let rows = st.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            PriceInfo {
                product: r.get(1)?,
                store: r.get(2)?,
                price: r.get(3)?,
                unit_price: r.get(4)?,
                typical: r.get(5)?,
                verdict: match r.get::<_, Option<String>>(6)?.as_deref() {
                    Some("good") => Some("good"),
                    Some("normal") => Some("normal"),
                    Some("high") => Some("high"),
                    _ => None,
                },
            },
            r.get::<_, i64>(7)?,
        ))
    })?;
    for row in rows {
        let (k, info, at) = row?;
        updated_at = updated_at.max(Some(at));
        items.insert(k, info);
    }
    Ok(Prices { enabled, updated_at, items })
}

/// Names worth pricing: what is on the list now, then what is bought most often.
fn wanted(db: &Connection) -> rusqlite::Result<Vec<String>> {
    let mut st = db.prepare(
        "SELECT name FROM (
            SELECT name, 0 AS rank, 0 AS n FROM items WHERE kind='grocery' AND done=0
            UNION ALL
            SELECT name, 1, -count(*) FROM purchases WHERE kind='grocery' GROUP BY name_key
         ) ORDER BY rank, n",
    )?;
    let names = st.query_map([], |r| r.get::<_, String>(0))?.collect::<Result<Vec<_>, _>>()?;
    let mut seen = HashSet::new();
    Ok(names.into_iter().filter(|n| key(n).chars().count() >= 3 && seen.insert(key(n))).take(MAX_PRODUCTS).collect())
}

fn set_setting(db: &Connection, k: &str, v: &str) {
    let _ = db.execute("INSERT INTO settings(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value", params![k, v]);
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

async fn get_json(client: &reqwest::Client, cfg: &Config, path: &str, query: &[(&str, String)]) -> Result<Value, String> {
    let res = client
        .get(format!("{}/{path}", cfg.base))
        .bearer_auth(&cfg.key)
        .query(query)
        .send()
        .await
        .map_err(|e| format!("request failed: {}", e.without_url()))?;
    if !res.status().is_success() {
        let status = res.status();
        let retry = res.headers().get("retry-after").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
        return Err(format!("{path}: HTTP {status} {retry}"));
    }
    res.json().await.map_err(|e| format!("bad JSON from {path}: {}", e.without_url()))
}

/// Chains with a store within `km` of the household.
async fn nearby_chains(client: &reqwest::Client, cfg: &Config) -> Result<HashSet<String>, String> {
    if let Some(c) = &cfg.chains {
        return Ok(c.iter().cloned().collect());
    }
    let mut chains = HashSet::new();
    for page in 1..=3 {
        let q = [("lat", cfg.lat.to_string()), ("lng", cfg.lng.to_string()), ("km", cfg.km.to_string()), ("size", "100".into()), ("page", page.to_string())];
        let v = get_json(client, cfg, "physical-stores", &q).await?;
        let data = v.get("data").and_then(Value::as_array).cloned().unwrap_or_default();
        chains.extend(data.iter().filter_map(|s| s.get("group").and_then(Value::as_str)).map(String::from));
        if data.len() < 100 {
            break;
        }
        tokio::time::sleep(CALL_GAP).await;
    }
    Ok(chains)
}

/// Look up every wanted item once and store the result. Returns how many items were looked up and the names that got no price.
pub async fn refresh(app: &App) -> Result<(usize, Vec<String>), String> {
    let cfg = app.prices.as_ref().ok_or("price lookup is not configured")?;
    let names = wanted(&db(app)).map_err(|e| e.to_string())?;
    let client = reqwest::Client::builder().timeout(Duration::from_secs(20)).user_agent("shopping-list-homelab").build().map_err(|e| e.to_string())?;
    let chains = nearby_chains(&client, cfg).await?;
    if chains.is_empty() {
        return Err("no store chains found near the configured location".into());
    }
    let mut unmatched = Vec::new();
    for name in &names {
        tokio::time::sleep(CALL_GAP).await;
        let q = [("search", name.clone()), ("size", "50".into()), ("sort", "price_asc".into())];
        let resp = match get_json(&client, cfg, "products", &q).await {
            Ok(v) => v,
            Err(e) if e.contains("429") => return Err(format!("rate limited, stopping early: {e}")),
            Err(e) => {
                eprintln!("prices: {name}: {e}");
                continue;
            }
        };
        let k = key(name);
        let db = db(app);
        match pick(name, &resp, &chains) {
            Some(p) => {
                let (v, median) = match verdict(p.price, &p.history) {
                    Some((v, m)) => (Some(v.as_str()), Some(m)),
                    None => (None, None),
                };
                let _ = db.execute(
                    "INSERT INTO prices(name_key,name,product,store,price,unit_price,median,verdict,updated_at)
                     VALUES(?1,?2,?3,?4,?5,?6,?7,?8,unixepoch())
                     ON CONFLICT(name_key) DO UPDATE SET name=excluded.name, product=excluded.product, store=excluded.store,
                       price=excluded.price, unit_price=excluded.unit_price, median=excluded.median, verdict=excluded.verdict, updated_at=excluded.updated_at",
                    params![k, name, p.product, p.store, p.price, p.unit_price, median, v],
                );
            }
            None => {
                // Distinguish "API returned nothing" from "returned products, none usable" when debugging.
                let n = resp.get("data").and_then(Value::as_array).map_or(0, Vec::len);
                unmatched.push(format!("{name} ({n} results)"));
                // Nothing sold nearby matches any more: drop the stale price.
                let _ = db.execute("DELETE FROM prices WHERE name_key=?1", [k]);
            }
        }
    }
    Ok((names.len(), unmatched))
}

/// Run `refresh` unless one is already running. Returns false when it was already running.
pub async fn run_guarded(app: &App) -> bool {
    if app.refreshing.swap(true, Ordering::SeqCst) {
        return false;
    }
    match refresh(app).await {
        Ok((looked_up, unmatched)) => {
            println!("prices: updated {} of {looked_up} items", looked_up - unmatched.len());
            if !unmatched.is_empty() {
                println!("prices: no price for: {}", unmatched.join("; "));
            }
        }
        Err(e) => eprintln!("prices: {e}"),
    }
    set_setting(&db(app), "price_last_run", &now().to_string());
    app.refreshing.store(false, Ordering::SeqCst);
    true
}

/// Background loop: once a day, after Kassalapp has refreshed its prices (or right away on the very first run).
pub async fn daily(app: App) {
    loop {
        let last: Option<i64> = db(&app).query_row("SELECT value FROM settings WHERE key='price_last_run'", [], |r| r.get::<_, String>(0)).ok().and_then(|v| v.parse().ok());
        let t = now();
        let due = match last {
            None => true,
            Some(l) => l / 86_400 != t / 86_400 && (t % 86_400) / 3600 >= RUN_FROM_UTC_HOUR,
        };
        if due {
            run_guarded(&app).await;
        }
        tokio::time::sleep(Duration::from_secs(3600)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn chains(c: &[&str]) -> HashSet<String> {
        c.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn verdict_compares_with_typical_price() {
        let hist = [30.0, 30.0, 32.0, 30.0, 31.0];
        assert_eq!(verdict(25.0, &hist), Some((Verdict::Good, 30.0)));
        assert_eq!(verdict(30.5, &hist), Some((Verdict::Normal, 30.0)));
        assert_eq!(verdict(36.0, &hist), Some((Verdict::High, 30.0)));
        assert_eq!(verdict(20.0, &[30.0, 30.0]), None, "too little history to judge");
        assert_eq!(verdict(10.0, &[10.0, 10.0, 20.0, 20.0]).unwrap().1, 15.0, "even count uses the middle pair");
    }

    #[test]
    fn pick_takes_cheapest_matching_product_in_nearby_chains() {
        let resp = json!({"data": [
            {"name":"Melkesjokolade 100g","current_price":20.0,"current_unit_price":200.0,"store":{"name":"Spar","code":"SPAR_NO"}},
            {"name":"Tine Lettmelk 1,5 L","current_price":27.9,"current_unit_price":18.6,"store":{"name":"Kiwi","code":"KIWI"},"price_history":[{"price":25.0,"date":"d"},{"price":27.9,"date":"d"}]},
            {"name":"Q Lettmelk 1 L","current_price":19.9,"current_unit_price":19.9,"store":{"name":"Meny","code":"MENY_NO"},"price_history":[{"price":22.0,"date":"d"}]},
            {"name":"Billig Lettmelk","current_price":10.0,"current_unit_price":10.0,"store":{"name":"Far Away","code":"FAR_NO"}},
            {"name":"Lettmelk Medisin","current_price":1.0,"is_medicine":true,"store":{"name":"Meny","code":"MENY_NO"}},
            {"name":"Lettmelk gratis","current_price":0.0,"store":{"name":"Meny","code":"MENY_NO"}},
            {"name":"Lettmelk uten butikk","current_price":5.0,"store":null}
        ]});
        let p = pick("lettmelk", &resp, &chains(&["KIWI", "MENY_NO", "SPAR_NO"])).unwrap();
        assert_eq!((p.product.as_str(), p.store.as_str(), p.price), ("Tine Lettmelk 1,5 L", "Kiwi", 27.9));
        assert_eq!(p.history, vec![25.0, 27.9]);
        // Every word has to match, and no match means no price.
        assert!(pick("lettmelk laktosefri", &resp, &chains(&["KIWI"])).is_none());
        assert!(pick("lettmelk", &json!({"data": []}), &chains(&["KIWI"])).is_none());
        assert!(pick("lettmelk", &json!({"unexpected": true}), &chains(&["KIWI"])).is_none());
    }
}
