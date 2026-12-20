//! Both store implementations must behave identically.
//!
//! The in-memory store exists for tests and replay; the SQLite store is what
//! ships. If they diverge, tests pass and the product is wrong. Every assertion
//! here runs twice, once against each backend.

use tattletale::model::{
    Attribution, Category, DnsRecord, DnsSection, DnsSource, Proto, Sample, Tier,
};
use tattletale::resolve::{self, Decision};
use tattletale::store::{memory::MemoryStore, sqlite::SqliteStore, Store};

fn sample(at: i64, app: &str, ip: &str, port: u16) -> Sample {
    Sample {
        at,
        app_path: format!("C:\\apps\\{app}.exe"),
        app_name: format!("{app}.exe"),
        ip: ip.into(),
        port,
        proto: Proto::Tcp,
    }
}

fn dns(host: &str, ip: &str, first_seen: i64) -> DnsRecord {
    DnsRecord {
        host: host.into(),
        ip: ip.into(),
        rtype: 1,
        section: DnsSection::Answer,
        ttl: 60,
        first_seen,
        last_seen: first_seen,
        source: DnsSource::Ipconfig,
    }
}

/// Every contract test is written once and run against both backends.
fn check_with<S: Store>(mut store: S) {
    // --- repeated polls of the same tuple are one connection ---
    store
        .record(&[sample(100, "chrome", "1.2.3.4", 443)])
        .unwrap();
    store
        .record(&[sample(101, "chrome", "1.2.3.4", 443)])
        .unwrap();
    store
        .record(&[sample(102, "chrome", "1.2.3.4", 443)])
        .unwrap();
    let totals = store.totals(0).unwrap();
    assert_eq!(
        totals.connections, 1,
        "three polls of one socket is one connection"
    );
    assert_eq!(totals.apps, 1);

    // --- a tuple that disappears and returns is a new connection ---
    store.record(&[]).unwrap();
    store
        .record(&[sample(110, "chrome", "1.2.3.4", 443)])
        .unwrap();
    let totals = store.totals(0).unwrap();
    assert_eq!(totals.connections, 2, "reconnecting counts again");

    // --- separate ports and protocols are separate connections ---
    store
        .record(&[sample(120, "chrome", "1.2.3.4", 8443)])
        .unwrap();
    let totals = store.totals(0).unwrap();
    assert_eq!(totals.connections, 3);

    // --- the address is resolved just before the app dials it ---
    store
        .record_dns(&[dns("api.example.com", "1.2.3.4", 200)])
        .unwrap();
    store.record(&[]).unwrap();
    store
        .record(&[sample(205, "chrome", "1.2.3.4", 443)])
        .unwrap();

    // --- DNS merge keeps the latest resolution and never regresses ---
    store
        .record_dns(&[dns("api.example.com", "1.2.3.4", 200)])
        .unwrap();
    store
        .record_dns(&[dns("api.example.com", "1.2.3.4", 199)])
        .unwrap();
    let obs = store.observations(210, 90).unwrap();
    assert_eq!(obs.len(), 1);
    assert_eq!(
        obs[0].first_seen, 200,
        "a stale snapshot must not move the resolution backwards"
    );

    // The resolver refreshed the entry (TTL went up): its new first_seen is the
    // one that explains the reconnection, and the store must keep it.
    store
        .record_dns(&[dns("api.example.com", "1.2.3.4", 205)])
        .unwrap();
    let obs = store.observations(210, 90).unwrap();
    assert_eq!(obs.len(), 1);
    assert_eq!(
        obs[0].first_seen, 205,
        "a refreshed resolution must advance first_seen"
    );

    // --- observations are windowed ---
    assert!(
        store.observations(1000, 90).unwrap().is_empty(),
        "stale resolutions are excluded"
    );

    // --- attribution round-trips and removes the row from pending ---
    let pending = store.pending(10).unwrap();
    assert!(!pending.is_empty());
    let decisions = resolve::resolve(&pending, &obs);
    assert!(
        decisions
            .iter()
            .any(|d| d.tier == tattletale::model::Tier::High),
        "a connection that reopened 5 s after its name resolved must be confidently attributed"
    );
    store.save_attributions(&decisions).unwrap();
    let remaining = store.pending(10).unwrap();
    assert!(
        remaining
            .iter()
            .all(|p| !pending.iter().any(|q| q.conn_id == p.conn_id)),
        "attributed connections must not be returned again"
    );

    // --- categories drive the tracked count ---
    store
        .set_category("api.example.com", Category::Tracker)
        .unwrap();
    let rows = store.site_rows(0, 10).unwrap();
    let example = rows
        .iter()
        .find(|r| r.site == "example.com")
        .expect("site row");
    assert_eq!(example.category, Category::Tracker);
    assert_eq!(example.host, "api.example.com");

    let totals = store.totals(0).unwrap();
    assert!(totals.sites >= 1);
    assert!(totals.tracked >= 1, "a flagged site must count as tracked");

    // --- app rows carry their top sites ---
    let apps = store.app_rows(0, 10).unwrap();
    assert_eq!(apps.len(), 1);
    assert_eq!(apps[0].app.name, "chrome.exe");
    assert!(apps[0].top_sites.iter().any(|s| s.site == "example.com"));

    // --- pruning respects retention ---
    let week = 7 * 24 * 60 * 60;
    store.prune(1_000_000 + week).unwrap();
    assert_eq!(
        store.totals(0).unwrap().connections,
        0,
        "rows past retention are dropped"
    );
}

/// The two stores must agree on the numbers, not just pass the same assertions.
#[test]
fn backends_agree_on_the_same_input() {
    fn run<S: Store>(mut store: S) -> (u64, u64, u64) {
        store
            .record(&[sample(100, "chrome", "1.2.3.4", 443)])
            .unwrap();
        store
            .record(&[sample(101, "chrome", "1.2.3.4", 443)])
            .unwrap();
        store
            .record(&[sample(102, "slack", "5.6.7.8", 443)])
            .unwrap();
        store.record(&[]).unwrap();
        store
            .record(&[sample(110, "chrome", "1.2.3.4", 443)])
            .unwrap();
        let t = store.totals(0).unwrap();
        (t.connections, t.apps, t.sites)
    }

    let memory = run(MemoryStore::new());
    let sqlite = run(SqliteStore::open_in_memory().unwrap());
    assert_eq!(
        memory, sqlite,
        "the two backends disagree on the same traffic"
    );
    assert_eq!(memory.0, 3, "two chrome opens plus one slack open");
    assert_eq!(memory.1, 2, "two applications");
}

/// One connection with several candidate domains is still one connection.
/// Neither the per-app counts nor the totals may be multiplied by candidates.
fn check_multi_candidate_with<S: Store>(mut store: S) {
    let first = store
        .record(&[sample(100, "chrome", "1.2.3.4", 443)])
        .unwrap();
    let conn_id = first[0].id;
    store.record(&[]).unwrap();
    let reopened = store
        .record(&[sample(110, "chrome", "1.2.3.4", 443)])
        .unwrap();
    assert_eq!(reopened[0].opens, 2, "the tuple opened twice");

    store
        .set_category("a.cdn.example", Category::Tracker)
        .unwrap();

    let decision = Decision {
        conn_id,
        tier: Tier::Probable,
        method: "multiple-candidates".into(),
        at: 110,
        attributions: vec![
            Attribution {
                conn_id,
                host: "a.cdn.example".into(),
                site: "cdn.example".into(),
                tier: Tier::Probable,
                method: "multiple-candidates".into(),
                at: 110,
            },
            Attribution {
                conn_id,
                host: "b.cdn.example".into(),
                site: "cdn.example".into(),
                tier: Tier::Probable,
                method: "multiple-candidates".into(),
                at: 110,
            },
        ],
    };
    store.save_attributions(&[decision]).unwrap();

    let apps = store.app_rows(0, 10).unwrap();
    assert_eq!(apps.len(), 1);
    assert_eq!(
        apps[0].connections, 2,
        "candidate rows must not multiply the open count"
    );
    assert_eq!(apps[0].sites, 1, "one primary site per connection");
    assert_eq!(
        apps[0].tracked, 2,
        "flagged opens count once per connection"
    );
    assert_eq!(apps[0].top_sites.len(), 1);
    assert_eq!(apps[0].top_sites[0].site, "cdn.example");
    assert_eq!(apps[0].top_sites[0].connections, 2);

    let sites = store.site_rows(0, 10).unwrap();
    assert_eq!(sites.len(), 1);
    assert_eq!(sites[0].site, "cdn.example");
    assert_eq!(sites[0].connections, 2);

    let totals = store.totals(0).unwrap();
    assert_eq!(totals.connections, 2);
    assert_eq!(totals.sites, 1);
    assert_eq!(totals.tracked, 2);
}

/// App rows carry every site, not a display-sized prefix, so the report can
/// classify all of them when recomputing flagged counts.
fn check_every_site_is_returned_with<S: Store>(mut store: S) {
    let samples: Vec<Sample> = (0..6)
        .map(|i| sample(100 + i, "chrome", &format!("203.0.113.{}", 10 + i), 443))
        .collect();
    let connections = store.record(&samples).unwrap();
    assert_eq!(connections.len(), 6);

    let decisions: Vec<Decision> = connections
        .iter()
        .enumerate()
        .map(|(i, conn)| Decision {
            conn_id: conn.id,
            tier: Tier::High,
            method: "single-candidate".into(),
            at: 100 + i as i64,
            attributions: vec![Attribution {
                conn_id: conn.id,
                host: format!("s{i}.example"),
                site: format!("s{i}.example"),
                tier: Tier::High,
                method: "single-candidate".into(),
                at: 100 + i as i64,
            }],
        })
        .collect();
    store.save_attributions(&decisions).unwrap();

    let apps = store.app_rows(0, 10).unwrap();
    assert_eq!(apps.len(), 1);
    assert_eq!(
        apps[0].top_sites.len(),
        6,
        "all six sites must be available to the report, not a top-5 prefix"
    );
}

#[test]
fn memory_store_honours_the_contract() {
    check_with(MemoryStore::new());
    check_multi_candidate_with(MemoryStore::new());
    check_every_site_is_returned_with(MemoryStore::new());
}

#[test]
fn sqlite_store_honours_the_contract() {
    check_with(SqliteStore::open_in_memory().expect("in-memory sqlite"));
    check_multi_candidate_with(SqliteStore::open_in_memory().expect("in-memory sqlite"));
    check_every_site_is_returned_with(SqliteStore::open_in_memory().expect("in-memory sqlite"));
}

#[test]
fn sqlite_persists_across_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tattle.db");
    {
        let mut store = SqliteStore::open(&path).unwrap();
        store
            .record(&[sample(100, "slack", "5.6.7.8", 443)])
            .unwrap();
    }
    let store = SqliteStore::open(&path).unwrap();
    assert_eq!(
        store.totals(0).unwrap().connections,
        1,
        "a receipt must survive a restart"
    );
}

#[test]
fn sqlite_migrates_a_database_without_attribution_rank() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("legacy.db");
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE attribution (
                 conn_id INTEGER NOT NULL,
                 host TEXT NOT NULL,
                 site TEXT NOT NULL,
                 tier INTEGER NOT NULL,
                 method TEXT NOT NULL,
                 at INTEGER NOT NULL,
                 PRIMARY KEY(conn_id, host)
             );
             INSERT INTO attribution VALUES (7, 'b.example', 'example', 1, 'multiple-candidates', 10);
             INSERT INTO attribution VALUES (7, 'a.example', 'example', 1, 'multiple-candidates', 10);",
        )
        .unwrap();
    }

    let _store = SqliteStore::open(&path).expect("a v0.1.1 database must open");

    let conn = rusqlite::Connection::open(&path).unwrap();
    let has_rank: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM pragma_table_info('attribution') WHERE name = 'rank'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(has_rank, 1, "the migration must add the rank column");

    let a_rank: i64 = conn
        .query_row(
            "SELECT rank FROM attribution WHERE host = 'a.example'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let b_rank: i64 = conn
        .query_row(
            "SELECT rank FROM attribution WHERE host = 'b.example'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        (a_rank, b_rank),
        (0, 1),
        "existing candidates must get deterministic unique ranks"
    );
}

#[test]
fn sqlite_survives_a_concurrent_second_handle() {
    // The writer thread owns the database, but `tattle report` opens the same
    // file from another process. WAL mode must allow that read.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tattle.db");
    let mut writer = SqliteStore::open(&path).unwrap();
    writer
        .record(&[sample(100, "chrome", "1.2.3.4", 443)])
        .unwrap();

    let reader = SqliteStore::open(&path).unwrap();
    assert_eq!(reader.totals(0).unwrap().connections, 1);
}
