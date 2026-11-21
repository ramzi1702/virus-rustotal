//! Tests des classements de vt-api (VR-116).
//!
//! Chaque test reçoit sa propre base PostgreSQL temporaire (`#[sqlx::test]`). Ils ont besoin
//! de PostgreSQL : lancez-les avec `make test-db`.

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;
use vt_api::{app::app, config::Config, state::AppState};
use vt_core::yara_scan::{YaraScanner, load_yara_rules};

const YARA_RULES_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../yara-rules");
const PASSWORD: &str = "a long passphrase";

fn test_app(pool: PgPool) -> Router {
    let config = Config {
        max_upload_bytes: 1024 * 1024,
        yara_rules_path: YARA_RULES_DIR.to_string(),
    };
    let rules = load_yara_rules(YARA_RULES_DIR);
    let scanner = YaraScanner::from_source(&rules).expect("YARA rules should compile");
    app(AppState::new(config, scanner, pool))
}

fn request(method: &str, uri: &str, body: Option<Value>, token: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    match body {
        Some(body) => builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    }
}

async fn send(app: &Router, req: Request<Body>) -> (StatusCode, Value) {
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = to_bytes(res.into_body(), usize::MAX).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn get(app: &Router, uri: &str, token: Option<&str>) -> (StatusCode, Value) {
    send(app, request("GET", uri, None, token)).await
}

/// Inserts an account directly (no login possible). Returns its id.
async fn add_user(pool: &PgPool, name: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO users (name, email, password) VALUES ($1, $2, 'x') RETURNING id",
    )
    .bind(name)
    .bind(format!(
        "{}@school.example",
        name.to_lowercase().replace(' ', ".")
    ))
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Creates an account through the API and logs in. Returns its id and its token.
async fn signed_in(app: &Router, name: &str) -> (Uuid, String) {
    let email = format!("{}@school.example", name.to_lowercase());
    let body = json!({ "name": name, "email": email, "password": PASSWORD });
    let (status, user) = send(app, request("POST", "/auth/register", Some(body), None)).await;
    assert_eq!(status, StatusCode::CREATED);
    let body = json!({ "email": email, "password": PASSWORD });
    let (_, login) = send(app, request("POST", "/auth/login", Some(body), None)).await;
    (
        user["id"].as_str().unwrap().parse().unwrap(),
        login["token"].as_str().unwrap().to_string(),
    )
}

/// What a test needs to say about one scan. The rest is filled in.
struct NewScan<'a> {
    owner: Option<Uuid>,
    file_name: &'a str,
    status: &'a str,
    level: Option<&'a str>,
    score: Option<i32>,
    yara_match: bool,
    age_days: i32,
}

impl<'a> NewScan<'a> {
    /// A completed, clean scan made today.
    fn new(owner: Option<Uuid>, file_name: &'a str) -> Self {
        Self {
            owner,
            file_name,
            status: "completed",
            level: Some("clean"),
            score: Some(0),
            yara_match: false,
            age_days: 0,
        }
    }

    fn danger(mut self, level: &'a str, score: i32) -> Self {
        self.level = Some(level);
        self.score = Some(score);
        self
    }

    fn age(mut self, days: i32) -> Self {
        self.age_days = days;
        self
    }

    fn yara(mut self) -> Self {
        self.yara_match = true;
        self
    }

    fn status(mut self, status: &'a str) -> Self {
        self.status = status;
        self
    }

    async fn insert(self, pool: &PgPool) {
        let yara = if self.yara_match {
            json!([{ "rule_name": "demo", "tags": [], "metadata": {} }])
        } else {
            json!([])
        };
        sqlx::query(
            "INSERT INTO scans (file_name, file_size, status, yara_matches, severity_level,
                                severity_score, user_id, created_at)
             VALUES ($1, 10, $2, $3, $4, $5, $6, now() - make_interval(days => $7))",
        )
        .bind(self.file_name)
        .bind(self.status)
        .bind(yara)
        .bind(self.level)
        .bind(self.score)
        .bind(self.owner)
        .bind(self.age_days)
        .execute(pool)
        .await
        .unwrap();
    }
}

/// `[(rank, name, count)]` of the entries of a user leaderboard.
fn rows(body: &Value) -> Vec<(i64, String, i64)> {
    body["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            (
                e["rank"].as_i64().unwrap(),
                e["name"].as_str().unwrap().to_string(),
                e["count"].as_i64().unwrap(),
            )
        })
        .collect()
}

// ---------- Utilisateurs : nombre de scans ----------

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn users_are_ranked_by_number_of_scans_and_ties_share_a_rank(pool: PgPool) {
    let app = test_app(pool.clone());
    let alex = add_user(&pool, "Alex").await;
    let sam = add_user(&pool, "Sam").await;
    let kim = add_user(&pool, "Kim").await;
    for n in 0..3 {
        NewScan::new(Some(alex), &format!("a{n}"))
            .insert(&pool)
            .await;
    }
    for n in 0..2 {
        NewScan::new(Some(sam), &format!("s{n}"))
            .insert(&pool)
            .await;
        NewScan::new(Some(kim), &format!("k{n}"))
            .insert(&pool)
            .await;
    }

    let (status, body) = get(&app, "/leaderboard/users?metric=scans", None).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        rows(&body),
        [
            (1, "Alex".to_string(), 3),
            (2, "Kim".to_string(), 2),
            (2, "Sam".to_string(), 2),
        ],
        "equal counts share a rank, then the names are in order"
    );
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn only_completed_scans_of_accounts_are_counted(pool: PgPool) {
    let app = test_app(pool.clone());
    let alex = add_user(&pool, "Alex").await;
    NewScan::new(Some(alex), "done").insert(&pool).await;
    NewScan::new(Some(alex), "failed")
        .status("failed")
        .insert(&pool)
        .await;
    NewScan::new(Some(alex), "waiting")
        .status("pending")
        .insert(&pool)
        .await;
    NewScan::new(None, "anonymous").insert(&pool).await;

    let (_, body) = get(&app, "/leaderboard/users?metric=scans", None).await;

    assert_eq!(rows(&body), [(1, "Alex".to_string(), 1)]);
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn an_empty_leaderboard_is_an_empty_list(pool: PgPool) {
    let app = test_app(pool);

    let (status, body) = get(&app, "/leaderboard/users?metric=scans", None).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["entries"], json!([]));
    assert_eq!(body["me"], Value::Null);
}

// ---------- Utilisateurs : malwares trouvés ----------

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn malware_counts_medium_or_above_and_yara_matches(pool: PgPool) {
    let app = test_app(pool.clone());
    let alex = add_user(&pool, "Alex").await;
    let sam = add_user(&pool, "Sam").await;

    // Alex: medium, high, critical, and a clean file with a YARA match = 4. Clean and low = ignored.
    NewScan::new(Some(alex), "m")
        .danger("medium", 40)
        .insert(&pool)
        .await;
    NewScan::new(Some(alex), "h")
        .danger("high", 70)
        .insert(&pool)
        .await;
    NewScan::new(Some(alex), "c")
        .danger("critical", 90)
        .insert(&pool)
        .await;
    NewScan::new(Some(alex), "y").yara().insert(&pool).await;
    NewScan::new(Some(alex), "clean").insert(&pool).await;
    NewScan::new(Some(alex), "low")
        .danger("low", 10)
        .insert(&pool)
        .await;
    // Sam: only harmless files.
    NewScan::new(Some(sam), "clean").insert(&pool).await;
    NewScan::new(Some(sam), "low")
        .danger("low", 10)
        .insert(&pool)
        .await;

    let (_, body) = get(&app, "/leaderboard/users?metric=malware", None).await;

    assert_eq!(
        rows(&body),
        [(1, "Alex".to_string(), 4)],
        "Sam found nothing, so is not listed"
    );
}

// ---------- Période ----------

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn the_period_limits_which_scans_count(pool: PgPool) {
    let app = test_app(pool.clone());
    let alex = add_user(&pool, "Alex").await;
    NewScan::new(Some(alex), "today").insert(&pool).await;
    NewScan::new(Some(alex), "ten-days")
        .age(10)
        .insert(&pool)
        .await;
    NewScan::new(Some(alex), "forty-days")
        .age(40)
        .insert(&pool)
        .await;

    for (period, expected) in [("week", 1), ("month", 2), ("all", 3)] {
        let (_, body) = get(
            &app,
            &format!("/leaderboard/users?metric=scans&period={period}"),
            None,
        )
        .await;
        assert_eq!(
            rows(&body),
            [(1, "Alex".to_string(), expected)],
            "period {period}"
        );
    }

    // No period means all time.
    let (_, body) = get(&app, "/leaderboard/users?metric=scans", None).await;
    assert_eq!(rows(&body)[0].2, 3);
}

// ---------- Top 20 et ma place ----------

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn the_list_stops_at_20_and_my_own_row_is_added(pool: PgPool) {
    let app = test_app(pool.clone());
    // 25 users with 2 scans each, then "Zoe" with 1 scan: she is 26th.
    for n in 0..25 {
        let user = add_user(&pool, &format!("User {n:02}")).await;
        NewScan::new(Some(user), "a").insert(&pool).await;
        NewScan::new(Some(user), "b").insert(&pool).await;
    }
    let (zoe, token) = signed_in(&app, "Zoe").await;
    NewScan::new(Some(zoe), "z").insert(&pool).await;

    let (status, body) = get(&app, "/leaderboard/users?metric=scans", Some(&token)).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(rows(&body).len(), 20, "only the top 20 are listed");
    assert!(
        body["entries"]
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["name"] != "Zoe" && e["is_me"] == false),
        "Zoe is outside the top"
    );
    assert_eq!(body["me"]["name"], "Zoe");
    assert_eq!(body["me"]["rank"], 26, "25 users have more scans");
    assert_eq!(body["me"]["count"], 1);
    assert_eq!(body["me"]["is_me"], true);
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn my_row_is_marked_inside_the_top(pool: PgPool) {
    let app = test_app(pool.clone());
    let (alex, token) = signed_in(&app, "Alex").await;
    let sam = add_user(&pool, "Sam").await;
    NewScan::new(Some(alex), "a").insert(&pool).await;
    NewScan::new(Some(sam), "s1").insert(&pool).await;
    NewScan::new(Some(sam), "s2").insert(&pool).await;

    let (_, body) = get(&app, "/leaderboard/users?metric=scans", Some(&token)).await;

    let mine: Vec<&str> = body["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["is_me"] == true)
        .map(|e| e["name"].as_str().unwrap())
        .collect();
    assert_eq!(mine, ["Alex"]);
    assert_eq!(body["me"]["rank"], 2);
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn without_a_token_or_without_a_ranking_there_is_no_my_row(pool: PgPool) {
    let app = test_app(pool.clone());
    let sam = add_user(&pool, "Sam").await;
    NewScan::new(Some(sam), "s").insert(&pool).await;
    // Alex has an account but no scan, so he is not ranked.
    let (_, alex_token) = signed_in(&app, "Alex").await;

    let (_, anonymous) = get(&app, "/leaderboard/users?metric=scans", None).await;
    assert_eq!(anonymous["me"], Value::Null);
    assert!(
        anonymous["entries"]
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["is_me"] == false)
    );

    let (_, alex) = get(&app, "/leaderboard/users?metric=scans", Some(&alex_token)).await;
    assert_eq!(alex["me"], Value::Null, "no scan, no rank");
    assert_eq!(rows(&alex).len(), 1, "the list itself is the same");
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn a_stale_token_does_not_break_the_public_page(pool: PgPool) {
    let app = test_app(pool);

    for uri in [
        "/leaderboard/users?metric=scans",
        "/leaderboard/users?metric=malware&period=week",
    ] {
        let (status, body) = get(&app, uri, Some(&"f".repeat(64))).await;
        assert_eq!(status, StatusCode::OK, "for {uri}");
        assert_eq!(body["me"], Value::Null);
    }
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn the_page_shows_names_but_never_emails(pool: PgPool) {
    let app = test_app(pool.clone());
    let alex = add_user(&pool, "Alex").await;
    NewScan::new(Some(alex), "a")
        .danger("high", 80)
        .insert(&pool)
        .await;

    let (_, users) = get(&app, "/leaderboard/users?metric=scans", None).await;
    let (_, files) = get(&app, "/leaderboard/files", None).await;

    for body in [users, files] {
        let text = body.to_string();
        assert!(text.contains("Alex"));
        assert!(!text.contains("school.example"), "no email in {text}");
        assert!(!text.contains("password"));
    }
}

// ---------- Fichiers les plus dangereux ----------

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn files_are_ranked_by_score_with_their_owner(pool: PgPool) {
    let app = test_app(pool.clone());
    let alex = add_user(&pool, "Alex").await;
    NewScan::new(Some(alex), "trojan.exe")
        .danger("critical", 95)
        .insert(&pool)
        .await;
    NewScan::new(None, "dropper.js")
        .danger("high", 70)
        .insert(&pool)
        .await;
    NewScan::new(Some(alex), "macro.docx")
        .danger("medium", 70)
        .insert(&pool)
        .await;
    NewScan::new(Some(alex), "harmless.txt").insert(&pool).await;
    NewScan::new(Some(alex), "broken.bin")
        .danger("high", 99)
        .status("failed")
        .insert(&pool)
        .await;

    let (status, body) = get(&app, "/leaderboard/files", None).await;

    assert_eq!(status, StatusCode::OK);
    let entries = body["entries"].as_array().unwrap();
    let list: Vec<(i64, &str, i64)> = entries
        .iter()
        .map(|e| {
            (
                e["rank"].as_i64().unwrap(),
                e["file_name"].as_str().unwrap(),
                e["score"].as_i64().unwrap(),
            )
        })
        .collect();
    // The clean file (score 0) and the failed scan are left out. Equal scores share a rank,
    // and the newest comes first.
    assert_eq!(
        list,
        [
            (1, "trojan.exe", 95),
            (2, "macro.docx", 70),
            (2, "dropper.js", 70)
        ]
    );
    let owners: Vec<&Value> = entries.iter().map(|e| &e["owner"]).collect();
    assert_eq!(owners[0], "Alex");
    assert!(
        entries
            .iter()
            .any(|e| e["file_name"] == "dropper.js" && e["owner"].is_null()),
        "an anonymous scan has no owner"
    );
    assert!(
        entries[0]["scan_id"]
            .as_str()
            .unwrap()
            .parse::<Uuid>()
            .is_ok()
    );
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn files_stop_at_20_and_follow_the_period(pool: PgPool) {
    let app = test_app(pool.clone());
    for n in 0..25 {
        NewScan::new(None, &format!("f{n}"))
            .danger("high", 60 + n)
            .insert(&pool)
            .await;
    }
    NewScan::new(None, "old")
        .danger("critical", 100)
        .age(10)
        .insert(&pool)
        .await;

    let (_, all) = get(&app, "/leaderboard/files", None).await;
    assert_eq!(all["entries"].as_array().unwrap().len(), 20);
    assert_eq!(all["entries"][0]["file_name"], "old");

    let (_, week) = get(&app, "/leaderboard/files?period=week", None).await;
    assert_eq!(
        week["entries"][0]["file_name"], "f24",
        "the old scan is out of the week"
    );
}

// ---------- Erreurs et documentation ----------

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn wrong_parameters_get_a_json_400(pool: PgPool) {
    let app = test_app(pool);

    for uri in [
        "/leaderboard/users",
        "/leaderboard/users?metric=points",
        "/leaderboard/users?metric=scans&period=year",
        "/leaderboard/files?period=century",
    ] {
        let (status, body) = get(&app, uri, None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "for {uri}");
        assert!(body["error"].is_string(), "for {uri}");
    }
}

#[sqlx::test(migrations = "../../migrations")]
#[ignore = "needs Postgres: run `make test-db`"]
async fn the_documentation_lists_the_leaderboards(pool: PgPool) {
    let app = test_app(pool);
    let (_, spec) = get(&app, "/api-docs/openapi.json", None).await;

    assert!(spec["paths"]["/leaderboard/users"]["get"].is_object());
    assert!(spec["paths"]["/leaderboard/files"]["get"].is_object());
}
