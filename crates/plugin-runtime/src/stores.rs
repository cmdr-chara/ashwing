//! Read-only access to Phoenix's local SQLite cache for trusted plugins.

use std::path::{Path, PathBuf};

use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use rusqlite::types::{Value as SqlValue, ValueRef};
use rusqlite::{Connection, OpenFlags, params_from_iter};

const MAX_ROWS: usize = 10_000;

fn visit_cache_databases(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth == 0 || !dir.is_dir() {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_dir() {
            visit_cache_databases(&path, depth - 1, out);
        } else if kind.is_file()
            && matches!(path.file_name().and_then(|v| v.to_str()), Some("cache.sqlite" | "cache.db"))
        {
            out.push(path);
        }
    }
}

fn cache_databases(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    visit_cache_databases(root, 4, &mut out);
    out.sort_by_key(|path| {
        (
            !path.ends_with("cache.sqlite"),
            std::cmp::Reverse(
                std::fs::metadata(path)
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|t| t.as_secs())
                    .unwrap_or(0),
            ),
        )
    });
    out
}

pub fn cache_database(root: &Path) -> Option<PathBuf> {
    cache_databases(root).into_iter().next()
}

fn default_store_root() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("PHOENIX_STORE_DIR") {
        return Some(PathBuf::from(path));
    }
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME")?;
        return Some(
            PathBuf::from(home)
                .join("Library/Application Support/libdiscord/store"),
        );
    }
    #[cfg(windows)]
    {
        let appdata = std::env::var_os("APPDATA")?;
        return Some(PathBuf::from(appdata).join("libdiscord/store"));
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
            return Some(PathBuf::from(xdg).join("libdiscord/store"));
        }
        let home = std::env::var_os("HOME")?;
        return Some(PathBuf::from(home).join(".config/libdiscord/store"));
    }
}

fn sqlite_arg(value: &serde_json::Value) -> SqlValue {
    match value {
        serde_json::Value::Null => SqlValue::Null,
        serde_json::Value::Bool(value) => SqlValue::Integer(i64::from(*value)),
        serde_json::Value::Number(value) => {
            if let Some(value) = value.as_i64() {
                SqlValue::Integer(value)
            } else if let Some(value) = value.as_u64() {
                SqlValue::Integer(i64::try_from(value).unwrap_or(i64::MAX))
            } else {
                SqlValue::Real(value.as_f64().unwrap_or_default())
            }
        }
        serde_json::Value::String(value) => SqlValue::Text(value.clone()),
        other => SqlValue::Text(other.to_string()),
    }
}

fn sql_json_value(value: ValueRef<'_>) -> serde_json::Value {
    match value {
        ValueRef::Null => serde_json::Value::Null,
        ValueRef::Integer(value) => serde_json::json!(value),
        ValueRef::Real(value) => serde_json::json!(value),
        ValueRef::Text(bytes) => String::from_utf8(bytes.to_vec())
            .map(serde_json::Value::String)
            .unwrap_or_else(|_| serde_json::Value::Null),
        ValueRef::Blob(bytes) => serde_json::json!({
            "type": "blob",
            "hex": bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
        }),
    }
}

fn readonly_query(db: &Path, query: &str, args: &[serde_json::Value]) -> Result<Vec<serde_json::Value>, String> {
    if query.len() > 1024 * 1024 {
        return Err("SQL query is too large".into());
    }
    let conn = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|e| format!("cannot open Phoenix cache database: {e}"))?;
    conn.authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
        AuthAction::Select | AuthAction::Read { .. } | AuthAction::Recursive => Authorization::Allow,
        AuthAction::Function { function_name } if !function_name.eq_ignore_ascii_case("load_extension") => {
            Authorization::Allow
        }
        _ => Authorization::Deny,
    }));
    let mut statement = conn
        .prepare(query)
        .map_err(|e| format!("SQL rejected: {e}"))?;
    let column_names = statement
        .column_names()
        .iter()
        .map(|name| (*name).to_string())
        .collect::<Vec<_>>();
    let params = args.iter().map(sqlite_arg).collect::<Vec<_>>();
    let mut rows = statement
        .query(params_from_iter(params.iter()))
        .map_err(|e| format!("SQL failed: {e}"))?;
    let mut out = Vec::new();
    while out.len() < MAX_ROWS {
        let Some(row) = rows.next().map_err(|e| format!("SQL row failed: {e}"))? else {
            break;
        };
        let mut object = serde_json::Map::new();
        for (index, name) in column_names.iter().enumerate() {
            let value = row.get_ref_unwrap(index);
            object.insert(name.clone(), sql_json_value(value));
        }
        out.push(serde_json::Value::Object(object));
    }
    Ok(out)
}

pub fn sql_in_store_root(root: &Path, query: &str, args: &[serde_json::Value]) -> Result<Vec<serde_json::Value>, String> {
    let db = cache_database(root).ok_or_else(|| "Phoenix cache database not found".to_string())?;
    readonly_query(&db, query, args)
}

pub fn stores_request(raw: &str) -> String {
    let request: serde_json::Value = serde_json::from_str(raw).unwrap_or_else(|_| serde_json::json!({}));
    match request.get("op").and_then(|v| v.as_str()).unwrap_or_default() {
        "sql" => {
            let query = request.get("query").and_then(|v| v.as_str()).unwrap_or_default();
            if query.trim().is_empty() {
                return serde_json::json!({ "error": "SQL query is empty" }).to_string();
            }
            let args = request
                .get("args")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let Some(root) = default_store_root() else {
                return serde_json::json!({ "error": "Phoenix store directory unavailable" }).to_string();
            };
            match sql_in_store_root(&root, query, &args) {
                Ok(rows) => serde_json::json!({ "rows": rows }).to_string(),
                Err(error) => serde_json::json!({ "error": error }).to_string(),
            }
        }
        _ => serde_json::json!({ "error": "unknown stores operation" }).to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readonly_sql_reads_binds_limits_and_denies_writes() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-stores-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let account = dir.join("123");
        std::fs::create_dir_all(&account).unwrap();
        let db = account.join("cache.sqlite");
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute("create table messages(id text, content text, n integer)", []).unwrap();
            conn.execute("insert into messages values('1','hello',42),('2','world',7)", []).unwrap();
        }
        let rows = sql_in_store_root(
            &dir,
            "select content, n from messages where n > ? order by n desc limit 1",
            &[serde_json::json!(5)],
        )
        .unwrap();
        assert_eq!(rows, vec![serde_json::json!({ "content": "hello", "n": 42 })]);
        assert!(sql_in_store_root(&dir, "delete from messages", &[]).is_err());
        assert!(sql_in_store_root(&dir, "attach database 'x' as x", &[]).is_err());
        assert!(sql_in_store_root(&dir, "select load_extension('x')", &[]).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
