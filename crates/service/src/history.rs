//! Traffic history in SQLite. Three resolutions keep the file bounded: seconds for an hour,
//! minutes for a week, hours for a year. Callers batch ticks, so the disk sees one write a flush.
use rusqlite::{params, Connection, Result};
use std::collections::HashMap;
use orcawire_proto::{AppId, Bytes};

/// (table, bucket seconds, seconds kept), finest first.
const TIERS: [(&str, i64, i64); 3] =
    [("t_sec", 1, 3_600), ("t_min", 60, 7 * 86_400), ("t_hour", 3_600, 366 * 86_400)];

/// Ticks held in memory when the disk keeps refusing writes; beyond this, history is given up.
const MAX_PENDING: usize = 200_000;

pub struct History {
    pub(crate) db: Connection,
    pending: HashMap<(i64, AppId), Bytes>,
}

impl History {
    /// The connection is shared with `store`, so clearing can vacuum one file from one place.
    pub(crate) fn init(db: Connection) -> Result<Self> {
        db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA cache_size=-1024;")?;
        for (t, _, _) in TIERS {
            db.execute_batch(&format!(
                "CREATE TABLE IF NOT EXISTS {t}(at INTEGER, app INTEGER, down INTEGER NOT NULL, up INTEGER NOT NULL,
                 PRIMARY KEY(at, app)) WITHOUT ROWID;"
            ))?;
        }
        Ok(Self { db, pending: HashMap::new() })
    }

    /// Memory only; `flush` writes.
    pub fn add(&mut self, unix_s: i64, app: AppId, b: Bytes) {
        if self.pending.len() >= MAX_PENDING && !self.pending.contains_key(&(unix_s, app)) {
            return;
        }
        let e = self.pending.entry((unix_s, app)).or_default();
        e.down += b.down;
        e.up += b.up;
    }

    /// Writes pending ticks to every tier and drops expired rows, in one transaction.
    pub fn flush(&mut self, now: i64) -> Result<()> {
        let tx = self.db.transaction()?;
        for (t, step, keep) in TIERS {
            let mut merged: HashMap<(i64, AppId), Bytes> = HashMap::new();
            for (&(at, app), b) in &self.pending {
                let e = merged.entry((at - at.rem_euclid(step), app)).or_default();
                e.down += b.down;
                e.up += b.up;
            }
            let mut put = tx.prepare_cached(&format!(
                "INSERT INTO {t} VALUES(?1,?2,?3,?4)
                 ON CONFLICT(at,app) DO UPDATE SET down=down+excluded.down, up=up+excluded.up"
            ))?;
            for ((at, app), b) in merged {
                put.execute(params![at, app, b.down as i64, b.up as i64])?;
            }
            tx.execute(&format!("DELETE FROM {t} WHERE at < ?1"), [now - keep])?;
        }
        tx.commit()?;
        self.pending.clear();
        Ok(())
    }

    /// Totals for `from..to` in `n` equal buckets, from the finest tier that still covers `from`
    /// and is no finer than the buckets need.
    pub fn range(&self, now: i64, from: i64, to: i64, n: usize, app: Option<AppId>) -> Result<Vec<Bytes>> {
        let mut out = vec![Bytes::default(); n];
        if n == 0 || to <= from {
            return Ok(out);
        }
        let width = (to - from) as f64 / n as f64;
        let (t, ..) = tier(now, from, width);
        let mut q = self.db.prepare_cached(&format!(
            "SELECT at, SUM(down), SUM(up) FROM {t} WHERE at >= ?1 AND at < ?2 AND (?3 IS NULL OR app = ?3) GROUP BY at"
        ))?;
        let mut rows = q.query(params![from, to, app])?;
        while let Some(r) = rows.next()? {
            let i = (((r.get::<_, i64>(0)? - from) as f64 / width) as usize).min(n - 1);
            out[i].down += r.get::<_, i64>(1)? as u64;
            out[i].up += r.get::<_, i64>(2)? as u64;
        }
        Ok(out)
    }

    /// Per-app totals, largest first.
    pub fn by_app(&self, now: i64, from: i64, to: i64) -> Result<Vec<(AppId, Bytes)>> {
        let (t, step, _) = tier(now, from, (to - from) as f64 / 60.0);
        let mut q = self.db.prepare_cached(&format!(
            "SELECT app, SUM(down), SUM(up) FROM {t} WHERE at >= ?1 AND at < ?2 GROUP BY app ORDER BY SUM(down+up) DESC"
        ))?;
        let rows = q.query_map(params![from - from.rem_euclid(*step), to], |r| {
            Ok((r.get(0)?, Bytes { down: r.get::<_, i64>(1)? as u64, up: r.get::<_, i64>(2)? as u64 }))
        })?;
        rows.collect()
    }

    /// Hourly total since `from`, for the data plan.
    pub fn total_since(&self, from: i64) -> Result<u64> {
        self.db
            .query_row("SELECT COALESCE(SUM(down+up),0) FROM t_hour WHERE at >= ?1", [from], |r| r.get::<_, i64>(0))
            .map(|n| n as u64)
    }

    /// Deletes every bucket. The caller vacuums.
    pub fn clear(&mut self) -> Result<()> {
        self.pending.clear();
        let tx = self.db.transaction()?;
        for (t, _, _) in TIERS {
            tx.execute(&format!("DELETE FROM {t}"), [])?;
        }
        tx.commit()
    }
}

/// The coarsest tier that still covers `from` and is no coarser than `width` seconds.
fn tier(now: i64, from: i64, width: f64) -> &'static (&'static str, i64, i64) {
    let covering = || TIERS.iter().filter(|t| from >= now - t.2);
    covering().filter(|t| t.1 as f64 <= width).last().or_else(|| covering().next()).unwrap_or(&TIERS[2])
}

#[cfg(test)]
mod tests {
    use super::*;
    const NOW: i64 = 1_700_006_400; // on an hour boundary

    fn mem() -> History {
        History::init(Connection::open_in_memory().unwrap()).unwrap()
    }
    fn b(down: u64, up: u64) -> Bytes {
        Bytes { down, up }
    }

    #[test]
    fn tiers_agree_and_flushes_accumulate() {
        let mut h = mem();
        h.add(NOW, 1, b(10, 1));
        h.flush(NOW).unwrap();
        h.add(NOW, 1, b(5, 1));
        h.add(NOW + 1, 2, b(7, 0));
        h.flush(NOW + 1).unwrap();
        for (n, span) in [(60, 60), (2, 7_200), (1, 86_400)] {
            let r = h.range(NOW + 1, NOW, NOW + span, n, None).unwrap();
            assert_eq!(r.iter().map(|x| x.down).sum::<u64>(), 22, "{n} buckets over {span}s");
        }
        assert_eq!(h.range(NOW + 1, NOW, NOW + 60, 1, Some(2)).unwrap(), [b(7, 0)]);
    }

    #[test]
    fn old_seconds_expire_but_hours_remain() {
        let mut h = mem();
        h.add(NOW, 1, b(9, 9));
        h.flush(NOW).unwrap();
        let later = NOW + 8 * 86_400;
        h.flush(later).unwrap();
        let count = |t: &str| h.db.query_row(&format!("SELECT COUNT(*) FROM {t}"), [], |r| r.get::<_, i64>(0)).unwrap();
        assert_eq!((count("t_sec"), count("t_min"), count("t_hour")), (0, 0, 1));
        assert_eq!(h.range(later, NOW, later, 4, None).unwrap()[0], b(9, 9));
    }

    #[test]
    fn empty_ranges_are_safe() {
        assert!(mem().range(NOW, NOW, NOW, 0, None).unwrap().is_empty());
        assert_eq!(mem().range(NOW, NOW, NOW - 5, 2, None).unwrap(), [b(0, 0); 2]);
    }
}
