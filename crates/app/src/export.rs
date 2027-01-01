//! Saving the open page as a CSV file.
use crate::{model::port_name, time::now, traffic::{place, why}, usage::{rest, title}, OrcaWire};
use gpui::Context;
use orcawire_proto::*;
use std::{io::{self, Write}, path::{Path, PathBuf}};

/// Host and program names come from outside, and spreadsheets run cells that start like a formula.
/// An apostrophe in front keeps them text. Where a semicolon separates columns, a spreadsheet also
/// starts a new cell at each one inside the text.
fn tame(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut start = true;
    for c in s.chars() {
        let c = if c.is_control() { ' ' } else { c };
        if start && matches!(c, '=' | '+' | '-' | '@' | '＝' | '＋' | '－' | '＠') { out.push('\'') }
        start = c == ';' || (start && (c.is_whitespace() || c == '"'));
        out.push(c);
    }
    out
}

/// RFC 4180: CRLF line ends, and quotes around cells that need them.
fn csv(rows: &[Vec<String>]) -> String {
    let mut out = String::from("\u{feff}"); // Tells Excel it is UTF-8.
    for r in rows {
        for (i, cell) in r.iter().enumerate() {
            let cell = tame(cell);
            if i > 0 { out.push(',') }
            if cell.contains([',', ';', '"']) || cell.trim() != cell { out.extend(["\"", &cell.replace('"', "\"\""), "\""]) } else { out.push_str(&cell) }
        }
        out.push_str("\r\n");
    }
    out
}

/// 2026-12-28T09:42:10Z
fn iso(at: i64) -> String {
    let (z, s) = (at.div_euclid(86_400) + 719_468, at.rem_euclid(86_400));
    // Civil date from a day count, with years starting in March.
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + z.div_euclid(146_097) * 400 + (m <= 2) as i64;
    format!("{y:04}-{m:02}-{:02}T{:02}:{:02}:{:02}Z", doy - (153 * mp + 2) / 5 + 1, s / 3_600, s / 60 % 60, s % 60)
}

fn header(names: &[&str]) -> Vec<String> {
    names.iter().map(|n| n.to_string()).collect()
}

fn write(path: &Path, typed_type: bool, text: &str) -> io::Result<()> {
    // The dialog asked before replacing the name it showed, not the one with .csv added.
    let mut open = std::fs::OpenOptions::new();
    open.write(true);
    if typed_type { open.create(true).truncate(true) } else { open.create_new(true) };
    open.open(path)?.write_all(text.as_bytes())
}

fn sorry(e: &io::Error, name: &str) -> String {
    match (e.kind(), e.raw_os_error()) {
        (_, Some(32 | 33)) => format!("{name} is open in another program. Close it there, then export again."),
        (io::ErrorKind::PermissionDenied, _) => format!("Windows didn't allow saving {name} there. Choose another folder."),
        (io::ErrorKind::AlreadyExists, _) => format!("{name} already exists. Export again with another name."),
        (io::ErrorKind::StorageFull, _) => format!("The disk is full, so {name} isn't complete. Free some space or choose another drive, then export again."),
        (io::ErrorKind::NotFound, _) => format!("{name} couldn't be saved because its folder is gone. Choose another folder."),
        _ => format!("{name} couldn't be saved. {e}"),
    }
}

impl OrcaWire {
    pub fn export_usage(&mut self, cx: &mut Context<Self>) {
        let Some(u) = &self.usage else { return };
        let by = u.by;
        let app = |id: AppId| self.model.apps.get(&id).map_or_else(|| ["Unknown app".to_string(), String::new()], |a| [a.info.name.clone(), a.info.path.clone()]);
        let (from, to) = (iso(u.from), iso(u.to));
        let (what, first) = match by { Dimension::App => ("apps", ""), Dimension::Host => ("hosts", "Host"), Dimension::Country => ("countries", "Country"), Dimension::Port => ("types", "Port") };
        let mut names = vec!["From (UTC)", "To (UTC)"];
        if by != Dimension::App { names.push(first) }
        if by == Dimension::Port { names.push("Usual use") }
        names.extend(["App", "File", "Downloaded (bytes)", "Uploaded (bytes)"]);
        let mut rows = vec![header(&names)];
        // One line for each app behind a row, so the figures add up without counting twice.
        for r in u.shown() {
            let mut put = |[name, path]: [String; 2], b: Bytes| {
                let mut line = vec![from.clone(), to.clone()];
                if by != Dimension::App { line.push(if by == Dimension::Port { r.key.clone() } else { title(by, &r.key) }) }
                if by == Dimension::Port { line.push(port_name(&r.key).unwrap_or_default().into()) }
                line.extend([name, path, b.down.to_string(), b.up.to_string()]);
                rows.push(line);
            };
            if by == Dimension::App {
                put(r.key.parse().map_or_else(|_| ["Unknown app".into(), String::new()], app), r.bytes);
                continue;
            }
            r.apps.iter().for_each(|&(id, b)| put(app(id), b));
            let left = rest(r);
            if r.more > 0 || left != Bytes::default() {
                put([match r.more { 0 => "Not known".into(), 1 => "1 more app".into(), n => format!("{n} more apps") }, String::new()], left);
            }
        }
        self.save(format!("OrcaWire {what} {}.csv", &iso(now())[..10]), rows, cx);
    }

    pub fn export_log(&mut self, cx: &mut Context<Self>) {
        let mut rows = vec![header(&["Time (UTC)", "Event", "App", "File", "Host or address", "Address", "Port", "Country", "Reason", "Attempts", "Details"])];
        rows.extend(self.log.shown().map(|e| {
            let (name, path) = e.app.and_then(|a| self.model.apps.get(&a)).map_or_else(Default::default, |a| (a.info.name.clone(), a.info.path.clone()));
            let mut line = vec![iso(e.at), e.title(&self.model), name, path];
            line.extend(match &e.block {
                Some((r, reason, n)) => [place(r), r.addr.to_string(), r.port.to_string(), r.country.map_or(String::new(), |c| String::from_utf8_lossy(&c).into()), why(*reason).into(), n.to_string()],
                None => Default::default(),
            });
            line.push(e.text.clone());
            line
        }));
        self.save(format!("OrcaWire log {}.csv", &iso(now())[..10]), rows, cx);
    }

    pub fn export_changes(&mut self, cx: &mut Context<Self>) {
        let mut rows = vec![header(&["First (UTC)", "Last (UTC)", "Times", "Area", "What happened", "Name", "Where", "Before", "After", "Program", "Program file", "While not watching"])];
        rows.extend(self.theft.shown().map(|c| {
            let (name, path) = match &c.actor {
                Actor::Program { name, path } => (name.clone(), path.clone()),
                _ => (crate::theft::program(c), String::new()),
            };
            vec![
                iso(c.first), iso(c.last), c.count.to_string(), format!("{:?}", c.area), crate::theft::title(c), c.what.clone(), c.place.clone(),
                c.before.clone().unwrap_or_default(), c.after.clone().unwrap_or_default(), name, path, if c.earlier { "Yes".into() } else { String::new() },
            ]
        }));
        self.save(format!("OrcaWire changes {}.csv", &iso(now())[..10]), rows, cx);
    }

    /// Asks where, then writes away from the interface thread.
    fn save(&mut self, name: String, rows: Vec<Vec<String>>, cx: &mut Context<Self>) {
        if std::mem::replace(&mut self.exporting, true) {
            return; // Its dialog is still open.
        }
        // No folder: Windows opens the one used last.
        let chosen = cx.prompt_for_new_path(Path::new(""), Some(&name));
        cx.spawn(async move |this, cx| {
            let done = match chosen.await {
                Ok(Ok(Some(path))) => {
                    let typed_type = path.extension().is_some();
                    let path: PathBuf = if typed_type { path } else { path.with_extension("csv") };
                    let name = path.file_name().map_or_else(|| "The file".into(), |n| n.to_string_lossy().into_owned());
                    let count = rows.len() - 1;
                    let job = cx.background_executor().spawn(async move { write(&path, typed_type, &csv(&rows)) });
                    Some(match job.await {
                        Ok(()) => Ok(format!("Saved {name}, {count} {}.", if count == 1 { "row" } else { "rows" })),
                        Err(e) => Err(sorry(&e, &name)),
                    })
                }
                Ok(Ok(None)) => None,
                _ => Some(Err("Windows couldn't open the Save dialog. Try again.".into())),
            };
            let _ = this.update(cx, |w, cx| {
                w.exporting = false;
                match done {
                    Some(Ok(text)) => w.say(text, None, cx),
                    Some(Err(text)) => (w.notice, w.problem) = (None, Some(text)),
                    None => {}
                }
                cx.notify();
            });
        }).detach();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cells_are_quoted_and_never_formulas() {
        let line = |s: &str| csv(&[vec![s.into(), "2".into()]]);
        assert_eq!(line("plain.example"), "\u{feff}plain.example,2\r\n");
        assert_eq!(line("a,\"b\""), "\u{feff}\"a,\"\"b\"\"\",2\r\n");
        for (bad, good) in [("=1+1", "'=1+1"), ("+x", "'+x"), ("-x", "'-x"), ("@SUM(A1)", "'@SUM(A1)"), (" =x", " '=x"), ("\t=x", " '=x"), ("a\r\n=x", "a  =x"), ("a;=x", "a;'=x"), ("＝x", "'＝x"), ("a-b=c", "a-b=c")] {
            assert_eq!(tame(bad), good, "{bad:?}");
        }
        assert_eq!(line("x\r\ny"), "\u{feff}x  y,2\r\n");
    }

    #[test]
    fn times_are_iso() {
        assert_eq!([iso(0), iso(1_709_209_805), iso(1_798_416_000), iso(951_782_400)], ["1970-01-01T00:00:00Z", "2024-02-29T12:30:05Z", "2026-12-28T00:00:00Z", "2000-02-29T00:00:00Z"]);
    }

    #[test]
    fn files_are_written_whole_and_not_replaced_unasked() {
        let path = std::env::temp_dir().join(format!("orcawire-export-{}.csv", std::process::id()));
        write(&path, true, "long first text").unwrap();
        write(&path, true, "short").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "short");
        let e = write(&path, false, "x").unwrap_err();
        assert_eq!(sorry(&e, "a.csv"), "a.csv already exists. Export again with another name.");
        std::fs::remove_file(path).unwrap();
    }
}
