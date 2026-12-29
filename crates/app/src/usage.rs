//! Totals by app, host, country and type, and which apps are behind each.
use crate::{assets::{flag, icon}, glide, graph::Range, model::{add, human, port_name, Model}, motion, pages::{step, PAGE}, theme::Theme, ui::*, OrcaWire};
use gpui::{canvas, div, fill, font, linear_color_stop, linear_gradient, point, prelude::*, px, size, uniform_list, AnyElement, Bounds, Context, FontWeight, KeyDownEvent, Pixels, ScrollStrategy, SharedString, TextRun, UniformListScrollHandle, Window};
use orcawire_proto::*;
use std::{collections::HashSet, time::Duration};

/// Between the picture, the name and the next app of a row.
const GAP: f32 = 6.;
const NEXT: f32 = 16.;
/// The room kept for "+99".
const PLUS: f32 = 30.;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Item {
    Group(usize),
    /// Row, and place in its list of apps.
    App(usize, usize),
    /// Apps the service counted but did not name.
    Rest(usize),
    End,
}

/// One answer from the service, flattened to lines of equal height for the list.
pub struct Table {
    pub by: Dimension,
    pub from: i64,
    pub to: i64,
    pub rows: Vec<UsageRow>,
    items: Vec<Item>,
    /// Over the rows that pass the filter.
    sum: Bytes,
    /// The largest single figure, down or up. All bars are measured against it.
    max: u64,
    open: HashSet<String>,
    at: Option<usize>,
    /// Apps whose name matches the filter; they are listed first in a row.
    hits: HashSet<AppId>,
    list: UniformListScrollHandle,
}

impl Table {
    pub fn new(by: Dimension, (from, to): (i64, i64), rows: Vec<UsageRow>) -> Self {
        Self { by, from, to, rows, items: vec![], sum: Bytes::default(), max: 1, open: HashSet::new(), at: None, hits: HashSet::new(), list: Default::default() }
    }

    /// Newer figures for the same grouping keep what is unfolded, marked and scrolled to.
    pub fn renew(&mut self, old: Self) {
        if self.by == old.by {
            self.at = old.at.and_then(|i| old.key(i)).and_then(|(key, app)| {
                let r = self.rows.iter().position(|r| r.key == key)?;
                self.items.iter().position(|i| match (*i, app) { (Item::Group(n), None) => n == r, (Item::App(n, a), Some(id)) => n == r && self.rows[n].apps[a].0 == id, _ => false })
            });
            self.list = old.list;
        }
    }

    fn key(&self, i: usize) -> Option<(&str, Option<AppId>)> {
        match *self.items.get(i)? {
            Item::Group(r) => Some((&self.rows[r].key, None)),
            Item::App(r, a) => Some((&self.rows[r].key, Some(self.rows[r].apps[a].0))),
            _ => None,
        }
    }

    pub fn sift(&mut self, query: &str, model: &Model) {
        let q = query.trim().to_lowercase();
        self.hits = if q.is_empty() { HashSet::new() } else { model.apps.values().filter(|r| r.info.name.to_lowercase().contains(&q)).map(|r| r.info.id).collect() };
        (self.items, self.sum, self.max) = (vec![], Bytes::default(), 1);
        for (i, r) in self.rows.iter().enumerate() {
            let named = match self.by {
                Dimension::App => r.key.parse().is_ok_and(|id| self.hits.contains(&id)),
                Dimension::Port => r.key.contains(&q) || port_name(&r.key).is_some_and(|n| n.to_lowercase().contains(&q)),
                _ => title(self.by, &r.key).to_lowercase().contains(&q),
            };
            if !(q.is_empty() || named || r.apps.iter().any(|a| self.hits.contains(&a.0))) {
                continue;
            }
            add(&mut self.sum, r.bytes);
            self.max = self.max.max(r.bytes.down).max(r.bytes.up);
            self.items.push(Item::Group(i));
            if self.open.contains(&r.key) {
                self.items.extend((0..r.apps.len()).map(|a| Item::App(i, a)));
                if r.more > 0 { self.items.push(Item::Rest(i)) }
            }
        }
        if q.is_empty() && self.rows.len() >= PAGE { self.items.push(Item::End) }
        self.at = None;
    }

    /// The rows on screen, folded or not.
    pub fn shown(&self) -> impl Iterator<Item = &UsageRow> {
        self.items.iter().filter_map(|i| match i { Item::Group(r) => self.rows.get(*r), _ => None })
    }

    fn toggle(&mut self, r: usize) {
        let Some(row) = self.rows.get(r).filter(|r| !r.apps.is_empty()) else { return };
        let Some(i) = self.items.iter().position(|i| *i == Item::Group(r)) else { return };
        let inside = (0..row.apps.len()).map(|a| Item::App(r, a)).chain((row.more > 0).then_some(Item::Rest(r)));
        if self.open.remove(&row.key) {
            self.items.drain(i + 1..i + 1 + inside.count());
        } else {
            self.open.insert(row.key.clone());
            self.items.splice(i + 1..i + 1, inside.collect::<Vec<_>>());
        }
        self.at = Some(i);
    }
}

impl Table {
    /// Marks the first row for the keys, unless one is marked.
    pub fn mark_first(&mut self) {
        self.at = self.at.or((!self.items.is_empty()).then_some(0));
    }
}

/// What a row is called.
pub fn title(by: Dimension, key: &str) -> String {
    match by {
        Dimension::Port => format!("Port {key}"),
        Dimension::Country if key == "ZZ" || key.is_empty() => "Unknown country".into(),
        Dimension::Host if key == "Other" => "Other hosts".into(),
        _ => key.into(),
    }
}

/// What the apps sent with a row leave over.
pub fn rest(r: &UsageRow) -> Bytes {
    let named = r.apps.iter().fold(Bytes::default(), |mut a, x| { add(&mut a, x.1); a });
    Bytes { down: r.bytes.down.saturating_sub(named.down), up: r.bytes.up.saturating_sub(named.up) }
}

/// How many names fit, keeping room for the count of those that do not. The first always shows.
fn fit(widths: &[f32], more: u32, room: f32) -> usize {
    let mut used = 0.;
    let mut n = 0;
    for (i, w) in widths.iter().enumerate() {
        used += w + if i > 0 { NEXT } else { 0. };
        let last = i + 1 == widths.len() && more == 0;
        if used + if last { 0. } else { NEXT + PLUS } <= room { n = i + 1 }
    }
    n.max(widths.len().min(1))
}

fn share(part: Bytes, whole: Bytes) -> String {
    let (part, whole) = (part.down + part.up, whole.down + whole.up);
    match part.saturating_mul(100).checked_div(whole) {
        None | Some(0) if part == 0 => "0%".into(),
        None | Some(0) => "Under 1%".into(),
        Some(_) => format!("{}%", ((part as f64 / whole as f64 * 100.).round() as u64).min(if part < whole { 99 } else { 100 })),
    }
}

/// The bars of a row: how far they reach from a line of one pixel, and how much of that is the bright outer edge.
const ABOVE: f32 = 10.;
const BELOW: f32 = 7.;
const RIM: f32 = 2.;

/// How long a bar is, in device pixels. What is there can be seen, however little it is.
fn length(v: u64, max: u64, room: f32) -> f32 {
    if v == 0 { 0. } else { (v as f64 / max.max(1) as f64 * room as f64).round().clamp(1., room.max(1.) as f64) as f32 }
}

/// How much of their length the bars have when they begin to rise.
const LOW: f32 = 0.4;
const RISE: Duration = Duration::from_millis(300);

/// Downloads above the line and uploads below it, both from the left, in the colours of the waves. `risen` is how much
/// of their length they have reached.
fn bars(b: Bytes, max: u64, risen: f32, t: Theme) -> impl IntoElement {
    canvas(|_, _, _| (), move |at: Bounds<Pixels>, _, w, _| {
        let (scale, left) = (w.scale_factor(), at.origin.x);
        let mid = (at.center().y - px((ABOVE + 1. + BELOW) / 2. - ABOVE)).round();
        let room = (f32::from(at.size.width) * scale).floor();
        let mut block = |y: Pixels, wide: Pixels, high: f32, ink: gpui::Background| w.paint_quad(fill(Bounds::new(point(left, y), size(wide, px(high))), ink));
        block(mid, at.size.width, 1., t.edge.opacity(0.5).into());
        for (v, high, below, crest, deep) in [(b.down, ABOVE, false, t.down, t.down_deep), (b.up, BELOW, true, t.up, t.up_deep)] {
            let wide = px((length(v, max, room) * risen).max(1.) / scale);
            if v == 0 { continue }
            let (rim, body) = if below { (mid + px(1. + high - RIM), mid + px(1.)) } else { (mid - px(high), mid - px(high - RIM)) };
            // Darker than the rim from the start, as in a wave.
            let top = deep.blend(crest.opacity(0.7));
            block(body, wide, high - RIM, linear_gradient(if below { 0. } else { 180. }, linear_color_stop(top, 0.), linear_color_stop(deep, 1.)));
            block(rim, wide, RIM, crest.into());
        }
    }).size_full()
}

/// The whole text of something cut short.
struct Full(SharedString);
impl Render for Full {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = *cx.global::<Theme>();
        div().mt(px(4.)).max_w(px(560.)).px(px(8.)).py(px(4.)).bg(t.text).text_color(t.ground).rounded(px(3.)).font_family("IBM Plex Sans").text_size(px(12.)).line_height(px(16.)).child(self.0.clone())
    }
}

/// Column widths for the room there is.
#[derive(Clone, Copy)]
struct Plan {
    name: f32,
    bar: f32,
    apps: f32,
    /// The longest an app's name may be in the row it is behind.
    longest: f32,
}

impl Plan {
    fn new(window: &Window, by: Dimension) -> Self {
        let width = f32::from(window.viewport_size().width);
        let name = if width < 1000. { 208. } else { (width * 0.24).min(360.) };
        let bar = (width * 0.09).clamp(72., 160.);
        // The fold mark and picture, two columns of figures, and the gaps between seven things.
        let taken = 2. * PAD + 14. + 24. + name + bar + 2. * COL + 6. * 12.;
        Self { name, bar, apps: if by == Dimension::App { 0. } else { (width - taken).max(0.) }, longest: if width < 1300. { 150. } else { 260. } }
    }
}

impl OrcaWire {
    /// Lets the bars rise to their length, all together.
    pub fn raise(&mut self) {
        self.risen.jump(LOW);
        self.risen.to(1., RISE, motion::out);
    }

    /// Asks for what was just chosen. Its bars rise when the answer is there.
    fn choose_usage(&mut self, by: Dimension, days: i64, cx: &mut Context<Self>) {
        self.rising = (by, days) != (self.by, self.days);
        (self.by, self.days) = (by, days);
        self.refresh(cx)
    }

    pub fn usage_page(&mut self, t: Theme, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let dims = [("Apps", Dimension::App), ("Hosts", Dimension::Host), ("Countries", Dimension::Country), ("Types", Dimension::Port)];
        // Only app totals are kept for a year; everything else for 90 days.
        let spans = [("24 hours", 1i64), ("7 days", 7), ("30 days", 30), if self.by == Dimension::App { ("1 year", 365) } else { ("90 days", 90) }];
        let ring = self.keys;
        self.risen.show(motion::BRIEF, window, cx);
        let wire = glide::tabs("by", dims.iter().position(|d| d.1 == self.by), window, cx);
        let some = self.usage.as_ref().is_some_and(|u| !u.items.is_empty());
        let bar = div().h(px(BAR)).flex_none().pl(px(PAD - 12.)).pr(px(PAD)).flex().items_center()
            .children(dims.map(|(n, d)| gliding(n, n, self.by == d, &wire, ring, t).on_click(cx.listener(move |w, _, _, cx| {
                w.filter.update(cx, |f, cx| { f.set_placeholder(if d == Dimension::App { "Find an app" } else { "Filter by name or app" }); cx.notify() });
                w.choose_usage(d, match w.days { 90 | 365 => if d == Dimension::App { 365 } else { 90 }, days => days }, cx)
            }))))
            .child(div().flex_1()).child(views("days", &spans, self.days, ring, t, window, cx, |w, d, _, cx| w.choose_usage(w.by, d, cx)))
            .when(some, |d| d.child(div().ml(px(16.)).child(button("export", "Export", t.text, ring, t).on_click(cx.listener(|w, _, _, cx| w.export_usage(cx))))));
        let page = div().flex_1().min_h_0().flex().flex_col().child(bar);
        let Some(u) = &self.usage else { return page.into_any_element() };
        let (by, count) = (u.by, u.items.len());
        let label = match by { Dimension::App => "App", Dimension::Host => "Host", Dimension::Country => "Country", Dimension::Port => "Type" };
        let list = if u.rows.is_empty() { empty(t, "Nothing recorded for this period", if by == Dimension::App { "App totals are kept for a year." } else { "Hosts, countries and types are kept for 90 days." }) } else if count == 0 {
            empty(t, "Nothing matches", match by {
                Dimension::App => "The filter looks at app names.",
                Dimension::Host => "The filter looks at host names and at the apps that contacted them.",
                Dimension::Country => "The filter looks at two-letter country codes and at the apps behind each one.",
                Dimension::Port => "The filter looks at ports, their usual use and the apps behind each one.",
            })
        } else {
            crate::scroll::listed("usage-bar", &u.list, t, uniform_list("usage", count, cx.processor(move |w: &mut Self, r: std::ops::Range<usize>, window: &mut Window, cx| {
                let (plan, focused) = (Plan::new(window, by), w.list_focus.is_focused(window));
                r.map(|i| w.usage_line(i, plan, focused, t, window, cx)).collect::<Vec<_>>()
            })).track_scroll(u.list.clone()).flex_1()).child(crate::scene::floor_under(t, count)).into_any_element()
        };
        page.child(div().flex_none().px(px(PAD)).py(px(16.)).flex().items_end().gap(px(32.)).bg(t.behind(t.plot)).children([("Downloaded", u.sum.down, t.down, "arrow-down"), ("Uploaded", u.sum.up, t.up, "arrow-up")]
                .map(|(n, v, c, g)| div().min_w(px(120.)).flex_none().child(div().flex().items_center().gap(px(6.)).child(icon(g, 14., c)).child(small(t, n))).child(div().text_size(px(24.)).line_height(px(32.)).font_weight(FontWeight::MEDIUM).child(human(v)))))
                .when(by == Dimension::Port, |d| d.child(div().flex_1().flex().justify_end().child(small(t, "Each port is shown with its usual use. That does not prove what the traffic was.").max_w(px(300.)).pb(px(4.))))))
            .child(div().id("usage-list").flex_1().min_h_0().flex().flex_col().track_focus(&self.list_focus).on_key_down(cx.listener(Self::usage_key))
                .child(head(t).child(div().w(px(if by == Dimension::App { 24. } else { 50. })).flex_none().child(label)).child(div().w(px(200.)).flex_none().text_size(px(14.)).text_color(t.text).child(self.filter.clone())).child(div().flex_1())
                    .child(col(COL).child("Downloaded")).child(col(COL).child("Uploaded")))
                .child(list)).into_any_element()
    }

    /// Puts an answer on the page.
    pub fn show_usage(&mut self, rows: Vec<UsageRow>, cx: &mut Context<Self>) {
        let mut new = Table::new(self.by, self.asked, rows);
        let old = self.usage.take();
        if let Some(o) = old.as_ref().filter(|o| o.by == new.by) { new.open = o.open.clone() }
        new.sift(&self.filter.read(cx).text(), &self.model);
        if let Some(o) = old { new.renew(o) }
        self.usage = Some(new);
        if std::mem::take(&mut self.rising) { self.raise() }
    }

    pub fn sift(&mut self, cx: &mut Context<Self>) {
        let q = self.filter.read(cx).text();
        if let Some(u) = &mut self.usage {
            u.sift(&q, &self.model);
            u.list.scroll_to_item(0, ScrollStrategy::Top);
        }
        cx.notify();
    }

    /// For sample mode: the first row unfolded, with a long name among its apps.
    pub fn usage_scene(&mut self, cx: &mut Context<Self>) {
        self.prompts.iter().map(|p| p.app.clone()).for_each(|a| self.model.put_app(a));
        let Some(u) = &mut self.usage else { return };
        u.rows.iter_mut().for_each(|r| if let Some(a) = r.apps.get_mut(1) { a.0 = 10 });
        u.toggle(0);
        cx.notify();
    }

    fn usage_key(&mut self, e: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        if !self.list_focus.is_focused(window) || e.keystroke.modifiers.modified() {
            return;
        }
        let Some(u) = &mut self.usage else { return };
        let key = e.keystroke.key.as_str();
        let item = u.at.and_then(|i| u.items.get(i).copied());
        let folded = |u: &Table, r: usize| !u.open.contains(&u.rows[r].key);
        match (key, item) {
            ("enter" | "space", Some(Item::Group(r))) if !e.is_held => match u.by {
                Dimension::App => if let Ok(id) = u.rows[r].key.parse() { self.open_behind(id, cx) },
                _ => u.toggle(r),
            },
            ("enter" | "space", Some(Item::App(r, a))) if !e.is_held => { let id = u.rows[r].apps[a].0; self.open_behind(id, cx) }
            ("right", Some(Item::Group(r))) if folded(u, r) => u.toggle(r),
            ("left", Some(Item::Group(r))) if !folded(u, r) => u.toggle(r),
            ("left", Some(Item::App(r, _))) => {
                u.at = u.items.iter().position(|i| *i == Item::Group(r));
                if let Some(i) = u.at { u.list.scroll_to_item(i, ScrollStrategy::Top) }
            }
            _ => {
                let Some(i) = step(key, u.at, u.items.len(), |i| matches!(u.items[i], Item::Group(_) | Item::App(..))) else { return };
                u.at = Some(i);
                u.list.scroll_to_item(i, ScrollStrategy::Top);
            }
        }
        cx.notify();
    }

    /// An app's page, over about the same period as this one.
    fn open_behind(&mut self, id: AppId, cx: &mut Context<Self>) {
        self.open_app_for(id, match self.days { 1 => Range::Day, 7 => Range::Week, _ => Range::Month }, cx);
    }

    fn app_name(&self, id: AppId) -> String {
        self.model.apps.get(&id).map_or_else(|| "Unknown app".into(), |a| a.info.name.clone())
    }

    fn picture(&mut self, id: AppId, side: f32, t: Theme, cx: &mut Context<Self>) -> AnyElement {
        let path = self.model.apps.get(&id).map(|a| a.info.path.clone());
        match path.and_then(|p| self.app_icon(&p, cx)) {
            Some(i) => gpui::img(i).size(px(side)).flex_none().into_any_element(),
            None => icon("app-window", side, t.muted).into_any_element(),
        }
    }

    fn usage_line(&mut self, i: usize, plan: Plan, focused: bool, t: Theme, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let Some(u) = &self.usage else { return row(t).into_any_element() };
        let risen = self.risen.now();
        let (by, max, here) = (u.by, u.max, focused && u.at == Some(i));
        let figures = move |b: Bytes| [div().map(|d| if by == Dimension::App { d.flex_1() } else { d.w(px(plan.bar)).flex_none() }).h_full().child(bars(b, max, risen, t)),
            figure(b.down, false, t).w(px(COL)).flex_none(), figure(b.up, false, t).w(px(COL)).flex_none()];
        let line = row(t).id(("usage", i)).when(here, |d| d.relative().bg(t.hover).child(div().absolute().left_0().top_0().bottom_0().w(px(3.)).bg(t.accent)));
        let press = move |d: gpui::Stateful<gpui::Div>| d.cursor_pointer().hover(move |s| s.bg(t.hover)).active(move |s| s.bg(t.pressed));
        match u.items.get(i).copied() {
            Some(Item::Group(r)) if by == Dimension::App => {
                let (b, id) = (u.rows[r].bytes, u.rows[r].key.parse::<AppId>().ok().filter(|id| self.model.apps.contains_key(id)));
                let glyph = match id { Some(id) => self.picture(id, 24., t, cx), None => app_image(None, t) };
                let name = id.map_or("Unknown app".into(), |id| self.app_name(id));
                line.child(div().w(px(296.)).flex_none().flex().items_center().gap(px(12.)).child(lead(glyph)).child(strong(name).min_w_0().truncate()))
                    .children(figures(b))
                    .when_some(id, |d, id| press(d).on_click(cx.listener(move |w, _, _, cx| w.open_behind(id, cx)))).into_any_element()
            }
            Some(Item::Group(r)) => {
                let row = &u.rows[r];
                let (b, more, can, open) = (row.bytes, row.more, !row.apps.is_empty(), u.open.contains(&row.key));
                let (name, usual) = (title(by, &row.key), (by == Dimension::Port).then(|| port_name(&row.key)).flatten());
                let glyph = match (by, row.key.as_bytes()) {
                    (Dimension::Country, &[a, b]) => flag([a, b]),
                    (Dimension::Port, _) => Some(icon("plugs", 18., t.muted).into_any_element()),
                    _ => None,
                }.unwrap_or_else(|| icon("globe", 18., t.muted).into_any_element());
                // Apps the filter asked for come first, so a match is never among those left out.
                let mut ids: Vec<AppId> = row.apps.iter().map(|a| a.0).collect();
                ids.sort_by_key(|id| !u.hits.contains(id));
                let names: Vec<String> = ids.iter().map(|id| self.app_name(*id)).collect();
                let widths: Vec<f32> = names.iter().map(|n| 16. + GAP + wide(n, 12., window).min(plan.longest)).collect();
                let n = fit(&widths, more, plan.apps);
                let left = (ids.len() - n) as u32 + more;
                let apps: Vec<_> = ids.into_iter().zip(names).take(n).map(|(id, name)| div().min_w_0().flex().items_center().gap(px(GAP)).child(self.picture(id, 16., t, cx))
                    .child(small(t, name).text_color(t.text).min_w_0().max_w(px(plan.longest)).truncate())).collect();
                let cut = wide(&name, 14., window) > plan.name;
                line.child(div().w(px(14.)).flex_none().when(can, |d| d.child(icon(if open { "caret-down" } else { "caret-right" }, 14., t.muted)))).child(lead(glyph))
                    .child(div().id(("name", i)).w(px(plan.name)).flex_none().child(strong(name.clone()).truncate()).children(usual.map(|u| small(t, format!("{u}, usually")).truncate()))
                        .when(cut, |d| d.tooltip(move |_, cx| cx.new(|_| Full(name.clone().into())).into())))
                    .child(div().flex_1().min_w_0().flex().items_center().gap(px(NEXT)).children(apps).when(left > 0, |d| d.child(small(t, format!("+{left}")).flex_none())))
                    .children(figures(b))
                    .when(can, |d| press(d).on_click(cx.listener(move |w, _, _, cx| {
                        if let Some(u) = &mut w.usage { u.toggle(r) }
                        cx.notify()
                    }))).into_any_element()
            }
            Some(item @ (Item::App(r, _) | Item::Rest(r))) => {
                let row = &u.rows[r];
                let whole = row.bytes;
                let (id, b, name) = match item {
                    Item::App(_, a) => (Some(row.apps[a].0), row.apps[a].1, self.app_name(row.apps[a].0)),
                    _ => (None, rest(row), if row.more == 1 { "1 more app".into() } else { format!("{} more apps", row.more) }),
                };
                let known = id.filter(|id| self.model.apps.contains_key(id));
                let glyph = id.map(|id| self.picture(id, 20., t, cx));
                let of = match by { Dimension::Host => "host", Dimension::Country => "country", _ => "port" };
                line.bg(if here { t.hover } else { t.plot }).child(div().w(px(14.)).flex_none()).child(lead(div()))
                    .child(div().w(px(plan.name)).flex_none().flex().items_center().gap(px(8.)).child(div().w(px(20.)).flex_none().children(glyph))
                        .child(div().min_w_0().truncate().when(known.is_none(), |d| d.text_color(t.muted)).child(name)))
                    .child(small(t, format!("{} of this {of}", share(b, whole))).flex_1().min_w_0().truncate())
                    .children(figures(b))
                    .when_some(known, |d, id| press(d).on_click(cx.listener(move |w, _, _, cx| {
                        if let Some(u) = &mut w.usage { u.at = Some(i) }
                        w.open_behind(id, cx)
                    }))).into_any_element()
            }
            Some(Item::End) => row(t).border_b_0().child(small(t, format!("The {PAGE} largest are listed."))).into_any_element(),
            None => row(t).into_any_element(),
        }
    }
}

fn wide(text: &str, size: f32, window: &Window) -> f32 {
    // Names come from files on disk, and the shaper takes single lines only.
    let text = text.replace('\n', " ");
    let mut face = font("IBM Plex Sans");
    if size > 12. { face.weight = FontWeight::MEDIUM }
    let run = TextRun { len: text.len(), font: face, color: gpui::black(), background_color: None, underline: None, strikethrough: None };
    f32::from(window.text_system().shape_line(text.into(), px(size), &[run], None).width).ceil()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{demo_apps, demo_usage};

    fn table(by: Dimension) -> (Table, Model) {
        let mut m = Model::default();
        demo_apps().into_iter().for_each(|a| m.put_app(a));
        let mut t = Table::new(by, (0, 1), demo_usage(by));
        t.sift("", &m);
        (t, m)
    }

    #[test]
    fn rows_unfold_in_place_and_fold_again() {
        let (mut t, m) = table(Dimension::Port);
        let folded = t.items.clone();
        let (apps, more) = (t.rows[0].apps.len(), t.rows[0].more);
        assert!(apps > 1 && more > 0);
        t.toggle(0);
        assert_eq!((t.items.len(), t.items[1], t.items[apps + 1], t.items[apps + 2]), (folded.len() + apps + 1, Item::App(0, 0), Item::Rest(0), Item::Group(1)));
        // Newer figures for the same grouping keep it open and the mark on the same app.
        t.at = Some(2);
        let mut rows = demo_usage(Dimension::Port);
        rows.swap(0, 1);
        let mut new = Table::new(Dimension::Port, (0, 1), rows);
        new.open = t.open.clone();
        new.sift("", &m);
        let marked = t.key(2).map(|(k, a)| (k.to_string(), a));
        t.toggle(0);
        assert_eq!(t.items, folded);
        t.toggle(0);
        t.at = Some(2);
        new.renew(t);
        assert_eq!(new.key(new.at.unwrap()).map(|(k, a)| (k.to_string(), a)), marked);
        assert!(new.at != Some(2));
    }

    #[test]
    fn the_filter_finds_ports_uses_and_apps() {
        let (mut t, m) = table(Dimension::Port);
        let keys = |t: &Table| t.shown().map(|r| r.key.clone()).collect::<Vec<_>>();
        t.sift("443", &m);
        assert_eq!(keys(&t), ["443"]);
        t.sift("name LOOKUP", &m);
        assert_eq!(keys(&t), ["53"]);
        assert_eq!(t.sum, t.rows.iter().find(|r| r.key == "53").unwrap().bytes);
        t.sift("orchard", &m);
        assert!(keys(&t).len() > 1 && t.hits.contains(&1));
        t.sift("no such thing", &m);
        assert!(t.items.is_empty() && t.sum == Bytes::default());
    }

    #[test]
    fn bars_share_one_scale_and_never_vanish() {
        assert_eq!([length(0, 900, 500.), length(1, 9_000_000_000, 500.), length(450, 900, 500.), length(900, 900, 500.)], [0., 1., 250., 500.]);
        assert_eq!((length(0, 0, 500.), length(5, 5, 0.)), (0., 1.));
        let (mut t, m) = table(Dimension::App);
        // The largest single figure, not a sum, whichever side it is on.
        assert_eq!(t.max, 4_812_000_000);
        t.rows[1].bytes.up = 9_000_000_000;
        t.sift("", &m);
        assert_eq!(t.max, 9_000_000_000);
        // Apps behind a row never have more than the row, so they fit the same scale.
        let (t, _) = table(Dimension::Port);
        assert!(t.rows.iter().flat_map(|r| &r.apps).all(|a| a.1.down <= t.max && a.1.up <= t.max));
    }

    #[test]
    fn names_fit_with_room_for_the_rest() {
        assert_eq!(fit(&[80., 80., 80.], 0, 272.), 3);
        assert_eq!(fit(&[80., 80., 80.], 1, 272.), 2);
        assert_eq!(fit(&[80., 80., 80.], 0, 230.), 2);
        assert_eq!((fit(&[300.], 0, 50.), fit(&[], 0, 50.)), (1, 0));
    }

    #[test]
    fn shares_never_round_to_nothing_or_everything() {
        let b = |down| Bytes { down, up: 0 };
        assert_eq!([share(b(0), b(9)), share(b(1), b(1000)), share(b(999), b(1000)), share(b(5), b(5)), share(b(0), b(0))], ["0%", "Under 1%", "99%", "100%", "0%"]);
        assert_eq!(rest(&UsageRow { key: "80".into(), bytes: b(10), apps: vec![(1, b(7))], more: 1 }), b(3));
    }
}
