//! Settings: the firewall and its profiles, what is recorded, the window, and what this is.
use crate::{glide, model::{human, round}, theme::{Appearance, Theme}, ui::*, OrcaWire};
use gpui::{div, point, prelude::*, px, AnyElement, Context, Div, Focusable, KeyDownEvent, SharedString, Stateful, Window};
use orcawire_proto::*;

/// Fits the smallest window.
const WIDTH: f32 = 800.;
const LIMITS: [(&str, Option<u64>); 5] = [("Off", Some(0)), ("50 GB", Some(50_000_000_000)), ("200 GB", Some(200_000_000_000)), ("1 TB", Some(1_000_000_000_000)), ("Custom", None)];

/// The tabs. The last one looked at stays open until OrcaWire is closed.
#[derive(Clone, Copy, PartialEq, Debug, Default)]
pub enum Section {
    #[default]
    Firewall,
    Data,
    Window,
    About,
}

const TABS: [(&str, Section); 4] = [("Firewall", Section::Firewall), ("Data", Section::Data), ("Window", Section::Window), ("About", Section::About)];

/// A question or a text field opened in place, on the row it belongs to.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Ask {
    AllowSeen,
    ClearHistory,
    AddProfile,
    Rename(ProfileId),
    Remove(ProfileId),
    Limit,
}

/// The lever of every on/off switch: filled and to the right when on.
pub fn knob(on: bool, t: Theme) -> Div {
    div().w(px(24.)).h(px(14.)).flex_none().p(px(2.)).flex().rounded(px(3.)).border_1().border_color(if on { t.text } else { t.edge })
        .when(on, |d| d.justify_end().bg(t.accent))
        .child(div().w(px(9.)).h_full().rounded(px(1.)).bg(if on { t.ground } else { t.edge }))
}

/// The lever on its way, `on` from 0 to 1. What fills the switch covers one lever and uncovers the other, so that each is
/// seen on its own ground.
pub fn knob_between(on: f32, t: Theme) -> Div {
    let lever = |ink| div().absolute().top(px(2.)).bottom(px(2.)).left(px(2. + 9. * on)).w(px(9.)).rounded(px(1.)).bg(ink);
    div().relative().w(px(24.)).h(px(14.)).flex_none().rounded(px(3.)).border_1().border_color(crate::theme::mix(t.edge, t.text, on)).child(lever(t.edge))
        .child(div().absolute().left_0().top_0().bottom_0().w(px(22. * on)).rounded(px(2.)).overflow_hidden().bg(t.accent).child(lever(t.ground)))
}

/// A switch with its state in words, as wide on as off.
fn switch(id: &'static str, on: bool, ring: bool, t: Theme) -> Stateful<Div> {
    div().id(id).tab_index(0).flex_none().h(px(28.)).px(px(10.)).flex().items_center().gap(px(8.)).rounded(px(3.)).border_1().border_color(t.edge).cursor_pointer()
        .hover(move |s| s.bg(t.lift)).active(move |s| s.bg(t.push)).when(ring, |d| d.focus(move |s| s.bg(t.lift).border_color(t.accent)))
        .child(knob(on, t)).child(div().w(px(22.)).child(if on { "On" } else { "Off" }))
}

fn line(title: impl Into<SharedString>, text: impl Into<SharedString>, t: Theme) -> Div {
    div().min_h(px(60.)).py(px(10.)).px(px(PAD)).flex().items_center().gap(px(16.)).border_b_1().border_color(t.line)
        .child(div().flex_1().min_w_0().child(strong(title)).child(small(t, text)))
}

/// Why a profile cannot be called this.
fn name_problem<'a>(name: &str, mut others: impl Iterator<Item = &'a str>) -> Option<&'static str> {
    if name.is_empty() {
        Some("Enter a name.")
    } else if others.any(|o| o.to_lowercase() == name.to_lowercase()) {
        Some("Another profile already has this name.")
    } else {
        None
    }
}

/// A whole number of gigabytes, with or without the unit.
fn gigabytes(text: &str) -> Option<u64> {
    let n = text.trim().to_lowercase();
    let n = n.strip_suffix("gb").unwrap_or(&n).trim_end();
    n.parse().ok().filter(|n| (1..=100_000).contains(n)).map(|n: u64| n * 1_000_000_000)
}

impl OrcaWire {
    pub fn settings_page(&self, t: Theme, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let wire = glide::tabs("section", TABS.iter().position(|x| x.1 == self.section), window, cx);
        let bar = div().h(px(BAR)).flex_none().pl(px(PAD - 12.)).flex().items_center().border_b_1().border_color(t.line)
            .children(TABS.map(|(name, to)| gliding(name, name, self.section == to, &wire, self.keys, t).on_click(cx.listener(move |w, _, window, cx| {
                // A question left open would otherwise wait, unseen, on the tab it belongs to.
                if w.asking.is_some() {
                    w.ask(None, window, cx);
                }
                w.show_section(to);
                cx.notify()
            }))));
        let rows = match self.section {
            Section::Firewall => std::iter::once(self.allow_row(t, cx)).chain(self.profile_rows(t, cx)).collect(),
            Section::Data => self.data_rows(t, cx),
            Section::Window => self.window_rows(t, cx).into(),
            Section::About => about_rows(t).into(),
        };
        div().flex_1().min_h_0().flex().flex_col().child(bar)
            .child(crate::scroll::scrolled("settings-bar", &self.settings_at, t, div().id("settings").flex_1().min_h_0().overflow_y_scroll().track_scroll(&self.settings_at)
                .child(div().w(px(WIDTH)).pb(px(24.)).flex().flex_col().children(rows))).child(crate::scene::floor_below(t, &self.settings_at)))
            .into_any_element()
    }

    /// Each tab starts at its top.
    pub fn show_section(&mut self, to: Section) {
        self.section = to;
        self.settings_at.set_offset(point(px(0.), px(0.)));
    }

    /// Opens a question, or closes it with `None`.
    fn ask(&mut self, what: Option<Ask>, window: &mut Window, cx: &mut Context<Self>) {
        if self.prepare(what, cx) {
            window.focus(&self.field.focus_handle(cx));
        } else {
            window.focus(&self.root);
        }
        cx.notify();
    }

    /// `ask` without moving the focus. True when there is something to type.
    pub fn prepare(&mut self, what: Option<Ask>, cx: &mut Context<Self>) -> bool {
        (self.asking, self.wrong) = (what, None);
        let (text, hint) = match what {
            Some(Ask::AddProfile) => (String::new(), "Name"),
            Some(Ask::Rename(id)) => (self.profiles.iter().find(|p| p.id == id).map_or(String::new(), |p| p.name.clone()), "Name"),
            Some(Ask::Limit) => (if self.plan.0.limit == 0 { String::new() } else { (self.plan.0.limit / 1_000_000_000).to_string() }, "GB a month"),
            _ => return false,
        };
        self.field.update(cx, |f, cx| {
            f.set_placeholder(hint);
            f.set_text(text, cx);
        });
        true
    }

    /// Enter in the text field, or the button beside it.
    pub fn submit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let text = self.field.read(cx).text().trim().to_string();
        let taken = |but: Option<ProfileId>| name_problem(&text, self.profiles.iter().filter(|p| Some(p.id) != but).map(|p| p.name.as_str()));
        self.wrong = match self.asking {
            Some(Ask::AddProfile) => taken(None),
            Some(Ask::Rename(id)) => taken(Some(id)),
            Some(Ask::Limit) if gigabytes(&text).is_none() => Some("Enter whole gigabytes, 1 to 100000."),
            _ => None,
        };
        if self.wrong.is_none() {
            match self.asking {
                Some(Ask::AddProfile) => self.add_profile(text),
                Some(Ask::Rename(id)) => self.rename_profile(id, text),
                Some(Ask::Limit) => if let Some(limit) = gigabytes(&text) { self.set_plan(Plan { limit, ..self.plan.0 }, cx) },
                _ => {}
            }
            self.ask(None, window, cx);
        }
        cx.notify();
    }

    fn set_plan(&mut self, plan: Plan, cx: &mut Context<Self>) {
        self.plan.0 = Plan { reset_day: plan.reset_day.clamp(1, 28), ..plan };
        self.send(ToService::SetPlan(self.plan.0));
        cx.notify();
    }

    /// The arrows and page keys scroll, as focus can be on something out of sight.
    pub fn settings_key(&mut self, e: &KeyDownEvent, _: &mut Window, cx: &mut Context<Self>) {
        let at = if self.service == crate::Service::Running { &self.settings_at } else { &self.setup_at };
        if !matches!(e.keystroke.key.as_str(), "home" | "end") && crate::detail::scroll_by(at, &e.keystroke.key) {
            cx.notify();
        }
    }

    fn opens(&self, id: impl Into<gpui::ElementId>, label: &'static str, what: Ask, t: Theme, cx: &mut Context<Self>) -> Stateful<Div> {
        button(id, label, t.text, self.keys, t).on_click(cx.listener(move |w, _, window, cx| w.ask(Some(what), window, cx)))
    }

    /// Last in a question about deleting, so that a double click on the button before it cancels.
    fn cancel(&self, t: Theme, cx: &mut Context<Self>) -> Stateful<Div> {
        button("cancel", "Cancel", t.text, self.keys, t).on_click(cx.listener(|w, _, window, cx| w.ask(None, window, cx)))
    }

    /// The text field with its buttons, on the row that asked for it.
    fn entry(&self, title: impl Into<SharedString>, text: impl Into<SharedString>, done: &'static str, t: Theme, cx: &mut Context<Self>) -> Div {
        line(title, self.wrong.map_or_else(|| text.into(), SharedString::from), t).bg(t.plot)
            .child(div().w(px(200.)).flex_none().child(self.field.clone()))
            .child(filled("submit", done, self.keys, t).on_click(cx.listener(|w, _, window, cx| w.submit(window, cx)))).child(self.cancel(t, cx))
    }

    fn allow_row(&self, t: Theme, cx: &mut Context<Self>) -> Div {
        let n = self.unruled().count();
        if self.asking == Some(Ask::AllowSeen) && n > 0 {
            return line(format!("Allow up to {n} {}?", if n == 1 { "app" } else { "apps" }), "Leaves out apps waiting for an answer and programs that run others, such as PowerShell.", t).bg(t.plot)
                .child(filled("allow-seen", "Allow", self.keys, t).on_click(cx.listener(|w, _, _, cx| w.allow_seen(cx)))).child(self.cancel(t, cx));
        }
        let title = "Allow apps already seen";
        if n == 0 {
            return line(title, "Every app seen so far that has a verified publisher has a rule or is waiting for your answer.", t);
        }
        line(title, "Allows most apps that have a verified publisher and no rule yet, so Ask to connect asks less often.", t).child(self.opens("ask-seen", "Allow them", Ask::AllowSeen, t, cx))
    }

    fn profile_rows(&self, t: Theme, cx: &mut Context<Self>) -> Vec<Div> {
        let current = self.profiles.iter().find(|p| p.id == self.profile).map_or(String::new(), |p| p.name.clone());
        let mut rows = vec![if self.asking == Some(Ask::AddProfile) {
            self.entry("New profile", format!("Starts as a copy of {current} and is used right away."), "Add", t, cx)
        } else {
            line("Profiles", "A profile is a set of app rules with its own mode, such as one for home and one for public Wi-Fi.", t).child(self.opens("add-profile", "Add profile", Ask::AddProfile, t, cx))
        }];
        rows.extend(self.profiles.iter().map(|p| {
            let (id, used) = (p.id, p.id == self.profile);
            if self.asking == Some(Ask::Rename(id)) {
                return self.entry("Rename profile", p.name.clone(), "Rename", t, cx);
            }
            if self.asking == Some(Ask::Remove(id)) && !used {
                return line(format!("Delete {}?", p.name), "Its app rules and mode are deleted too. This can't be undone.", t).bg(t.plot)
                    .child(filled("remove-profile", "Delete", self.keys, t).on_click(cx.listener(move |w, _, _, cx| w.remove_profile(id, cx)))).child(self.cancel(t, cx));
            }
            row(t).child(lead(div().when(used, |d| d.child(crate::assets::icon("check", 16., t.text))))).child(div().flex_1().min_w_0().truncate().child(p.name.clone()))
                .child(if used { div().mr(px(4.)).flex_none().text_color(t.muted).child("In use").into_any_element() } else {
                    button(("use-profile", id as usize), "Use", t.text, self.keys, t).mr(px(1.)).on_click(cx.listener(move |w, _, _, cx| w.use_profile(id, cx))).into_any_element()
                })
                .child(self.opens(("rename-profile", id as usize), "Rename", Ask::Rename(id), t, cx).when(!used, |d| d.mr(px(1.))))
                .when(!used, |d| d.child(self.opens(("ask-remove", id as usize), "Delete", Ask::Remove(id), t, cx)))
        }));
        rows
    }

    fn data_rows(&self, t: Theme, cx: &mut Context<Self>) -> Vec<Div> {
        let (plan, used) = self.plan;
        let preset = LIMITS.iter().any(|l| l.1 == Some(plan.limit));
        let shown = if self.asking == Some(Ask::Limit) || !preset { None } else { Some(plan.limit) };
        let mut rows = vec![line("Monthly data plan", if plan.limit == 0 { "Alerts you at 80% and 100% of a limit. Local network traffic counts too.".into() } else { format!("{} of {} used in this period. Local network traffic counts too.", human(used), round(plan.limit)) }, t)
            .child(segments("plan", &LIMITS, shown, self.keys, t, cx, |w, limit, window, cx| match limit {
                Some(limit) => {
                    w.ask(None, window, cx);
                    w.set_plan(Plan { limit, ..w.plan.0 }, cx)
                }
                None => w.ask(Some(Ask::Limit), window, cx),
            }))];
        if self.asking == Some(Ask::Limit) {
            rows.push(self.entry("Your limit", "In gigabytes a month.", "Set", t, cx));
        }
        if plan.limit > 0 {
            let day = plan.reset_day.max(1);
            let step = |id: &'static str, sign: &'static str, to: u8, cx: &mut Context<Self>| div().id(id).tab_index(0).w(px(32.)).h_full().flex().items_center().justify_center().cursor_pointer()
                .hover(move |s| s.bg(t.lift)).active(move |s| s.bg(t.push)).when(self.keys, |d| d.focus(move |s| s.bg(t.lift).underline())).child(sign)
                .on_click(cx.listener(move |w, _, _, cx| w.set_plan(Plan { reset_day: to, ..w.plan.0 }, cx)));
            rows.push(line("Period starts on day", "The day of the month your provider starts counting again, 1 to 28.", t)
                .child(div().flex().flex_none().h(px(28.)).rounded(px(3.)).border_1().border_color(t.edge).overflow_hidden()
                    .child(step("earlier", "\u{2212}", if day == 1 { 28 } else { day - 1 }, cx))
                    .child(div().w(px(44.)).h_full().flex().items_center().justify_center().border_l_1().border_r_1().border_color(t.edge).child(day.to_string()))
                    .child(step("later", "+", if day == 28 { 1 } else { day + 1 }, cx))));
        }
        let on = self.recording;
        rows.push(line("Record history", if on { "Traffic, the log and changes to this PC are kept on this PC only: app totals for a year, addresses and changes for 90 days." } else { "Paused. Traffic, blocked connections, first connections and changes to this PC aren't saved. Rules, live figures and other alerts go on." }, t)
            .child(switch("recording", on, self.keys, t).on_click(cx.listener(move |w, _, _, cx| w.set_recording(!on, cx)))));
        let track = self.tracking;
        rows.push(line("Track changes", match (track, on) {
            (true, true) => "Lists changes to files, the registry, services, startup, accounts, USB devices and programs under Anti-theft.",
            (true, false) => "Paused while Record history is off.",
            (false, _) => "Off. Changes to this PC aren't watched. What was listed before stays under Anti-theft.",
        }, t).child(switch("tracking", track, self.keys, t).on_click(cx.listener(move |w, _, _, cx| w.set_tracking(!track, cx)))));
        rows.push(line("Change notifications", if track && on { "Shows each change at the bottom right for a few seconds, with a button to undo it where that is possible." } else { "Shows nothing while changes aren't tracked." }, t)
            .child(switch("news", self.prefs.news, self.keys, t).on_click(cx.listener(|w, _, _, cx| w.toggle_news(cx)))));
        rows.push(if self.asking == Some(Ask::ClearHistory) {
            line("Delete all traffic history, the log and listed changes?", "This can't be undone. Your rules, the app list and the device list stay.", t).bg(t.plot)
                .child(filled("delete-history", "Delete", self.keys, t).on_click(cx.listener(|w, _, _, cx| w.clear_history(cx)))).child(self.cancel(t, cx))
        } else {
            line("Delete history", "Removes all traffic history, the log and the changes under Anti-theft from this PC.", t).child(self.opens("clear", "Delete", Ask::ClearHistory, t, cx))
        });
        rows
    }

    fn window_rows(&self, t: Theme, cx: &mut Context<Self>) -> [Div; 3] {
        let looks = [("Ocean", Appearance::Ocean), ("Light", Appearance::Light), ("Dark", Appearance::Dark), ("Windows setting", Appearance::System)];
        [
            line("Appearance", "Ocean takes its colours from the orca. Windows setting is light or dark whenever Windows is.", t).child(segments("look", &looks, self.appearance, self.keys, t, cx, |w, a, win, cx| w.set_appearance(a, win, cx))),
            line("Mini graph", "A small graph that stays on top of other windows.", t).child(switch("mini", self.prefs.mini, self.keys, t).on_click(cx.listener(|w, _, _, cx| w.toggle_mini(cx)))),
            line("Open at sign-in", "Starts in the notification area, so OrcaWire can ask about new apps. If it isn't open, Ask to connect holds them back without asking.", t).child(switch("sign-in", self.prefs.sign_in, self.keys, t).on_click(cx.listener(|w, _, _, cx| {
                w.prefs.sign_in = !w.prefs.sign_in;
                w.keep(cx);
                cx.notify()
            }))),
        ]
    }
}

fn about_rows(t: Theme) -> [Div; 4] {
    [
        line("OrcaWire", concat!("Version ", env!("CARGO_PKG_VERSION")), t),
        line("Licence", "Copyright 2026 Med Amine Belbachir. Free for non-commercial use under the PolyForm Noncommercial License 1.0.0. Source: github.com/gregstein/orcawire", t),
        line("Keyboard", "Ctrl+1 to 6 opens a page, Ctrl+F finds an app, F6 goes to a waiting request, Esc goes back. In the app list, arrows move, Enter opens and Space changes the rule.", t),
        line("Credits", "IP geolocation by DB-IP.com, CC BY 4.0. Icons by Phosphor. Flags by flag-icons. Type is IBM Plex Sans.", t),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_are_whole_gigabytes() {
        assert_eq!([gigabytes("250"), gigabytes(" 80 GB "), gigabytes("1gb")], [Some(250_000_000_000), Some(80_000_000_000), Some(1_000_000_000)]);
        for bad in ["", "0", "-5", "1.5", "gb", "100001", "99999999999999999999", "10 TB"] {
            assert_eq!(gigabytes(bad), None, "{bad}");
        }
    }

    #[test]
    fn profile_names_are_filled_in_and_unlike() {
        let others = ["Home", "Café"];
        let ask = |n| name_problem(n, others.into_iter());
        assert!(ask("").is_some() && ask("hOME").is_some() && ask("CAFÉ").is_some());
        assert!(ask("Work").is_none());
    }
}
