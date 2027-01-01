//! The window: title bar, open page, and the strips docked under it. Views read state and send
//! commands; none of them do I/O.
use crate::{assets::icon, chrome, glide, theme::Theme, ui::*, Page, Service, OrcaWire};
use gpui::{div, prelude::*, px, AnyElement, AnyView, Context, Entity, FontWeight, StyleRefinement, WeakEntity, Window};
use std::hash::{DefaultHasher, Hash, Hasher};

type Draw = fn(&mut OrcaWire, Theme, &mut Window, &mut Context<OrcaWire>) -> AnyElement;

/// A piece of the window that is redrawn on its own. GPUI redraws a view that changed and every view
/// around it, so what is around must be cheap: moving over the graph reuses the bars, list and title bar.
pub struct Part {
    orcawire: WeakEntity<OrcaWire>,
    draw: Draw,
}

impl Part {
    pub fn new(orcawire: &Entity<OrcaWire>, draw: Draw, cx: &mut Context<Self>) -> Self {
        cx.observe(orcawire, |_, _, cx| cx.notify()).detach();
        Self { orcawire: orcawire.downgrade(), draw }
    }

    /// A part that sits out the changes that do not touch it, such as each second's traffic. `shows` sums
    /// up all that `draw` reads.
    pub fn still(orcawire: &Entity<OrcaWire>, draw: Draw, shows: fn(&OrcaWire) -> u64, cx: &mut Context<Self>) -> Self {
        let mut last = None;
        cx.observe(orcawire, move |_, w, cx| {
            let now = Some(shows(w.read(cx)));
            if std::mem::replace(&mut last, now) != now {
                cx.notify();
            }
        }).detach();
        cx.observe_global::<Theme>(|_, cx| cx.notify()).detach();
        Self { orcawire: orcawire.downgrade(), draw }
    }
}

/// A part in its place. GPUI needs its size from outside, since it may not look inside to find out.
pub fn own(part: &Entity<Part>, size: StyleRefinement) -> AnyView {
    AnyView::from(part.clone()).cached(size)
}

impl Render for Part {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = *cx.global::<Theme>();
        self.orcawire.update(cx, |w, cx| (self.draw)(w, t, window, cx)).unwrap_or_else(|_| div().into_any_element())
    }
}

impl Render for OrcaWire {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = *cx.global::<Theme>();
        let running = self.service == Service::Running;
        let body = match (&self.service, self.page) {
            (Service::Connecting, _) => empty(t, "Connecting to the OrcaWire service", "This takes a moment after Windows starts."),
            (Service::Running, Page::Traffic) if self.detail.is_none() => self.traffic_page(t, window),
            // A part of its own, so that what moves in the title bar doesn't draw the page again.
            (Service::Running, _) => own(&self.body, StyleRefinement::default().w_full().flex_1().min_h_0()).into_any_element(),
            _ => self.setup_page(t, cx),
        };
        div().size_full().flex().flex_col().bg(t.behind(t.ground)).text_color(t.text).font_family("IBM Plex Sans").text_size(px(14.)).line_height(px(20.))
            .track_focus(&self.root)
            .when(self.page == Page::Settings || !matches!(self.service, Service::Running | Service::Connecting), |d| d.on_key_down(cx.listener(Self::settings_key)))
            .capture_any_mouse_down(cx.listener(|w, _, _, _| w.keys = false))
            .on_action(cx.listener(|w, _: &crate::Next, win, cx| w.keyed(None::<&Entity<crate::input::TextInput>>, true, win, cx)))
            .on_action(cx.listener(|w, _: &crate::Previous, win, cx| w.keyed(None::<&Entity<crate::input::TextInput>>, false, win, cx)))
            .on_action(cx.listener(|w, _: &crate::Back, win, cx| w.back(win, cx)))
            .on_action(cx.listener(|w, _: &crate::Traffic, _, cx| w.open(Page::Traffic, cx)))
            .on_action(cx.listener(|w, _: &crate::Usage, _, cx| w.open(Page::Usage, cx)))
            .on_action(cx.listener(|w, _: &crate::Log, _, cx| w.open(Page::Log, cx)))
            .on_action(cx.listener(|w, _: &crate::Devices, _, cx| w.open(Page::Devices, cx)))
            .on_action(cx.listener(|w, _: &crate::Theft, _, cx| w.open(Page::Theft, cx)))
            .on_action(cx.listener(|w, _: &crate::Settings, _, cx| w.open(Page::Settings, cx)))
            .on_action(cx.listener(|w, _: &crate::Find, win, cx| {
                // The page's own search where it has one.
                let s = if w.page == Page::Usage && w.detail.is_none() { w.filter.clone() } else {
                    w.open(Page::Traffic, cx);
                    w.search.clone()
                };
                w.keyed(Some(&s), true, win, cx)
            }))
            .on_action(cx.listener(|w, _: &crate::Waiting, _, cx| w.to_alert(true, cx)))
            .child(self.sea(t, window))
            .child(own(&self.title, StyleRefinement::default().w_full().h(px(BAR)).flex_none()))
            .child(body)
            .when(self.service != Service::Connecting, |d| d.children(self.problem_strip(t, cx)))
            // Docked below the page, so an arriving request never moves what is under the pointer.
            .when(running, |d| d.children(self.notice_strip(t, cx)))
    }
}

impl OrcaWire {
    /// The open page, except for traffic, which is made of parts itself: inside another part they would all be drawn
    /// again with it.
    pub fn body(&mut self, t: Theme, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let page = match self.page {
            _ if self.detail.is_some() => self.detail_page(t, window, cx),
            Page::Usage => self.usage_page(t, window, cx),
            Page::Log => self.log_page(t, window, cx),
            Page::Devices => self.devices_page(t, window, cx),
            Page::Theft => self.theft_page(t, window, cx),
            Page::Settings => self.settings_page(t, window, cx),
            Page::Traffic => div().into_any_element(),
        };
        div().size_full().flex().flex_col().child(page).into_any_element()
    }

    pub fn title_shows(&self) -> u64 {
        let mut h = DefaultHasher::new();
        (self.service == Service::Running, self.page as u8, self.keys, self.alerts.iter().filter(|a| !a.read).count()).hash(&mut h);
        (self.firewall, self.mode as u8, self.recording, self.demo, self.waiting(), self.traffic_open()).hash(&mut h);
        h.finish()
    }

    /// The page with the firewall switch is showing.
    pub fn traffic_open(&self) -> bool {
        self.page == Page::Traffic && self.detail.is_none()
    }

    /// The title bar: name, pages, and what holds everywhere.
    pub fn title(&mut self, t: Theme, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let running = self.service == Service::Running;
        let unread = self.alerts.iter().filter(|a| !a.read).count();
        let nav = [(Page::Traffic, "Traffic"), (Page::Usage, "Usage"), (Page::Log, "Log"), (Page::Devices, "Devices"), (Page::Theft, "Anti-theft"), (Page::Settings, "Settings")];
        // Without the name there is room for every page and every marker in the smallest window.
        let wide = window.viewport_size().width >= px(1000.);
        let wire = glide::pages(self.page as usize, self.clicked, window, cx);
        div().size_full().flex().items_center().bg(t.bar)
            .child(chrome::drag_area().h_full().pl(px(PAD)).pr(px(16.)).flex().items_center().gap(px(10.)).child(mark(36.)).when(wide, |d| d.child(div().font_weight(FontWeight::SEMIBOLD).child("OrcaWire"))))
            .when(running, |d| d.children(nav.map(|(p, name)| tab(name, name, self.page == p, self.keys, t)
                // Its room is always there, so an arriving entry doesn't move the pages after it.
                .when(p == Page::Log, |d| d.pr(px(2.)).child(div().ml(px(6.)).w(px(24.)).text_size(px(12.)).font_weight(FontWeight::MEDIUM)
                    .when(unread > 0, |d| d.child(if unread > 99 { "99+".into() } else { unread.to_string() }))))
                // The logo's node on its wire.
                .map(|d| glide::underline(d, self.page == p, &wire, true, t))
                .on_click(cx.listener(move |w, _, _, cx| w.click_page(p, cx))))))
            .child(chrome::drag_area().flex_1().min_w_0().overflow_hidden().h_full().flex().items_center().justify_end().gap(px(12.)).pr(px(12.))
                .when(running, |d| d.children(self.markers(t)))
                .when(self.demo && (self.recording || wide), |d| d.child(small(t, "Sample data").flex_none())))
            .children(self.waiting_note(t, cx))
            .child(chrome::controls(&t))
            .into_any_element()
    }

    fn setup_page(&self, t: Theme, cx: &mut Context<Self>) -> AnyElement {
        let newer = self.newer;
        let stopped = self.service == Service::Stopped && !newer;
        let replace = self.old && !stopped && !newer;
        let (title, text) = if newer { ("Update OrcaWire", "Another version of OrcaWire is installed on this PC, and it keeps running until you update.") } else if replace { ("Replace Weir with OrcaWire", "OrcaWire is the new name of Weir. Your rules and history are kept.") } else if stopped { ("OrcaWire can't reach its service", "OrcaWire keeps trying. If the service has stopped, traffic isn't counted and new apps aren't held back.") } else {
            ("Install OrcaWire on this PC", "See which apps use your connection, and decide which ones may.") };
        let facts: &[(&str, &str)] = if newer { &[("What happens", "This version takes the place of the installed one. Your rules, history and log stay."), ("Afterwards", "The firewall is on and set to Don't ask."), ("If it fails", "The installed version is put back.")] } else if stopped { &[("Your blocks", "Apps you always block stay blocked without the service, except Windows services. If the firewall was off, OrcaWire blocks nothing."), ("Repair", "Sets the service up again, turns the firewall on and switches to Don't ask. Your rules stay.")] } else if replace {
            &[("What happens", "Your rules, history and log are copied, OrcaWire starts, and only then is Weir removed. A backup of its data is kept for 30 days."),
              ("At first", "OrcaWire starts in Don't ask, whatever Weir was set to. Apps you always block stay blocked."),
              ("If it fails", "Weir is put back as it was."),
              ("At sign-in", "OrcaWire opens in the notification area for every user of this PC. Each can turn that off in Settings."),
              ("Afterwards", "If Weir's window is still open, quit it from its icon in the notification area.")] } else {
            &[("Adds", "A Windows service, a Start menu entry and a recovery shortcut. Files go in Program Files."),
              ("At first", "OrcaWire only measures. It blocks nothing until you block an app or change the mode."),
              ("When asking", "A new app can't connect until you answer, so you may have to try again in that app."),
              ("At sign-in", "OrcaWire opens in the notification area for every user of this PC. Each can turn that off in Settings."),
              ("Removal", "Windows Settings, Installed apps. That also deletes your rules and history.")] };
        // In Ocean the orca swims level and larger, in as much height, and the page starts higher to leave room for the floor.
        let (above, orca, gap) = if t.sea.is_some() { (12., gpui::img(crate::assets::orca()).w(px(150.)).h(px(114.)).ml(px(-6.)).flex_none(), 10.) } else { (48., mark(96.), 20.) };
        crate::scroll::scrolled("setup-bar", &self.setup_at, t, div().id("setup").flex_1().min_h_0().overflow_y_scroll().track_scroll(&self.setup_at).px(px(72.)).pt(px(above)).pb(px(48.)).child(div().max_w(px(720.)).flex().flex_col()
            .child(orca.grayscale(stopped))
            .child(div().mt(px(gap)).text_size(px(28.)).line_height(px(36.)).font_weight(FontWeight::SEMIBOLD).child(title))
            .child(div().mt(px(8.)).mb(px(24.)).text_size(px(15.)).line_height(px(22.)).text_color(t.muted).child(text))
            .children(facts.iter().map(|&(a, b)| div().py(px(12.)).flex().border_t_1().border_color(t.line).child(strong(a).w(px(136.)).flex_none()).child(div().w(px(584.)).flex_none().child(b))))
            .when_some(match &self.service { Service::Failed(e) => Some(e.clone()), _ => None }, |d, e| d.child(div().pt(px(12.)).flex().gap(px(12.)).border_t_1().border_color(t.line).child(icon("warning", 20., t.text)).child(div().flex_1().child(e))))
            .child(div().mt(px(20.)).flex().items_center().gap(px(16.)).child(if self.service == Service::Installing { div().text_color(t.muted).child("Installing. Approve the Windows prompt if one appears.").into_any_element() } else {
                filled("install", if newer { "Update" } else if stopped { "Repair" } else if replace { "Replace Weir" } else { "Install" }, self.keys, t).on_click(cx.listener(|w, _, _, cx| w.install(cx))).into_any_element()
            }).when(self.service != Service::Installing, |d| d.child(small(t, "Windows will ask for permission.")))))).child(crate::scene::floor_below(t, &self.setup_at))
            .into_any_element()
    }
}
