//! The pieces every screen is built from, on one spacing and type scale.
use crate::{assets::icon, glide, model, theme::Theme, OrcaWire};
use gpui::{div, prelude::*, px, AnyElement, Div, ElementId, Entity, FontWeight, Hsla, SharedString, Stateful};

pub const PAD: f32 = 20.;
pub const BAR: f32 = 44.;
pub const HEAD: f32 = 36.;
pub const ROW: f32 = 44.;
/// Width of a column of figures.
pub const COL: f32 = 104.;

pub fn small(t: Theme, s: impl Into<SharedString>) -> Div {
    div().text_size(px(12.)).line_height(px(16.)).text_color(t.muted).child(s.into())
}

pub fn strong(s: impl Into<SharedString>) -> Div {
    div().font_weight(FontWeight::MEDIUM).child(s.into())
}

/// The outer box reserves room for the focus ring, so focus never moves the layout. The ring is
/// only drawn for keyboard users (`ring`), because GPUI also focuses what the mouse clicks.
pub fn button(id: impl Into<ElementId>, label: impl Into<SharedString>, ink: Hsla, ring: bool, t: Theme) -> Stateful<Div> {
    press(id, label, ink, None, ring, t)
}

pub fn filled(id: impl Into<ElementId>, label: impl Into<SharedString>, ring: bool, t: Theme) -> Stateful<Div> {
    press(id, label, t.accent, Some(t.ground), ring, t)
}

fn press(id: impl Into<ElementId>, label: impl Into<SharedString>, ink: Hsla, on: Option<Hsla>, ring: bool, t: Theme) -> Stateful<Div> {
    let id = id.into();
    div().id(id).group("press").tab_index(0).flex_none().m(px(-3.)).p(px(1.)).border_2().border_color(gpui::transparent_black()).rounded(px(5.)).cursor_pointer()
        .when(ring, |d| d.focus(move |s| s.border_color(t.accent)))
        .child(div().id("face").h(px(30.)).px(px(14.)).flex().items_center().justify_center().rounded(px(3.)).border_1().border_color(if ink == t.text { t.edge } else { ink })
            .text_color(on.unwrap_or(ink)).font_weight(FontWeight::MEDIUM)
            .when_some(on, |d, _| d.bg(ink).border_color(ink).group_hover("press", |s| s.opacity(0.88)).group_active("press", |s| s.opacity(0.76)))
            .when(on.is_none(), |d| d.group_hover("press", move |s| s.bg(t.lift)).group_active("press", move |s| s.bg(t.push)))
            .child(label.into()))
}

/// A page or view: underlined in ink when open.
pub fn tab(id: impl Into<ElementId>, label: impl Into<SharedString>, on: bool, ring: bool, t: Theme) -> Stateful<Div> {
    div().id(id).tab_index(0).h_full().px(px(12.)).pt(px(2.)).flex().flex_none().items_center().border_b_2().border_color(if on { t.accent } else { gpui::transparent_black() })
        .text_color(if on { t.text } else { t.muted }).cursor_pointer().active(move |s| s.bg(t.push))
        // Hover would paint over the focus colours, so there is one or the other.
        .map(|d| if ring { d.focus(move |s| s.bg(t.accent).text_color(t.ground)) } else { d.hover(move |s| s.text_color(t.text)) }).child(label.into())
}

/// `tab` whose underline travels.
pub fn gliding(id: impl Into<ElementId>, label: impl Into<SharedString>, on: bool, wire: &Entity<glide::Wire>, ring: bool, t: Theme) -> Stateful<Div> {
    glide::underline(tab(id, label, on, ring, t), on, wire, false, t)
}

/// One setting with a few values, joined in a single outlined strip.
pub fn segments<V: Copy + PartialEq + 'static>(
    name: &'static str, all: &[(&'static str, V)], now: V, ring: bool, t: Theme, cx: &mut gpui::Context<OrcaWire>,
    pick: impl Fn(&mut OrcaWire, V, &mut gpui::Window, &mut gpui::Context<OrcaWire>) + Clone + 'static,
) -> Div {
    div().flex().flex_none().h(px(28.)).rounded(px(3.)).border_1().border_color(t.edge).overflow_hidden()
        .children(all.iter().enumerate().map(|(i, &(label, v))| {
            let (on, pick) = (v == now, pick.clone());
            div().id((name, i)).tab_index(0).h_full().px(px(12.)).flex().items_center().cursor_pointer().when(i > 0, |d| d.border_l_1().border_color(t.edge))
                .map(|d| if on { d.bg(t.accent).text_color(t.ground) } else { d.hover(move |s| s.bg(t.lift)).active(move |s| s.bg(t.push)) })
                .when(ring, |d| d.focus(move |s| s.underline().text_color(if on { t.ground } else { t.text }))).child(label)
                .on_click(cx.listener(move |w, _, win, cx| pick(w, v, win, cx)))
        }))
}

/// The same choice drawn as views of one page: the stretch of time it shows.
pub fn views<V: Copy + PartialEq + 'static>(
    name: &'static str, all: &[(&'static str, V)], now: V, ring: bool, t: Theme, window: &mut gpui::Window, cx: &mut gpui::Context<OrcaWire>,
    pick: impl Fn(&mut OrcaWire, V, &mut gpui::Window, &mut gpui::Context<OrcaWire>) + Clone + 'static,
) -> Div {
    let wire = glide::tabs(name, all.iter().position(|a| a.1 == now), window, cx);
    div().flex().flex_none().h(px(28.)).text_size(px(12.)).children(all.iter().enumerate().map(|(i, &(label, v))| {
        let pick = pick.clone();
        gliding((name, i), label, v == now, &wire, ring, t).px(px(8.)).on_click(cx.listener(move |w, _, win, cx| pick(w, v, win, cx)))
    }))
}

/// A number with its unit in a slot of its own, so digits stay in line when units change.
pub fn figure(v: u64, rate: bool, t: Theme) -> Div {
    let (n, unit) = model::parts(v);
    div().flex().child(div().flex_1().text_right().text_color(if v == 0 { t.muted } else { t.text }).child(n))
        .child(div().ml(px(4.)).w(px(if rate { 34. } else { 22. })).flex_none().text_color(t.muted).child(if rate { format!("{unit}/s") } else { unit.to_string() }))
}

pub fn app_image(image: Option<std::sync::Arc<gpui::RenderImage>>, t: Theme) -> AnyElement {
    match image {
        Some(i) => gpui::img(i).size(px(24.)).flex_none().into_any_element(),
        None => icon("app-window", 24., t.muted).into_any_element(),
    }
}

/// Every row's leading picture sits in the same slot, so text starts at one edge on all pages.
pub fn lead(e: impl IntoElement) -> Div {
    div().w(px(24.)).flex_none().flex().justify_center().child(e)
}

pub fn row(t: Theme) -> Div {
    div().w_full().h(px(ROW)).flex_none().px(px(PAD)).flex().items_center().gap(px(12.)).border_b_1().border_color(t.line)
}

pub fn head(t: Theme) -> Div {
    div().h(px(HEAD)).flex_none().px(px(PAD)).flex().items_center().gap(px(12.)).border_b_1().border_color(t.line).text_size(px(12.)).line_height(px(16.)).text_color(t.muted)
}

pub fn col(w: f32) -> Div {
    div().w(px(w)).flex_none().flex().justify_end()
}

pub fn empty(t: Theme, title: impl Into<SharedString>, text: impl Into<SharedString>) -> AnyElement {
    div().flex_1().px(px(PAD)).pt(px(24.)).flex().flex_col().gap(px(4.)).child(gpui::svg().path("fin").w(px(160.)).h(px(32.)).mb(px(8.)).text_color(t.edge)).child(strong(title)).child(div().max_w(px(520.)).text_color(t.muted).child(text.into()))
        // Whatever is left below the words.
        .child(div().relative().flex_1().child(crate::scene::floor(t, |b| b.top()))).into_any_element()
}

/// The logo. The small picture is the same drawing with its contrast raised for title-bar sizes.
pub fn mark(side: f32) -> gpui::Img {
    gpui::img(crate::assets::logo(side <= 40.)).size(px(side)).flex_none()
}
