//! Strips docked at the bottom of the window: problems, and what just happened.
use crate::{assets::icon, theme::Theme, ui::*, OrcaWire};
use gpui::{div, prelude::*, px, Context, Div};

pub fn strip(t: Theme, glyph: &'static str) -> Div {
    div().flex_none().min_h(px(48.)).px(px(PAD)).py(px(6.)).flex().items_center().gap(px(12.)).bg(t.plot).border_t_1().border_color(t.edge).child(lead(icon(glyph, 18., t.text)))
}

impl OrcaWire {
    pub fn problem_strip(&self, t: Theme, cx: &mut Context<Self>) -> Option<Div> {
        let text = self.problem.clone()?;
        Some(strip(t, "warning").child(div().flex_1().child(text)).child(button("dismiss", "Dismiss", t.text, self.keys, t).on_click(cx.listener(|w, _, _, cx| { w.problem = None; cx.notify() }))))
    }

    pub fn notice_strip(&self, t: Theme, cx: &mut Context<Self>) -> Option<Div> {
        let n = self.notice.as_ref()?;
        Some(strip(t, "info").child(div().flex_1().child(n.text.clone()))
            .when(n.undo.is_some(), |d| d.child(button("undo", "Undo", t.text, self.keys, t).on_click(cx.listener(|w, _, _, cx| w.undo(cx))))))
    }
}
