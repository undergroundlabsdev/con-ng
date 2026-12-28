// SPDX-License-Identifier: GPL-2.0-only
//! What the page's script (rdp.js) sees of a session. See session.rs.

pub mod session;

use ironrdp_input::{MouseButton, MousePosition, Operation, Scancode, WheelRotations};
use session::{End, Screen, Session};
use wasm_bindgen::prelude::*;

#[cfg(target_arch = "wasm32")]
mod wanted {
    // Named here only for the features that Cargo.toml gives them.
    use {getrandom2 as _, getrandom3 as _, getrandom4 as _, time as _};
}

#[wasm_bindgen]
extern "C" {
    /// The page's object. What it is given lies in this program's memory and is gone when the
    /// call ends: it has to be copied or used up at once.
    pub type Page;
    #[wasm_bindgen(method)]
    fn send(this: &Page, bytes: &[u8]);
    #[wasm_bindgen(method)]
    fn size(this: &Page, width: u16, height: u16);
    #[wasm_bindgen(method)]
    fn draw(this: &Page, rgba: &[u8], x: u16, y: u16, width: u16, height: u16);
    #[wasm_bindgen(method)]
    fn pointer(this: &Page, rgba: &[u8], width: u16, height: u16, hot_x: u16, hot_y: u16);
    #[wasm_bindgen(method, js_name = pointerPlain)]
    fn pointer_plain(this: &Page, shown: bool);
    #[wasm_bindgen(method, js_name = loggedIn)]
    fn logged_in(this: &Page);
    /// `why` is "over" (`reason`: the server's, a number), "redirected" or "broken" (`text`:
    /// for the browser's log; part of it may be the server's).
    #[wasm_bindgen(method)]
    fn ended(this: &Page, why: &str, reason: u32, text: &str);
}

struct To<'a>(&'a Page);

impl Screen for To<'_> {
    fn send(&mut self, bytes: &[u8]) {
        self.0.send(bytes);
    }
    fn size(&mut self, width: u16, height: u16) {
        self.0.size(width, height);
    }
    fn draw(&mut self, rgba: &[u8], x: u16, y: u16, width: u16, height: u16) {
        self.0.draw(rgba, x, y, width, height);
    }
    fn pointer(&mut self, rgba: &[u8], width: u16, height: u16, hot_x: u16, hot_y: u16) {
        self.0.pointer(rgba, width, height, hot_x, hot_y);
    }
    fn pointer_plain(&mut self, shown: bool) {
        self.0.pointer_plain(shown);
    }
    fn logged_in(&mut self) {
        self.0.logged_in();
    }
}

#[wasm_bindgen]
pub struct Rdp {
    page: Page,
    session: Option<Session>, // none: it has ended, and its memory is given back
}

#[wasm_bindgen]
impl Rdp {
    #[wasm_bindgen(constructor)]
    pub fn new(page: Page, width: u16, height: u16, plain: bool) -> Rdp {
        let mut r = Rdp { page, session: None };
        match Session::new(width, height, plain) {
            Ok(s) => r.session = Some(s),
            Err(e) => r.over(e),
        }
        r
    }

    fn over(&mut self, e: End) {
        self.session = None;
        match e {
            End::Over(n) => self.page.ended("over", n, ""),
            End::Redirected => self.page.ended("redirected", 0, ""),
            End::Broken(s) => self.page.ended("broken", 0, &s),
        }
    }

    fn with(&mut self, f: impl FnOnce(&mut Session, &mut To<'_>) -> Result<(), End>) {
        let Some(s) = self.session.as_mut() else { return };
        if let Err(e) = f(s, &mut To(&self.page)) {
            self.over(e);
        }
    }

    pub fn feed(&mut self, bytes: &[u8]) {
        self.with(|s, p| s.feed(bytes, p));
    }

    /// A key by its scan code; from 0xe000 on the extended ones.
    pub fn key(&mut self, code: u16, down: bool) {
        let code = Scancode::from_u16(code);
        self.with(|s, p| s.input(if down { Operation::KeyPressed(code) } else { Operation::KeyReleased(code) }, p));
    }

    /// Text as key presses, letter by letter. False: this server takes none, and nothing was sent.
    pub fn text(&mut self, text: &str) -> bool {
        let mut taken = true;
        self.with(|s, p| {
            taken = s.text(text, p)?;
            Ok(())
        });
        taken
    }

    #[wasm_bindgen(js_name = mouseMove)]
    pub fn mouse_move(&mut self, x: u16, y: u16) {
        self.with(|s, p| s.input(Operation::MouseMove(MousePosition { x, y }), p));
    }

    /// A button by the browser's number.
    #[wasm_bindgen(js_name = mouseButton)]
    pub fn mouse_button(&mut self, button: u8, down: bool) {
        let Some(b) = MouseButton::from_web_button(button) else { return };
        self.with(|s, p| {
            s.input(if down { Operation::MouseButtonPressed(b) } else { Operation::MouseButtonReleased(b) }, p)
        });
    }

    /// 120 is one notch of a wheel, up or to the right.
    pub fn wheel(&mut self, vertical: bool, units: i16) {
        self.with(|s, p| {
            s.input(Operation::WheelRotations(WheelRotations { is_vertical: vertical, rotation_units: units }), p)
        });
    }

    pub fn release(&mut self) {
        self.with(|s, p| s.release(p));
    }

    pub fn locks(&mut self, scroll: bool, num: bool, caps: bool) {
        self.with(|s, p| s.locks(scroll, num, caps, p));
    }

    pub fn whole(&mut self) {
        self.with(|s, p| s.whole(p));
    }
}
