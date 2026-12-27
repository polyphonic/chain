//! Fallible terminal setup and best-effort cleanup, including revoked PTYs.
use crossterm::{
    cursor::Show,
    event::{DisableBracketedPaste, DisableFocusChange, DisableMouseCapture},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use opentui::{
    layout::{LayoutProperty, Length},
    native::{Buffer, Context, ContextOptions, Node, NodeKind, Pump, Remote, WidthMethod},
    style::Color,
};
use std::{
    io::{self, Write},
    time::Instant,
};
/// OpenTUI may encode an ANSI colour as its RGB fallback. Emit classic SGR
/// for the basic palette and use terminal defaults for unstyled cells.
pub fn classic_colours(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b && bytes.get(i + 1) == Some(&b'[') {
            let start = i + 2;
            let end = bytes[start..]
                .iter()
                .position(|b| !(b.is_ascii_digit() || *b == b';'))
                .map(|n| start + n)
                .filter(|e| bytes[*e] == b'm');
            if let Some(end) = end {
                let params: Vec<&[u8]> = bytes[start..end].split(|b| *b == b';').collect();
                let number = |k: usize| -> Option<u16> {
                    std::str::from_utf8(params.get(k)?).ok()?.parse().ok()
                };
                let mut rewritten: Vec<String> = Vec::new();
                let mut p = 0;
                while p < params.len() {
                    match (number(p), number(p + 1), number(p + 2)) {
                        // The native buffer paints blank cells with literal white ink.
                        // On a basic terminal the user's default foreground owns these.
                        (Some(38), Some(2), Some(255))
                            if number(p + 3) == Some(255) && number(p + 4) == Some(255) =>
                        {
                            rewritten.push("39".into());
                            p += 5;
                        }
                        (Some(base @ (38 | 48)), Some(2), Some(r))
                            if number(p + 3).is_some() && number(p + 4).is_some() =>
                        {
                            let g = number(p + 3).unwrap();
                            let b = number(p + 4).unwrap();
                            let offset = if base == 38 { 30 } else { 40 };
                            let bright = u16::from(r.max(g).max(b) > 192) * 60;
                            let index = u16::from(r >= 128)
                                + 2 * u16::from(g >= 128)
                                + 4 * u16::from(b >= 128);
                            rewritten.push((offset + bright + index).to_string());
                            p += 5;
                        }
                        (Some(base @ (38 | 48)), Some(5), Some(n)) if n < 16 => {
                            let offset = if base == 38 { 30 } else { 40 };
                            let code = if n < 8 { offset + n } else { offset + 52 + n };
                            rewritten.push(code.to_string());
                            p += 3;
                        }
                        _ => {
                            rewritten.push(String::from_utf8_lossy(params[p]).into_owned());
                            p += 1;
                        }
                    }
                }
                out.extend_from_slice(b"\x1b[");
                out.extend_from_slice(rewritten.join(";").as_bytes());
                out.push(b'm');
                i = end + 1;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}
pub struct Session {
    renderer: opentui::native::Session,
    _root: Node,
    _surface: Node,
    cells: Buffer,
    began: Instant,
    force: bool,
    basic: bool,
}
/// Leave the terminal usable, stop until the shell resumes us (SIGCONT),
/// then take the terminal back. The caller redraws everything.
#[cfg(unix)]
pub fn suspend() -> io::Result<()> {
    restore();
    signal_hook::low_level::raise(signal_hook::consts::SIGSTOP)?;
    enable_raw_mode()?;
    execute!(
        io::stdout(),
        EnterAlternateScreen,
        crossterm::event::EnableBracketedPaste,
        crossterm::event::EnableMouseCapture,
        crossterm::event::EnableFocusChange
    )
}
fn restore() {
    let _ = disable_raw_mode();
    let _ = execute!(
        io::stdout(),
        Show,
        DisableBracketedPaste,
        DisableFocusChange,
        DisableMouseCapture,
        LeaveAlternateScreen
    );
}
impl Session {
    pub fn new(depth: crate::theme::Depth) -> io::Result<Self> {
        let basic = matches!(
            depth,
            crate::theme::Depth::None | crate::theme::Depth::Ansi16
        );
        static CLEANUP: std::sync::Once = std::sync::Once::new();
        CLEANUP.call_once(|| {
            let hook = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                restore();
                hook(info);
            }));
        });
        let (w, h) = crossterm::terminal::size()?;
        let native = || -> opentui::Result<Self> {
            let context = Context::new(ContextOptions::default())?;
            let renderer = opentui::native::Session::new(&context, Default::default())?;
            let environment: Vec<_> = ["TERM", "COLORTERM", "TERM_PROGRAM", "NO_COLOR"]
                .into_iter()
                .filter_map(|k| Some((k, std::env::var(k).ok()?)))
                .collect();
            let vars: Vec<_> = environment.iter().map(|(k, v)| (*k, v.as_str())).collect();
            renderer.attach_renderer(w.max(1).into(), h.max(1).into(), Remote::Auto, &vars)?;
            let root = Node::new(&renderer, NodeKind::Root, 1)?;
            let surface = Node::new(&renderer, NodeKind::Custom, 2)?;
            surface.insert_into(&root, 0)?;
            surface.set_layout(LayoutProperty::Width(Length::Percent(100.0)))?;
            surface.set_layout(LayoutProperty::Height(Length::Percent(100.0)))?;
            let cells = Buffer::new(
                &context,
                w.max(1).into(),
                h.max(1).into(),
                WidthMethod::Unicode,
            )?;
            surface.set_surface(Some(&cells))?;
            Ok(Self {
                renderer,
                _root: root,
                _surface: surface,
                cells,
                began: Instant::now(),
                force: true,
                basic,
            })
        };
        let session = native().map_err(|e| io::Error::other(e.to_string()))?;
        enable_raw_mode()?;
        execute!(io::stdout(), EnterAlternateScreen, crossterm::cursor::Hide)?;
        Ok(session)
    }
    #[cfg(unix)]
    pub fn invalidate(&mut self) {
        self.force = true;
    }
    pub fn draw(&mut self, draw: impl FnOnce(&mut crate::surface::Frame)) -> io::Result<()> {
        let (w, h) = crossterm::terminal::size()?;
        let native = || -> opentui::Result<()> {
            let size = (w.max(1).into(), h.max(1).into());
            if self.cells.size() != size {
                self.renderer.resize(size.0, size.1)?;
                self.cells.resize(size.0, size.1)?;
                self.force = true;
            }
            self.cells.clear(Color::DEFAULT_BACKGROUND)?;
            let mut frame = crate::surface::Frame::new(&self.cells, w, h);
            draw(&mut frame);
            frame.finish()?;
            let outcome = self
                .renderer
                .paint(Color::DEFAULT_BACKGROUND, false, 0)?
                .commit(self.force)?;
            if !outcome.accepted() {
                return Err(io::Error::other("Terminal frame could not be displayed").into());
            }
            self.force = false;
            let mut output = Vec::new();
            loop {
                match self
                    .renderer
                    .pump(self.began.elapsed().as_nanos() as u64, 64)?
                {
                    Pump::Idle | Pump::Closed => break,
                    Pump::OutputPending => {
                        self.renderer
                            .drain_output(u32::MAX, |bytes| output.write(bytes))?;
                    }
                    Pump::Again => continue,
                    Pump::WaitUntil(deadline) => {
                        let remaining =
                            deadline.saturating_sub(self.began.elapsed().as_nanos() as u64);
                        std::thread::sleep(std::time::Duration::from_nanos(remaining));
                    }
                }
            }
            let mut stdout = io::stdout().lock();
            if self.basic {
                stdout.write_all(&classic_colours(&output))?;
            } else {
                stdout.write_all(&output)?;
            }
            stdout.flush()?;
            Ok(())
        };
        native().map_err(|e| io::Error::other(e.to_string()))
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        restore();
    }
}

#[cfg(test)]
mod tests {
    use super::classic_colours;
    #[test]
    fn indexed_ansi_colours_become_classic_sgr_codes() {
        let cases: [(&[u8], &[u8]); 6] = [
            (b"\x1b[38;5;12m", b"\x1b[94m"),
            (b"\x1b[48;5;0m", b"\x1b[40m"),
            (b"\x1b[1;38;5;9;48;5;15mX", b"\x1b[1;91;107mX"),
            (b"\x1b[38;5;62m", b"\x1b[38;5;62m"),
            (b"\x1b[2J\x1b[38;5;3m", b"\x1b[2J\x1b[33m"),
            (b"\x1b[38;5m\x1b", b"\x1b[38;5m\x1b"),
        ];
        for (input, expected) in cases {
            assert_eq!(classic_colours(input), expected, "{input:?}");
        }
    }
}
