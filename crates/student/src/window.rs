//! The window: one screen that stays put, with a character who talks, a list you can move through
//! with the arrows or click, the output, and a line to type on. The program's flows run behind it
//! on their own thread and talk to it through [`crate::stage`].

use crate::session::Session;
use crate::sprites;
use crate::stage::{self, Event, Item, Scene};
use crate::{agreement, menu};
use anyhow::Result;
use ratatui::Frame;
use ratatui::crossterm::event::{
    self, DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture,
    Event as Input, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEventKind,
};
use ratatui::crossterm::execute;
use ratatui::layout::{Constraint, Layout, Position, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Paragraph, Wrap};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::{Duration, Instant};

const TICK: Duration = Duration::from_millis(80);
const KEPT_LINES: usize = 3000;
/// Characters of speech revealed per tick.
const SPEED: usize = 3;

const WORKING: &[&str] = &[
    "Working on it. Watch the lines below: each one says what I am checking and why.",
    "Still digging. Some searches take minutes, and that is normal.",
    "No luck yet. A slow step can still pay off.",
    "While we wait: after a find, ask yourself how you would have spotted it by hand.",
    "Ctrl-C closes the program if you would rather stop here.",
];

fn rgb((r, g, b): (u8, u8, u8)) -> Color {
    Color::Rgb(r, g, b)
}

fn accent(scene: Scene) -> Color {
    rgb(match scene {
        Scene::Home => (65, 201, 226),
        Scene::Crypto => (176, 120, 240),
        Scene::Reverse => (240, 150, 60),
        Scene::Forensics => (210, 170, 110),
        Scene::Hidden => (110, 220, 130),
        Scene::Practice => (240, 200, 90),
    })
}

/// Where a click leads.
#[derive(Clone)]
enum Target {
    Send(String),
}

pub struct App {
    lines: Vec<String>,
    scroll: usize,
    menu: Option<(String, Vec<Item>)>,
    selected: usize,
    typed: String,
    prompt: String,
    speech: String,
    spoken: usize,
    buttons: Vec<&'static str>,
    scene: Scene,
    tick: usize,
    /// Since when the program has been busy, if it is.
    busy: Option<Instant>,
    history: Vec<String>,
    recall: usize,
    animate: bool,
    /// Esc was pressed once on the menu whose way back is out of the program.
    leaving: bool,
    clicks: Vec<(Rect, Target)>,
    pub closed: bool,
}

impl App {
    pub fn new(animate: bool) -> Self {
        let mut app = App {
            lines: Vec::new(),
            scroll: 0,
            menu: None,
            selected: 0,
            typed: String::new(),
            prompt: String::new(),
            speech: String::new(),
            spoken: 0,
            buttons: Vec::new(),
            scene: Scene::Home,
            tick: 0,
            busy: Some(Instant::now()),
            history: Vec::new(),
            recall: 0,
            animate,
            leaving: false,
            clicks: Vec::new(),
            closed: false,
        };
        app.say(sprites::of(Scene::Home).hello);
        app
    }

    fn say(&mut self, text: &str) {
        self.speech = text.to_string();
        self.spoken = if self.animate {
            0
        } else {
            self.speech.chars().count()
        };
    }

    fn push(&mut self, line: String) {
        // Boxed notices are drawn for a plain terminal; inside a pane the frame only gets cut up.
        let Some(line) = unboxed(line) else { return };
        self.lines.push(line);
        if self.lines.len() > KEPT_LINES {
            self.lines.remove(0);
        }
        // Someone reading further up is not dragged back down.
        if self.scroll > 0 {
            self.scroll += 1;
        }
    }

    /// The program is now waiting for the person.
    fn ready(&mut self) {
        self.busy = None;
    }

    pub fn apply(&mut self, event: Event) {
        match event {
            Event::Text(t) => {
                // Menus are drawn from their own event, so their blank lead-in is dropped.
                if !(t.is_empty() && self.lines.last().is_none_or(String::is_empty)) {
                    self.push(t);
                }
            }
            Event::Prompt(p) => {
                self.prompt = p.trim().to_string();
                self.ready();
            }
            Event::Menu(title, items) => {
                self.selected = 0;
                self.menu = Some((title, items));
                self.prompt.clear();
                self.ready();
            }
            Event::Say(s) => self.say(&s),
            Event::Buttons(b) => self.buttons = b,
            Event::Scene(s) => {
                if s != self.scene {
                    self.scene = s;
                    self.say(sprites::of(s).hello);
                }
            }
            Event::Log(l) => self.push(l),
            Event::Closed => self.closed = true,
        }
    }

    /// One step of the animation.
    pub fn tick(&mut self) {
        self.tick += 1;
        if self.spoken < self.speech.chars().count() {
            self.spoken += SPEED;
        }
        if let Some(since) = self.busy {
            let ticks = since.elapsed().as_millis() / TICK.as_millis();
            // A new remark every ten seconds of waiting, the first after three.
            if ticks >= 40 && (ticks - 40).is_multiple_of(125) {
                let n = ((ticks - 40) / 125) as usize;
                self.say(WORKING[n % WORKING.len()]);
            }
        }
    }

    fn submit(&mut self, line: String) -> Option<String> {
        if self.busy.is_some() {
            return None;
        }
        if self.menu.take().is_some() || line.is_empty() {
            self.lines.clear();
        } else {
            self.push(format!("> {line}"));
        }
        if !line.is_empty() {
            self.history.push(line.clone());
        }
        self.recall = self.history.len();
        self.scroll = 0;
        self.typed.clear();
        self.prompt.clear();
        self.busy = Some(Instant::now());
        Some(line)
    }

    /// Handle a key; the result is a line to hand to the program.
    pub fn key(&mut self, key: KeyEvent) -> Option<String> {
        if key.kind == KeyEventKind::Release {
            return None;
        }
        let entries = self.menu.as_ref().map_or(0, |m| m.1.len());
        let leaving = std::mem::take(&mut self.leaving);
        let control = key.modifiers.contains(KeyModifiers::CONTROL);
        let alt = key.modifiers.contains(KeyModifiers::ALT);
        match key.code {
            KeyCode::Char('c' | 'q') if control && !alt => {
                self.closed = true;
                None
            }
            // Some terminals send Backspace as Ctrl+H.
            KeyCode::Char('h') if control && !alt => {
                self.typed.pop();
                None
            }
            // Other shortcuts are not text. Ctrl and Alt together is AltGr, which types characters.
            KeyCode::Char(_) if control != alt => None,
            KeyCode::Char(c) => {
                self.insert(&c.to_string());
                None
            }
            KeyCode::Backspace => {
                self.typed.pop();
                None
            }
            KeyCode::Up if entries > 0 => {
                self.selected = (self.selected + entries - 1) % entries;
                self.typed.clear();
                None
            }
            KeyCode::Down if entries > 0 => {
                self.selected = (self.selected + 1) % entries;
                self.typed.clear();
                None
            }
            KeyCode::Up => {
                if self.recall > 0 {
                    self.recall -= 1;
                    self.typed = self.history[self.recall].clone();
                }
                None
            }
            KeyCode::Down => {
                if self.recall < self.history.len() {
                    self.recall += 1;
                    self.typed = self.history.get(self.recall).cloned().unwrap_or_default();
                }
                None
            }
            KeyCode::PageUp => {
                self.scroll += 10;
                None
            }
            KeyCode::PageDown => {
                self.scroll = self.scroll.saturating_sub(10);
                None
            }
            KeyCode::Esc => {
                let quits = self
                    .menu
                    .as_ref()
                    .is_some_and(|m| m.1.iter().any(|it| it.key == "0" && it.label == "Quit"));
                if quits && !leaving {
                    self.leaving = true;
                    self.say("Press Esc again to quit.");
                    None
                } else if self.menu.is_some() {
                    self.submit("0".to_string())
                } else {
                    self.typed.clear();
                    None
                }
            }
            KeyCode::Enter => {
                let line = match (&self.menu, self.typed.is_empty()) {
                    (Some(m), true) => m.1.get(self.selected)?.key.clone(),
                    _ => self.typed.clone(),
                };
                self.submit(line)
            }
            _ => None,
        }
    }

    /// Text the terminal pasted. It goes into the input line and runs only when Enter is pressed:
    /// line breaks become spaces and control characters are dropped.
    pub fn paste(&mut self, text: &str) {
        self.leaving = false;
        let line = text
            .split(['\r', '\n'])
            .map(|l| l.replace('\t', " ").replace(|c: char| c.is_control(), ""))
            .filter(|l| !l.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        self.insert(&line);
    }

    fn insert(&mut self, text: &str) {
        if self.busy.is_some() {
            return;
        }
        self.typed.push_str(text);
        // Typing a number moves the highlight to it.
        if let Some(m) = &self.menu
            && let Some(i) = m.1.iter().position(|it| it.key == self.typed)
        {
            self.selected = i;
        }
    }

    pub fn click(&mut self, x: u16, y: u16) -> Option<String> {
        let hit = self
            .clicks
            .iter()
            .find(|(r, _)| r.contains(Position { x, y }))
            .map(|(_, t)| t.clone());
        match hit {
            Some(Target::Send(line)) => self.submit(line),
            None => None,
        }
    }

    pub fn scroll_by(&mut self, up: bool) {
        self.scroll = if up {
            self.scroll + 3
        } else {
            self.scroll.saturating_sub(3)
        };
    }

    // -------------------------------------------------------------- drawing

    pub fn draw(&mut self, f: &mut Frame) {
        self.clicks.clear();
        let area = f.area();
        let tall = area.height >= 26 && area.width >= 64;
        let [title, stage, body, buttons, input, help] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Length(if tall { 11 } else { 3 }),
            Constraint::Min(3),
            Constraint::Length(u16::from(!self.buttons.is_empty())),
            Constraint::Length(3),
            Constraint::Length(1),
        ])
        .areas(area);
        self.draw_title(f, title);
        if tall {
            self.draw_stage(f, stage);
        } else {
            self.draw_bubble(f, stage);
        }
        self.draw_body(f, body);
        self.draw_buttons(f, buttons);
        self.draw_input(f, input);
        let keys = if self.menu.is_some() {
            " ↑↓ choose   Enter select   Esc back   PgUp/PgDn scroll   Ctrl-C quit"
        } else {
            " Enter send   ↑↓ history   PgUp/PgDn or wheel scroll   Ctrl-C quit"
        };
        f.render_widget(
            Paragraph::new(keys).style(Style::new().fg(Color::DarkGray)),
            help,
        );
    }

    fn draw_title(&self, f: &mut Frame, area: Rect) {
        let colour = accent(self.scene);
        let place = match self.scene {
            Scene::Home => "Home",
            Scene::Crypto => "Crypto",
            Scene::Reverse => "Reverse engineering",
            Scene::Forensics => "Forensics",
            Scene::Hidden => "Hidden data",
            Scene::Practice => "Practice",
        };
        let line = Line::from(vec![
            Span::styled(
                " CTF AGENT ",
                Style::new()
                    .bg(colour)
                    .fg(Color::Black)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(format!("  {place}"), Style::new().fg(colour)),
            Span::styled(
                "   only on files and systems you may test",
                Style::new().fg(Color::DarkGray),
            ),
        ]);
        f.render_widget(Paragraph::new(line), area);
    }

    fn draw_stage(&self, f: &mut Frame, area: Rect) {
        let who = sprites::of(self.scene);
        let [scenery, bubble] =
            Layout::horizontal([Constraint::Length(28), Constraint::Min(20)]).areas(area);
        let [sky, name, ground] = Layout::vertical([
            Constraint::Length(9),
            Constraint::Length(1),
            Constraint::Length(1),
        ])
        .areas(scenery);

        let talking = self.spoken < self.speech.chars().count();
        let blink = self.animate && self.tick % 47 < 2;
        let mouth = self.animate && talking && self.tick % 4 < 2;
        let art = who.frame(blink, mouth);
        // A gentle bob, one text row, about every second and a half.
        let bob = u16::from(self.animate && (self.tick / 18) % 2 == 1);
        let buffer = f.buffer_mut();
        for i in 0..12u16 {
            let (x, y) = (
                (i * 37 + 5) % sky.width.max(1),
                (i * 13 + 2) % sky.height.max(1),
            );
            let bright = (self.tick / 6 + i as usize).is_multiple_of(5);
            let cell = &mut buffer[(sky.x + x, sky.y + y)];
            cell.set_char(if bright { '✦' } else { '·' });
            cell.set_fg(if bright {
                Color::White
            } else {
                Color::DarkGray
            });
        }
        for (row, pair) in art.chunks(2).enumerate() {
            let y = sky.y + bob + row as u16;
            if y >= sky.bottom() {
                break;
            }
            for (col, (top, bottom)) in pair[0].iter().zip(&pair[1]).enumerate() {
                let x = sky.x + 6 + col as u16;
                let (top, bottom) = (sprites::colour(*top), sprites::colour(*bottom));
                let cell = &mut buffer[(x, y)];
                match (top, bottom) {
                    (Some(t), Some(b)) => {
                        cell.set_char('▀').set_fg(rgb(t)).set_bg(rgb(b));
                    }
                    (Some(t), None) => {
                        cell.set_char('▀').set_fg(rgb(t));
                    }
                    (None, Some(b)) => {
                        cell.set_char('▄').set_fg(rgb(b));
                    }
                    (None, None) => {}
                }
            }
        }
        for x in 0..ground.width {
            let tuft = (x * 7 + 3) % 11 < 3;
            let cell = &mut buffer[(ground.x + x, ground.y)];
            cell.set_char('▀')
                .set_fg(rgb(if tuft { (96, 196, 108) } else { (44, 124, 76) }))
                .set_bg(rgb((140, 86, 52)));
        }
        f.render_widget(
            Paragraph::new(format!("{} · {}", who.name, who.title))
                .centered()
                .style(
                    Style::new()
                        .fg(accent(self.scene))
                        .add_modifier(Modifier::BOLD),
                ),
            name,
        );
        self.draw_bubble(f, bubble);
    }

    fn draw_bubble(&self, f: &mut Frame, area: Rect) {
        let shown: String = self.speech.chars().take(self.spoken).collect();
        let block = Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(Style::new().fg(accent(self.scene)))
            .title(format!(" {} says ", sprites::of(self.scene).name));
        f.render_widget(
            Paragraph::new(shown)
                .wrap(Wrap { trim: false })
                .block(block)
                .style(Style::new().fg(Color::White)),
            area,
        );
    }

    fn draw_body(&mut self, f: &mut Frame, area: Rect) {
        let Some((title, items)) = &self.menu else {
            self.draw_screen(f, area);
            return;
        };
        let beside = !self.lines.is_empty() && area.width >= 90;
        let (list, rest) = if beside {
            let [a, b] =
                Layout::horizontal([Constraint::Percentage(48), Constraint::Percentage(52)])
                    .areas(area);
            (a, Some(b))
        } else {
            (area, None)
        };
        let block = Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(Style::new().fg(accent(self.scene)))
            .title(format!(" {title} "));
        let inner = block.inner(list);
        f.render_widget(block, list);
        // Headings take a row of their own, so rows and items are not the same thing.
        let mut rows: Vec<(Option<usize>, Line)> = Vec::new();
        for (i, item) in items.iter().enumerate() {
            if let Some(g) = &item.group {
                rows.push((
                    None,
                    Line::styled(
                        format!(" {g}"),
                        Style::new().fg(Color::Yellow).add_modifier(Modifier::BOLD),
                    ),
                ));
            }
            let on = i == self.selected;
            let style = if on {
                Style::new()
                    .bg(accent(self.scene))
                    .fg(Color::Black)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::new().fg(Color::Gray)
            };
            let mark = if on { "▶" } else { " " };
            rows.push((
                Some(i),
                Line::styled(format!(" {mark} {:>2}  {}", item.key, item.label), style),
            ));
        }
        let room = inner.height as usize;
        let at = rows
            .iter()
            .position(|r| r.0 == Some(self.selected))
            .unwrap_or(0);
        let first = (at + 1)
            .saturating_sub(room)
            .min(rows.len().saturating_sub(room));
        for (n, (item, line)) in rows.into_iter().skip(first).take(room).enumerate() {
            let row = Rect::new(inner.x, inner.y + n as u16, inner.width, 1);
            f.render_widget(Paragraph::new(line), row);
            if let Some(i) = item {
                self.clicks.push((row, Target::Send(items[i].key.clone())));
            }
        }
        if let Some(rest) = rest {
            self.draw_screen(f, rest);
        }
    }

    fn draw_screen(&mut self, f: &mut Frame, area: Rect) {
        let block = Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(Style::new().fg(Color::DarkGray))
            .title(if self.scroll > 0 {
                " Screen (scrolled up) "
            } else {
                " Screen "
            });
        let inner = block.inner(area);
        f.render_widget(block, area);
        let width = inner.width.max(1) as usize;
        let height = inner.height as usize;
        // Long lines are cut into pieces here so that scrolling counts what is really shown.
        let mut rows: Vec<(String, Style)> = Vec::new();
        for line in &self.lines {
            let style = style_of(line);
            for piece in wrap(line, width) {
                rows.push((piece, style));
            }
        }
        self.scroll = self.scroll.min(rows.len().saturating_sub(height));
        let end = rows.len() - self.scroll;
        let shown: Vec<Line> = rows[end.saturating_sub(height)..end]
            .iter()
            .map(|(t, s)| Line::styled(t.clone(), *s))
            .collect();
        f.render_widget(Paragraph::new(shown), inner);
    }

    fn draw_buttons(&mut self, f: &mut Frame, area: Rect) {
        let mut x = area.x + 1;
        for name in self.buttons.clone() {
            let text = format!("[ {name} ]");
            let width = text.chars().count() as u16;
            if x + width > area.right() {
                break;
            }
            let rect = Rect::new(x, area.y, width, area.height);
            f.render_widget(
                Paragraph::new(text).style(Style::new().fg(accent(self.scene))),
                rect,
            );
            self.clicks.push((rect, Target::Send(name.to_string())));
            x += width + 2;
        }
    }

    fn draw_input(&self, f: &mut Frame, area: Rect) {
        let (title, text) = match self.busy {
            Some(since) => {
                let s = since.elapsed().as_secs();
                let pos = if self.animate { self.tick % 24 } else { 0 };
                let bar = format!("{}███{}", "░".repeat(pos), "░".repeat(23 - pos));
                (
                    " Working ".to_string(),
                    format!("{bar}  {:02}:{:02}", s / 60, s % 60),
                )
            }
            None => {
                let cursor = if !self.animate || (self.tick / 6).is_multiple_of(2) {
                    "█"
                } else {
                    " "
                };
                let title = if self.prompt.is_empty() {
                    " Your answer ".to_string()
                } else {
                    format!(" {} ", self.prompt)
                };
                (title, format!("{}{cursor}", self.typed))
            }
        };
        let block = Block::bordered()
            .border_type(BorderType::Thick)
            .border_style(Style::new().fg(accent(self.scene)))
            .title(title);
        f.render_widget(Paragraph::new(text).block(block), area);
    }
}

/// The words of a line that belongs to a `+---+` box, or `None` for its top and bottom.
fn unboxed(line: String) -> Option<String> {
    let border = line.len() > 2
        && line.starts_with('+')
        && line.ends_with('+')
        && line.trim_matches('+').bytes().all(|b| b == b'-');
    if border {
        return None;
    }
    match line.strip_prefix("| ").and_then(|l| l.strip_suffix('|')) {
        Some(inside) => Some(inside.trim_end().to_string()),
        None => Some(line),
    }
}

/// Cut a line into rows of at most `width` characters, between words where it can.
fn wrap(line: &str, width: usize) -> Vec<String> {
    let chars: Vec<char> = line
        .replace('\t', "  ")
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    let mut rows = Vec::new();
    let mut at = 0;
    while chars.len() - at > width {
        let cut = chars[at..at + width]
            .iter()
            .rposition(|c| *c == ' ')
            .filter(|i| *i > width / 2)
            .map_or(width, |i| i + 1);
        rows.push(chars[at..at + cut].iter().collect());
        at += cut;
    }
    rows.push(chars[at..].iter().collect());
    rows
}

/// Colour a line of output by what it is.
fn style_of(line: &str) -> Style {
    let t = line.trim_start();
    let bold = |c| Style::new().fg(c).add_modifier(Modifier::BOLD);
    if t.starts_with("FLAG:") || t.starts_with("CORRECT") {
        bold(Color::Green)
    } else if t.starts_with("> ") {
        bold(Color::Cyan)
    } else if t.starts_with('╔') || t.starts_with('╚') {
        Style::new().fg(Color::Magenta)
    } else if t.starts_with("WARNING") || t.starts_with("Not ") || t.contains("not installed") {
        Style::new().fg(Color::Yellow)
    } else if t.starts_with('[') && t.contains(':') {
        Style::new().fg(Color::DarkGray)
    } else {
        Style::new().fg(Color::Gray)
    }
}

/// Puts the terminal back however the window ends, including by a panic.
struct Restore;

impl Drop for Restore {
    fn drop(&mut self) {
        let _ = execute!(
            std::io::stdout(),
            DisableMouseCapture,
            DisableBracketedPaste
        );
        ratatui::restore();
        stage::close();
    }
}

fn drive(events: &Receiver<Event>, lines: Sender<String>) -> Result<()> {
    let animate = std::env::var_os("CTFA_NO_ANIM").is_none();
    let mut terminal = ratatui::try_init()?;
    let _restore = Restore;
    execute!(std::io::stdout(), EnableMouseCapture, EnableBracketedPaste)?;
    let mut app = App::new(animate);
    let mut last = Instant::now();
    while !app.closed {
        // Take what is waiting, but not so much at once that the screen stops moving.
        for event in events.try_iter().take(500) {
            app.apply(event);
        }
        terminal.draw(|f| app.draw(f))?;
        let mut sent = None;
        if event::poll(TICK.saturating_sub(last.elapsed()))? {
            match event::read()? {
                Input::Key(k) => sent = app.key(k),
                Input::Paste(text) => app.paste(&text),
                Input::Mouse(m) => match m.kind {
                    MouseEventKind::Down(MouseButton::Left) => sent = app.click(m.column, m.row),
                    MouseEventKind::ScrollUp => app.scroll_by(true),
                    MouseEventKind::ScrollDown => app.scroll_by(false),
                    _ => {}
                },
                _ => {}
            }
        }
        if let Some(line) = sent
            && lines.send(line).is_err()
        {
            break;
        }
        if last.elapsed() >= TICK {
            app.tick();
            last = Instant::now();
        }
    }
    Ok(())
}

/// Run the whole program inside the window. Returns `false` if the agreement was refused.
pub fn run(session: &mut Session, accepted: bool) -> Result<bool> {
    let (event_tx, event_rx) = channel();
    let (line_tx, line_rx) = channel();
    stage::open(event_tx.clone());
    std::thread::scope(|scope| {
        let flows = scope.spawn(move || -> Result<bool> {
            let mut input = stage::Input::new(line_rx);
            let mut out = stage::Output::new(event_tx.clone());
            let agreed = accepted || agreement::accept(&mut input, &mut out)?;
            let result = if agreed {
                menu::main_menu(session, &mut input, &mut out)
            } else {
                Ok(())
            };
            let _ = event_tx.send(Event::Closed);
            result.map(|()| agreed)
        });
        let shown = drive(&event_rx, line_tx);
        if !flows.is_finished() {
            // Closed while something was still running: end it rather than leave it behind.
            ctfa_core::executor::end_children();
            std::process::exit(if shown.is_ok() { 0 } else { 1 });
        }
        shown?;
        flows
            .join()
            .map_err(|_| anyhow::anyhow!("the program stopped unexpectedly"))?
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    fn screen(app: &mut App, w: u16, h: u16) -> String {
        let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
        t.draw(|f| app.draw(f)).unwrap();
        let b = t.backend().buffer();
        (0..h)
            .map(|y| {
                (0..w)
                    .map(|x| b[(x, y)].symbol().to_string())
                    .collect::<String>()
                    + "\n"
            })
            .collect()
    }

    #[test]
    fn backspace_sent_as_ctrl_h_erases_and_other_shortcuts_type_nothing() {
        let mut app = App::new(false);
        app.apply(Event::Prompt("name> ".into()));
        for c in "abc".chars() {
            press(&mut app, KeyCode::Char(c));
        }
        let with = |app: &mut App, c, m| app.key(KeyEvent::new(KeyCode::Char(c), m));
        with(&mut app, 'h', KeyModifiers::CONTROL);
        with(&mut app, 'v', KeyModifiers::CONTROL);
        with(&mut app, 'x', KeyModifiers::ALT);
        // AltGr on Windows arrives as both.
        with(&mut app, '{', KeyModifiers::CONTROL | KeyModifiers::ALT);
        assert_eq!(press(&mut app, KeyCode::Enter), Some("ab{".into()));
    }

    #[test]
    fn pasted_text_waits_for_enter_and_cannot_quit() {
        let mut app = App::new(false);
        app.apply(Event::Prompt("text> ".into()));
        app.paste("first line\r\n\u{3}second\u{1b}[31m\n0\n");
        assert!(!app.closed);
        assert_eq!(
            press(&mut app, KeyCode::Enter),
            Some("first line second[31m 0".into())
        );
    }

    #[test]
    fn esc_asks_once_more_before_it_quits_the_program() {
        let mut app = App::new(false);
        let menu = |back: &str| {
            Event::Menu(
                "Pick".into(),
                vec![Item {
                    key: "0".into(),
                    label: back.into(),
                    group: None,
                }],
            )
        };
        app.apply(menu("Quit"));
        assert_eq!(press(&mut app, KeyCode::Esc), None);
        press(&mut app, KeyCode::Down);
        assert_eq!(press(&mut app, KeyCode::Esc), None, "another key disarms");
        assert_eq!(press(&mut app, KeyCode::Esc), Some("0".into()));
        app.apply(menu("Back"));
        assert_eq!(press(&mut app, KeyCode::Esc), Some("0".into()));
    }

    fn press(app: &mut App, code: KeyCode) -> Option<String> {
        app.key(KeyEvent::new(code, KeyModifiers::NONE))
    }

    fn menu_of(app: &mut App) {
        app.apply(Event::Menu(
            "Pick one".into(),
            (1..=3)
                .map(|n| Item {
                    key: n.to_string(),
                    label: format!("choice {n}"),
                    group: (n == 1).then(|| "PLAY".to_string()),
                })
                .collect(),
        ));
    }

    #[test]
    fn a_menu_is_chosen_with_arrows_numbers_or_a_click() {
        let mut app = App::new(false);
        menu_of(&mut app);
        press(&mut app, KeyCode::Down);
        assert_eq!(press(&mut app, KeyCode::Enter), Some("2".into()));
        // Busy now: keys are not queued up for a question that has not been asked.
        assert_eq!(press(&mut app, KeyCode::Enter), None);
        menu_of(&mut app);
        press(&mut app, KeyCode::Char('3'));
        assert_eq!(press(&mut app, KeyCode::Enter), Some("3".into()));
        menu_of(&mut app);
        let shown = screen(&mut app, 100, 34);
        let row = shown.lines().position(|l| l.contains("choice 2")).unwrap();
        assert_eq!(app.click(10, row as u16), Some("2".into()));
        menu_of(&mut app);
        assert_eq!(press(&mut app, KeyCode::Esc), Some("0".into()));
    }

    #[test]
    fn the_window_shows_the_character_the_speech_and_the_output() {
        let mut app = App::new(false);
        app.apply(Event::Scene(Scene::Crypto));
        app.apply(Event::Text("some output".into()));
        app.apply(Event::Say("Look at the first byte.".into()));
        app.apply(Event::Prompt("practice$ ".into()));
        app.apply(Event::Buttons(vec!["hint", "back"]));
        let shown = screen(&mut app, 100, 34);
        for want in [
            "Cipher says",
            "Look at the first byte.",
            "some output",
            "practice$",
            "[ hint ]",
            "▀",
        ] {
            assert!(shown.contains(want), "{want} missing from\n{shown}");
        }
        // A small terminal keeps the words and drops the picture.
        let small = screen(&mut app, 60, 18);
        assert!(
            small.contains("some output") && !small.contains('▀'),
            "{small}"
        );
    }

    #[test]
    fn boxes_lose_their_frame_and_long_lines_break_between_words() {
        assert_eq!(unboxed("+------+".into()), None);
        assert_eq!(unboxed("| hi   |".into()), Some("hi".into()));
        assert_eq!(unboxed("a + b".into()), Some("a + b".into()));
        assert_eq!(wrap("one two three", 9), ["one two ", "three"]);
        assert_eq!(wrap("abcdefghij", 4), ["abcd", "efgh", "ij"]);
        assert_eq!(wrap("", 4), [""]);
    }

    #[test]
    fn typed_lines_are_echoed_and_can_be_recalled() {
        let mut app = App::new(false);
        app.apply(Event::Prompt("practice$ ".into()));
        for c in "ls".chars() {
            press(&mut app, KeyCode::Char(c));
        }
        assert_eq!(press(&mut app, KeyCode::Enter), Some("ls".into()));
        assert!(screen(&mut app, 80, 30).contains("> ls"));
        app.apply(Event::Prompt("practice$ ".into()));
        press(&mut app, KeyCode::Up);
        assert_eq!(press(&mut app, KeyCode::Enter), Some("ls".into()));
    }

    /// Writes a few screens as coloured cells, for the pictures. Run by hand:
    /// `CTFA_SHOTS=folder cargo test save_pictures -- --ignored`.
    #[test]
    #[ignore = "writes pictures"]
    fn save_pictures() {
        let dir = std::path::PathBuf::from(std::env::var("CTFA_SHOTS").expect("CTFA_SHOTS"));
        let save = |name: &str, app: &mut App| {
            app.tick = 0;
            let mut t = Terminal::new(TestBackend::new(100, 34)).unwrap();
            t.draw(|f| app.draw(f)).unwrap();
            let cells: Vec<_> = t
                .backend()
                .buffer()
                .content
                .iter()
                .map(|c| (c.symbol().to_string(), code(c.fg), code(c.bg)))
                .collect();
            let json = serde_json::json!({ "w": 100, "h": 34, "cells": cells });
            std::fs::write(dir.join(format!("{name}.json")), json.to_string()).unwrap();
        };
        let item = |n: usize, label: &str, group: &str| Item {
            key: n.to_string(),
            label: label.to_string(),
            group: (!group.is_empty()).then(|| group.to_string()),
        };
        let mut app = App::new(false);
        app.apply(Event::Menu(
            "What do you want to do?".into(),
            vec![
                item(1, "SOLVE A CHALLENGE automatically", "PLAY"),
                item(2, "Look at a file", "TOOLBOX"),
                item(3, "Crypto", ""),
                item(4, "Reverse engineering", ""),
                item(5, "Forensics", ""),
                item(6, "Hidden data", ""),
                item(7, "Practice: 94 problems", "ACADEMY"),
                item(8, "Check what is installed", ""),
                item(9, "How to play", ""),
                item(0, "Quit", ""),
            ],
        ));
        save("w1-home", &mut app);
        let mut app = App::new(false);
        app.apply(Event::Scene(Scene::Practice));
        for line in [
            "#51 Forensics - Your first file",
            "Goal: Learn to see what you were given and read it.",
            "Files: welcome.txt",
            "> ls",
            "welcome.txt              112 bytes",
            "Notice: one file, welcome.txt, and how many bytes it holds.",
        ] {
            app.apply(Event::Text(line.into()));
        }
        app.apply(Event::Say(
            "Step 2 of 2.\nType:  cat welcome.txt\nWhy:  cat prints a text file on the screen.\nLook for:  the last line: the flag, shaped like learn{...}".into(),
        ));
        app.apply(Event::Buttons(vec!["hint", "ls", "commands", "back"]));
        app.apply(Event::Prompt("practice$ ".into()));
        save("w2-practice", &mut app);
        for (scene, name) in [
            (Scene::Crypto, "w3-crypto"),
            (Scene::Reverse, "w4-reverse"),
            (Scene::Forensics, "w5-forensics"),
            (Scene::Hidden, "w6-hidden"),
        ] {
            let mut app = App::new(false);
            app.apply(Event::Scene(scene));
            app.apply(Event::Menu(
                "What do you want to do?".into(),
                vec![
                    item(1, "First job", ""),
                    item(2, "Second job", ""),
                    item(0, "Back", ""),
                ],
            ));
            save(name, &mut app);
        }
    }

    fn code(c: Color) -> String {
        match c {
            Color::Rgb(r, g, b) => format!("#{r:02x}{g:02x}{b:02x}"),
            Color::Reset => String::new(),
            other => format!("{other:?}"),
        }
    }
}
