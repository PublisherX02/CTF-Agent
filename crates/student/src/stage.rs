//! The bridge between the program's flows and the window that draws them. The flows write text
//! and read lines as they always did; when the window is open, what they produce arrives there as
//! events. Without a window every function here does nothing.

use std::io::{BufRead, Read, Write};
use std::sync::Mutex;
use std::sync::mpsc::{Receiver, Sender};

/// Which part of the program is on screen. It decides who is talking and the colours.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scene {
    Home,
    Crypto,
    Reverse,
    Forensics,
    Hidden,
    Practice,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    /// What is sent when the item is chosen.
    pub key: String,
    pub label: String,
    /// A heading shown above this item.
    pub group: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Text(String),
    /// Text left on the line without a newline: the program is waiting for an answer.
    Prompt(String),
    Menu(String, Vec<Item>),
    /// A character says this.
    Say(String),
    /// Buttons for the commands that make sense right now.
    Buttons(Vec<&'static str>),
    Scene(Scene),
    Log(String),
    /// The program has finished.
    Closed,
}

static SINK: Mutex<Option<Sender<Event>>> = Mutex::new(None);

pub fn open(tx: Sender<Event>) {
    if let Ok(mut s) = SINK.lock() {
        *s = Some(tx);
    }
}

pub fn close() {
    if let Ok(mut s) = SINK.lock() {
        *s = None;
    }
}

pub fn active() -> bool {
    SINK.lock().is_ok_and(|s| s.is_some())
}

/// Send to the window. `false` when there is none.
pub fn send(event: Event) -> bool {
    SINK.lock()
        .ok()
        .and_then(|s| s.as_ref().map(|tx| tx.send(event).is_ok()))
        .unwrap_or(false)
}

pub fn say(text: &str) -> bool {
    send(Event::Say(text.to_string()))
}

pub fn scene(scene: Scene) {
    send(Event::Scene(scene));
}

/// The output side of a flow: whole lines become text, a flushed part line becomes a prompt.
pub struct Output {
    tx: Sender<Event>,
    partial: Vec<u8>,
}

impl Output {
    pub fn new(tx: Sender<Event>) -> Self {
        Output {
            tx,
            partial: Vec::new(),
        }
    }
}

impl Write for Output {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.partial.extend_from_slice(buf);
        while let Some(end) = self.partial.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = self.partial.drain(..=end).collect();
            let text = String::from_utf8_lossy(&line[..end]).into_owned();
            // A closed window is not an error: the flow ends when it next asks for input.
            let _ = self.tx.send(Event::Text(text));
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if !self.partial.is_empty() {
            let text = String::from_utf8_lossy(&self.partial).into_owned();
            self.partial.clear();
            let _ = self.tx.send(Event::Prompt(text));
        }
        Ok(())
    }
}

/// The input side of a flow: each line typed or clicked in the window. A closed window reads as
/// the end of input.
pub struct Input {
    rx: Receiver<String>,
    buffer: Vec<u8>,
    used: usize,
}

impl Input {
    pub fn new(rx: Receiver<String>) -> Self {
        Input {
            rx,
            buffer: Vec::new(),
            used: 0,
        }
    }
}

impl Read for Input {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let available = self.fill_buf()?;
        let n = available.len().min(out.len());
        out[..n].copy_from_slice(&available[..n]);
        self.consume(n);
        Ok(n)
    }
}

impl BufRead for Input {
    fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
        if self.used >= self.buffer.len() {
            self.used = 0;
            self.buffer = match self.rx.recv() {
                Ok(line) => format!("{line}\n").into_bytes(),
                Err(_) => Vec::new(),
            };
        }
        Ok(&self.buffer[self.used..])
    }

    fn consume(&mut self, n: usize) {
        self.used += n;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::channel;

    #[test]
    fn lines_become_text_and_a_part_line_becomes_a_prompt() {
        let (tx, rx) = channel();
        let mut out = Output::new(tx);
        write!(out, "one\ntwo\nname> ").unwrap();
        out.flush().unwrap();
        let got: Vec<Event> = rx.try_iter().collect();
        assert_eq!(
            got,
            [
                Event::Text("one".into()),
                Event::Text("two".into()),
                Event::Prompt("name> ".into())
            ]
        );
    }

    #[test]
    fn typed_lines_are_read_until_the_window_closes() {
        let (tx, rx) = channel();
        tx.send("first".to_string()).unwrap();
        drop(tx);
        let mut input = Input::new(rx);
        let mut line = String::new();
        assert!(input.read_line(&mut line).unwrap() > 0);
        assert_eq!(line, "first\n");
        line.clear();
        assert_eq!(input.read_line(&mut line).unwrap(), 0);
    }
}
