//! Signals to stop. They are listened to from before the moment somebody can send one.

use std::io;

/// What was asked, and the exit code that belongs to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stop {
    /// The terminal gives this one to every program in it.
    Interrupt,
    Terminate,
    #[cfg_attr(not(unix), expect(dead_code, reason = "only Unix has it"))]
    HangUp,
}

impl Stop {
    pub(crate) fn code(self) -> u8 {
        match self {
            Self::HangUp => 129,
            Self::Interrupt => 130,
            Self::Terminate => 143,
        }
    }
}

#[cfg(unix)]
pub(crate) struct Signals([(Stop, tokio::signal::unix::Signal); 3]);

#[cfg(unix)]
impl Signals {
    pub(crate) fn new() -> io::Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        Ok(Self([
            (Stop::Interrupt, signal(SignalKind::interrupt())?),
            (Stop::Terminate, signal(SignalKind::terminate())?),
            (Stop::HangUp, signal(SignalKind::hangup())?),
        ]))
    }

    pub(crate) async fn next(&mut self) -> Stop {
        let [(one, first), (two, second), (three, third)] = &mut self.0;
        tokio::select! {
            _ = first.recv() => *one,
            _ = second.recv() => *two,
            _ = third.recv() => *three,
        }
    }
}

#[cfg(windows)]
pub(crate) struct Signals(
    tokio::signal::windows::CtrlC,
    tokio::signal::windows::CtrlClose,
);

#[cfg(windows)]
impl Signals {
    pub(crate) fn new() -> io::Result<Self> {
        Ok(Self(
            tokio::signal::windows::ctrl_c()?,
            tokio::signal::windows::ctrl_close()?,
        ))
    }

    pub(crate) async fn next(&mut self) -> Stop {
        tokio::select! {
            _ = self.0.recv() => Stop::Interrupt,
            _ = self.1.recv() => Stop::Terminate,
        }
    }
}
