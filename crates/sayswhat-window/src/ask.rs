//! Dialogs for files. They have to be made where the window lives.

use std::path::PathBuf;
use std::pin::Pin;

use rfd::{AsyncFileDialog, FileHandle};
use tao::event_loop::EventLoopProxy;
use tao::window::Window;
use tokio::sync::oneshot;

pub(crate) enum Question {
    /// Where to save, with a name to begin with.
    Save(String),
    /// What to open, with the name of the kind and its endings.
    Open(&'static str, &'static [&'static str]),
}

type Chosen = Pin<Box<dyn Future<Output = Option<FileHandle>> + Send>>;

/// What the window is told by other threads.
pub(crate) enum Message {
    Ask(Question, oneshot::Sender<Chosen>),
    Ready,
    Late,
}

/// Asks the window for a dialog, and waits for the person.
#[derive(Clone)]
pub(crate) struct Asker(pub(crate) EventLoopProxy<Message>);

impl Asker {
    pub(crate) async fn ask(&self, question: Question) -> Option<PathBuf> {
        let (sender, receiver) = oneshot::channel();
        self.0.send_event(Message::Ask(question, sender)).ok()?;
        let chosen = receiver.await.ok()?.await?;
        Some(chosen.path().to_owned())
    }

    pub(crate) fn tell(&self, message: Message) {
        // The window may be gone, and then there is nobody to tell.
        _ = self.0.send_event(message);
    }
}

/// Opens the dialog over the window.
pub(crate) fn open(window: &Window, question: &Question) -> Chosen {
    let dialog = AsyncFileDialog::new().set_parent(window);
    match question {
        Question::Save(name) => Box::pin(dialog.set_file_name(name).save_file()),
        Question::Open(name, endings) => {
            let dialog = if endings.contains(&"*") {
                dialog
            } else {
                dialog.add_filter(*name, endings)
            };
            Box::pin(dialog.pick_file())
        }
    }
}
