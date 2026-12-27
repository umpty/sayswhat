//! The window itself: its size, its menu, and where the page may go.

use std::io::Write;
use std::sync::Arc;
use std::time::{Duration, Instant};

use sayswhat_core::session::Session;
use tao::dpi::LogicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tao::window::{Window, WindowBuilder};
use tokio::runtime::Runtime;
use wry::{NewWindowResponse, WebContext, WebView, WebViewBuilder};

use crate::Failure;
use crate::answers::respond;
use crate::ask::{Asker, Message, open};

const START: &str = "sayswhat://localhost/";
/// Windows gives the page this address instead.
const START_ON_WINDOWS: &str = "http://sayswhat.localhost/";
/// A check gives up after this time.
const PATIENCE: Duration = Duration::from_secs(60);

/// Shows the window until it is closed. With a clock it stays hidden, and ends when the page works.
pub(crate) fn run(
    runtime: Runtime,
    session: Arc<Session>,
    check: Option<Instant>,
) -> Result<(), Failure> {
    let mut builder = EventLoopBuilder::<Message>::with_user_event();
    #[cfg(target_os = "linux")]
    tao::platform::unix::EventLoopBuilderExtUnix::with_app_id(
        &mut builder,
        "io.github.umpty.sayswhat",
    );
    let events = builder.build();
    #[cfg(target_os = "macos")]
    let events = quiet(events, check.is_some());
    let builder = WindowBuilder::new();
    #[cfg(windows)]
    let builder = builder.with_window_icon(
        // The number that the build script gives to the icon.
        <tao::window::Icon as tao::platform::windows::IconExtWindows>::from_resource(1, None).ok(),
    );
    let window = builder
        .with_title("sayswhat")
        .with_inner_size(LogicalSize::new(1240.0, 800.0))
        .with_min_inner_size(LogicalSize::new(480.0, 400.0))
        .with_visible(check.is_none())
        .with_focused(check.is_none())
        .build(&events)?;
    let asker = Asker(events.create_proxy());
    #[cfg(target_os = "macos")]
    let _menu = check.is_none().then(menu).transpose()?;
    let mut context = WebContext::new(Some(session.places().cache.join("window")));
    let view = page(&window, &mut context, &runtime, &session, &asker)?;
    if check.is_some() {
        let asker = asker.clone();
        runtime.spawn(async move {
            tokio::time::sleep(PATIENCE).await;
            asker.tell(Message::Late);
        });
    }
    let mut runtime = Some(runtime);
    events.run(move |event, _, flow| {
        // Both have to live as long as the window.
        let _keep = (&view, &context);
        *flow = ControlFlow::Wait;
        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => *flow = ControlFlow::Exit,
            Event::UserEvent(Message::Ask(question, chosen)) => {
                // The page is gone when nobody waits for it.
                _ = chosen.send(open(&window, &question));
            }
            Event::UserEvent(Message::Ready) => {
                if let Some(clock) = check {
                    _ = writeln!(
                        std::io::stdout(),
                        "the page works after {} ms",
                        clock.elapsed().as_millis()
                    );
                    *flow = ControlFlow::Exit;
                }
            }
            Event::UserEvent(Message::Late) => {
                _ = writeln!(std::io::stderr(), "sayswhat-window: the page did not start");
                *flow = ControlFlow::ExitWithCode(1);
            }
            Event::LoopDestroyed => {
                session.close();
                if let Some(runtime) = runtime.take() {
                    runtime.shutdown_timeout(Duration::from_millis(500));
                }
            }
            _ => {}
        }
    });
}

fn page(
    window: &Window,
    context: &mut WebContext,
    runtime: &Runtime,
    session: &Arc<Session>,
    asker: &Asker,
) -> Result<WebView, Failure> {
    let (handle, session, asker) = (runtime.handle().clone(), Arc::clone(session), asker.clone());
    let builder = WebViewBuilder::new_with_web_context(context)
        .with_asynchronous_custom_protocol("sayswhat".into(), move |_, request, responder| {
            let (session, asker) = (Arc::clone(&session), asker.clone());
            handle.spawn(async move {
                if request.uri().path() == "/call/wait" {
                    // The first thing a page asks when everything in it was started.
                    asker.tell(Message::Ready);
                }
                responder.respond(respond(&session, &asker, request).await);
            });
        })
        .with_url(START)
        .with_navigation_handler(|address| {
            address.starts_with(START) || cfg!(windows) && address.starts_with(START_ON_WINDOWS)
        })
        .with_new_window_req_handler(|_, _| NewWindowResponse::Deny)
        .with_download_started_handler(|_, _| false)
        .with_clipboard(true)
        .with_hotkeys_zoom(true)
        .with_incognito(true)
        .with_devtools(false);
    #[cfg(not(target_os = "linux"))]
    let view = builder.build(window)?;
    #[cfg(target_os = "linux")]
    let view = {
        use tao::platform::unix::WindowExtUnix;
        use wry::WebViewBuilderExtUnix;
        builder.build_gtk(
            window
                .default_vbox()
                .ok_or("the window has no place for the page")?,
        )?
    };
    Ok(view)
}

/// Without a window to show, the program is not in the Dock either.
#[cfg(target_os = "macos")]
fn quiet(
    mut events: tao::event_loop::EventLoop<Message>,
    check: bool,
) -> tao::event_loop::EventLoop<Message> {
    use tao::platform::macos::{ActivationPolicy, EventLoopExtMacOS};
    if check {
        events.set_activation_policy(ActivationPolicy::Prohibited);
    }
    events
}

/// Without this menu, copying and pasting with the keyboard does not work on macOS.
#[cfg(target_os = "macos")]
fn menu() -> Result<muda::Menu, Failure> {
    use muda::{Menu, PredefinedMenuItem as Item, Submenu};
    let bar = Menu::new();
    let line = Item::separator;
    bar.append(&Submenu::with_items(
        "sayswhat",
        true,
        &[
            &Item::about(None, None),
            &line(),
            &Item::services(None),
            &line(),
            &Item::hide(None),
            &Item::hide_others(None),
            &Item::show_all(None),
            &line(),
            &Item::quit(None),
        ],
    )?)?;
    bar.append(&Submenu::with_items(
        "Edit",
        true,
        &[
            &Item::undo(None),
            &Item::redo(None),
            &line(),
            &Item::cut(None),
            &Item::copy(None),
            &Item::paste(None),
            &Item::select_all(None),
        ],
    )?)?;
    bar.append(&Submenu::with_items(
        "Window",
        true,
        &[
            &Item::minimize(None),
            &Item::fullscreen(None),
            &line(),
            &Item::close_window(None),
        ],
    )?)?;
    bar.init_for_nsapp();
    Ok(bar)
}

/// Shows why the window cannot open, where there is no terminal to read it.
pub(crate) fn complain(why: &str) {
    rfd::MessageDialog::new()
        .set_level(rfd::MessageLevel::Error)
        .set_title("sayswhat")
        .set_description(why)
        .show();
}
