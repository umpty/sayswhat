//! The program as a user starts it, with servers and clients of these tests.

mod authority;
mod files;
mod run;
mod support;

/// Not a test of its own: the other tests start this file again as the program that sends a
/// request. Without its variable it does nothing.
#[test]
fn client() {
    support::client();
}
