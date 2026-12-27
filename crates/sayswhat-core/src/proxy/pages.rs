//! The few files that the proxy itself serves: its certificate and how to use it.

use crate::authority::Authority;

const PAGE: &str = include_str!("page.html");

/// The setting for systems: use the proxy, and go direct when it is not there.
pub fn proxy_file(address: &str) -> String {
    format!("function FindProxyForURL(url, host) {{\n  return \"PROXY {address}; DIRECT\";\n}}\n")
}

/// Status, media type, more headers and body for a path.
pub(super) fn page(
    authority: &Authority,
    path: &str,
    own: &str,
) -> (u16, &'static str, &'static str, Vec<u8>) {
    match path.split('?').next().unwrap_or_default() {
        "/" => (
            200,
            "text/html; charset=utf-8",
            "",
            PAGE.as_bytes().to_vec(),
        ),
        "/sayswhat.pem" => (
            200,
            "application/x-pem-file",
            "Content-Disposition: attachment; filename=\"sayswhat.pem\"\r\n",
            authority.pem().into_bytes(),
        ),
        "/sayswhat.cer" => (
            200,
            "application/x-x509-ca-cert",
            "Content-Disposition: attachment; filename=\"sayswhat.cer\"\r\n",
            authority.der().to_vec(),
        ),
        "/proxy.pac" => (
            200,
            "application/x-ns-proxy-autoconfig",
            "",
            proxy_file(own).into_bytes(),
        ),
        _ => (
            404,
            "text/plain; charset=utf-8",
            "",
            b"not found\n".to_vec(),
        ),
    }
}
