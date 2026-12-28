//! The certificate authority: made on this machine, for this user only.

use std::collections::HashMap;
use std::fs;
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CidrSubnet, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, GeneralSubtree, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    NameConstraints, PublicKeyData,
};
use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::Serialize;

const DAY: Duration = Duration::from_hours(24);
const FILE: &str = "authority.pem";
/// The certificate alone, for as long as the system or root has to read it.
pub(crate) const COPY: &str = "sayswhat.crt";
const CONFIGS: usize = 4096;

#[derive(Debug, thiserror::Error)]
pub enum AuthorityError {
    #[error("{0}: {1}")]
    File(PathBuf, io::Error),
    #[error(
        "others can read the key in {0}. Remove it with `sayswhat ca remove` and make a new one"
    )]
    Open(PathBuf),
    #[error("{0} does not hold a certificate and its key: {1}")]
    Damaged(PathBuf, String),
    #[error("{0} is not the name of a host")]
    Name(String),
    #[error("the certificate could not be made: {0}")]
    Make(#[from] rcgen::Error),
    #[error("the certificate could not be used: {0}")]
    Use(#[from] rustls::Error),
}

/// What can be shown of the authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Card {
    pub name: String,
    /// SHA-256 of the certificate, in pairs of digits.
    pub fingerprint: String,
    /// The last day, as year-month-day.
    pub until: String,
    pub expired: bool,
    /// The only hosts it can be used for, or empty for all.
    pub only: Vec<String>,
}

/// The name of a host and the versions of HTTP it speaks.
type Wanted = (String, Vec<Vec<u8>>);

pub struct Authority {
    certificate: CertificateDer<'static>,
    issuer: Issuer<'static, KeyPair>,
    leaf_key: KeyPair,
    configs: Mutex<HashMap<Wanted, Arc<ServerConfig>>>,
}

impl std::fmt::Debug for Authority {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("Authority")
    }
}

fn params(name: &str, only: &[String]) -> Result<CertificateParams, AuthorityError> {
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, name);
    params
        .distinguished_name
        .push(DnType::OrganizationName, "sayswhat on this machine only");
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.not_before = (SystemTime::now() - DAY).into();
    params.not_after = (SystemTime::now() + DAY * 365).into();
    if !only.is_empty() {
        params.name_constraints = Some(constraints(only)?);
    }
    Ok(params)
}

fn constraints(only: &[String]) -> Result<NameConstraints, AuthorityError> {
    let mut permitted = Vec::new();
    let mut excluded = Vec::new();
    let (mut names, mut fours, mut sixes) = (false, false, false);
    for host in only {
        if let Ok(address) = host.parse::<IpAddr>() {
            let bits = if address.is_ipv4() { 32 } else { 128 };
            fours |= address.is_ipv4();
            sixes |= address.is_ipv6();
            permitted.push(GeneralSubtree::IpAddress(CidrSubnet::from_addr_prefix(
                address, bits,
            )));
        } else if is_host(host) {
            names = true;
            permitted.push(GeneralSubtree::DnsName(host.to_ascii_lowercase()));
        } else {
            return Err(AuthorityError::Name(host.clone()));
        }
    }
    // A kind of name that is not in the list is not limited by it, so the rest is excluded by hand.
    if !fours {
        let all = CidrSubnet::from_addr_prefix(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
        excluded.push(GeneralSubtree::IpAddress(all));
    }
    if !sixes {
        let all = CidrSubnet::from_addr_prefix(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);
        excluded.push(GeneralSubtree::IpAddress(all));
    }
    if !names {
        excluded.push(GeneralSubtree::DnsName(String::new()));
    }
    Ok(NameConstraints {
        permitted_subtrees: permitted,
        excluded_subtrees: excluded,
    })
}

/// Whether this can be the name of a host, without a port or a pattern.
pub fn is_host(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })
}

impl Authority {
    /// An authority that exists only in memory.
    pub fn temporary() -> Result<Self, AuthorityError> {
        Self::make(&[]).map(|(authority, _)| authority)
    }

    fn make(only: &[String]) -> Result<(Self, String), AuthorityError> {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let print = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, key.der_bytes());
        let name = format!("sayswhat {}", hex(&print.as_ref()[..4], ""));
        let params = params(&name, only)?;
        let certificate: Certificate = params.self_signed(&key)?;
        let text = format!("{}{}", certificate.pem(), key.serialize_pem());
        let authority = Self {
            certificate: certificate.der().clone(),
            issuer: Issuer::new(params, key),
            leaf_key: KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?,
            configs: Mutex::default(),
        };
        Ok((authority, text))
    }

    /// Makes a new authority in a file that only its owner can read. Fails when there is one.
    pub fn create(directory: &Path, only: &[String]) -> Result<Self, AuthorityError> {
        let path = directory.join(FILE);
        let at = |error| AuthorityError::File(path.clone(), error);
        private_directory(directory).map_err(at)?;
        let (_, text) = Self::make(only)?;
        let mut file = tempfile::NamedTempFile::new_in(directory).map_err(at)?;
        file.write_all(text.as_bytes()).map_err(at)?;
        file.as_file().sync_all().map_err(at)?;
        file.persist_noclobber(&path)
            .map_err(|error| at(error.error))?;
        Self::load(directory)?.ok_or_else(|| at(io::ErrorKind::NotFound.into()))
    }

    /// Reads the authority back, or nothing when there is none. Refuses a key that others can read.
    pub fn load(directory: &Path) -> Result<Option<Self>, AuthorityError> {
        let path = directory.join(FILE);
        match is_private(&path) {
            Ok(true) => Self::load_any(directory),
            Ok(false) => Err(AuthorityError::Open(path)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(AuthorityError::File(path, error)),
        }
    }

    /// The same for one that is about to be removed, whoever can read it.
    pub fn load_any(directory: &Path) -> Result<Option<Self>, AuthorityError> {
        let path = directory.join(FILE);
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(AuthorityError::File(path, error)),
        };
        let damaged = |why: String| AuthorityError::Damaged(path.clone(), why);
        let certificate = CertificateDer::from_pem_slice(text.as_bytes())
            .map_err(|error| damaged(error.to_string()))?;
        let key = PrivatePkcs8KeyDer::from_pem_slice(text.as_bytes())
            .map_err(|error| damaged(error.to_string()))?;
        let key = KeyPair::from_pkcs8_der_and_sign_algo(&key, &rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(|error| damaged(error.to_string()))?;
        let matches = x509_parser::parse_x509_certificate(&certificate).is_ok_and(|(_, parsed)| {
            parsed.public_key().subject_public_key.data.as_ref() == key.der_bytes()
        });
        if !matches {
            return Err(damaged("the key is not that of the certificate".into()));
        }
        let issuer = Issuer::from_ca_cert_der(&certificate, key)
            .map_err(|error| damaged(error.to_string()))?;
        Ok(Some(Self {
            certificate,
            issuer,
            leaf_key: KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?,
            configs: Mutex::default(),
        }))
    }

    pub fn load_or_create(directory: &Path) -> Result<Self, AuthorityError> {
        match Self::load(directory)? {
            Some(authority) => Ok(authority),
            None => Self::create(directory, &[]),
        }
    }

    /// Removes the files, and looks whether they are gone. Answers whether there was a key.
    pub fn remove(directory: &Path) -> Result<bool, AuthorityError> {
        remove_file(directory.join(COPY))?;
        remove_file(directory.join(FILE))
    }

    pub fn path(directory: &Path) -> PathBuf {
        directory.join(FILE)
    }

    pub fn der(&self) -> &[u8] {
        &self.certificate
    }

    pub fn pem(&self) -> String {
        pem(&self.certificate)
    }

    /// The number by which macOS and Windows find a certificate.
    #[cfg(any(target_os = "macos", windows))]
    pub(crate) fn sha1(&self) -> String {
        let print = aws_lc_rs::digest::digest(
            &aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY,
            &self.certificate,
        );
        hex(print.as_ref(), "")
    }

    pub fn card(&self) -> Result<Card, AuthorityError> {
        let error =
            |_| AuthorityError::Damaged(FILE.into(), "the certificate cannot be read".into());
        let (_, parsed) = x509_parser::parse_x509_certificate(&self.certificate).map_err(error)?;
        let until = parsed.validity().not_after;
        let only = parsed
            .name_constraints()
            .ok()
            .flatten()
            .and_then(|limits| limits.value.permitted_subtrees.as_ref())
            .map_or_default(|limits| {
                limits
                    .iter()
                    .filter_map(|limit| subtree(&limit.base))
                    .collect()
            });
        let print = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &self.certificate);
        Ok(Card {
            name: common_name(parsed.subject()),
            fingerprint: hex(print.as_ref(), ":"),
            until: day(until),
            expired: SystemTime::from(until.to_datetime()) <= SystemTime::now(),
            only,
        })
    }

    /// The hash of the key of every certificate that is made in this run, as Chromium wants it.
    pub fn leaf_key_hash(&self) -> String {
        let info = self.leaf_key.subject_public_key_info();
        STANDARD.encode(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &info))
    }

    /// Makes a certificate for a host.
    pub(crate) fn leaf(&self, host: &str) -> Result<CertificateDer<'static>, AuthorityError> {
        let mut params = CertificateParams::new(vec![host.to_owned()])?;
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::OrganizationName, "sayswhat");
        params.not_before = (SystemTime::now() - DAY).into();
        params.not_after = (SystemTime::now() + DAY * 30).into();
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        Ok(params
            .signed_by(&self.leaf_key, &self.issuer)?
            .der()
            .clone())
    }

    /// The settings to answer a client as this host, with these versions of HTTP.
    pub fn server_config(
        &self,
        host: &str,
        versions: &[Vec<u8>],
    ) -> Result<Arc<ServerConfig>, AuthorityError> {
        let wanted = (host.to_ascii_lowercase(), versions.to_vec());
        let mut configs = self.configs.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(config) = configs.get(&wanted) {
            return Ok(Arc::clone(config));
        }
        let leaf = self.leaf(&wanted.0)?;
        let key = PrivateKeyDer::Pkcs8(self.leaf_key.serialize_der().into());
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(vec![leaf, self.certificate.clone()], key)?;
        config.alpn_protocols = versions.to_vec();
        let config = Arc::new(config);
        if configs.len() >= CONFIGS {
            configs.clear();
        }
        configs.insert(wanted, Arc::clone(&config));
        Ok(config)
    }
}

/// Writes a certificate as text.
pub fn pem(certificate: &[u8]) -> String {
    let text = STANDARD.encode(certificate);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in text.as_bytes().chunks(64) {
        out.push_str(&String::from_utf8_lossy(line));
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

fn subtree(name: &x509_parser::extensions::GeneralName<'_>) -> Option<String> {
    match name {
        x509_parser::extensions::GeneralName::DNSName(name) => Some((*name).to_owned()),
        x509_parser::extensions::GeneralName::IPAddress(bytes) => match bytes.len() {
            8 => <[u8; 4]>::try_from(&bytes[..4])
                .ok()
                .map(|four| Ipv4Addr::from(four).to_string()),
            32 => <[u8; 16]>::try_from(&bytes[..16])
                .ok()
                .map(|six| Ipv6Addr::from(six).to_string()),
            _ => None,
        },
        _ => None,
    }
}

pub(crate) fn common_name(name: &x509_parser::x509::X509Name<'_>) -> String {
    let common = name
        .iter_common_name()
        .chain(name.iter_organization())
        .next();
    common
        .and_then(|part| part.as_str().ok())
        .map_or_else(|| name.to_string(), ToOwned::to_owned)
}

pub(crate) fn day(time: x509_parser::time::ASN1Time) -> String {
    let date = time.to_datetime();
    format!(
        "{:04}-{:02}-{:02}",
        date.year(),
        u8::from(date.month()),
        date.day()
    )
}

pub(crate) fn hex(bytes: &[u8], between: &str) -> String {
    let pairs: Vec<String> = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    pairs.join(between)
}

fn remove_file(path: PathBuf) -> Result<bool, AuthorityError> {
    match fs::remove_file(&path) {
        Ok(()) if fs::symlink_metadata(&path).is_err() => Ok(true),
        Ok(()) => Err(AuthorityError::File(
            path,
            io::Error::other("still there after it was removed"),
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(AuthorityError::File(path, error)),
    }
}

/// Makes a directory that only its owner can open.
pub fn private_directory(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path)
}

/// Whether nobody but the owner can read the file. On Windows the directory of the user decides
/// that, and a file in it takes over its rights.
#[cfg(unix)]
pub fn is_private(path: &Path) -> io::Result<bool> {
    let mode = std::os::unix::fs::PermissionsExt::mode(&fs::metadata(path)?.permissions());
    let others = mode & 0o077;
    Ok(others == 0)
}

#[cfg(not(unix))]
pub fn is_private(path: &Path) -> io::Result<bool> {
    fs::metadata(path).map(|_| true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn makes_one_authority_and_keeps_it() {
        let directory = tempfile::tempdir().unwrap();
        let home = directory.path().join("data");
        assert!(Authority::load(&home).unwrap().is_none());
        let made = Authority::load_or_create(&home).unwrap();
        let again = Authority::load_or_create(&home).unwrap();
        assert_eq!(made.card().unwrap(), again.card().unwrap());
        assert_eq!(made.pem(), again.pem());
        assert!(matches!(
            Authority::create(&home, &[]),
            Err(AuthorityError::File(..))
        ));
        let card = made.card().unwrap();
        assert!(card.name.starts_with("sayswhat ") && !card.expired && card.only.is_empty());
        assert_eq!(card.fingerprint.len(), 95);
        assert_eq!(fs::read_dir(&home).unwrap().count(), 1);
        assert!(Authority::remove(&home).unwrap());
        assert!(!Authority::remove(&home).unwrap());
        assert_eq!(fs::read_dir(&home).unwrap().count(), 0);
        let other = Authority::load_or_create(&home).unwrap();
        assert_ne!(other.card().unwrap().fingerprint, card.fingerprint);
    }

    #[cfg(unix)]
    #[test]
    fn a_key_that_others_can_read_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let home = tempfile::tempdir().unwrap();
        Authority::create(home.path(), &[]).unwrap();
        let path = Authority::path(home.path());
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        for mode in [0o640, 0o604, 0o620] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            assert!(matches!(
                Authority::load(home.path()),
                Err(AuthorityError::Open(_))
            ));
        }
    }

    #[test]
    fn a_damaged_file_is_named_and_kept() {
        let home = tempfile::tempdir().unwrap();
        let other = Authority::make(&[]).unwrap().1;
        let own = Authority::make(&[]).unwrap().1;
        let mixed = format!(
            "{}{}",
            &own[..own.find("-----BEGIN PR").unwrap()],
            &other[other.find("-----BEGIN PR").unwrap()..]
        );
        for text in ["", "nonsense", &own[..own.len() / 2], &mixed] {
            let path = Authority::path(home.path());
            fs::write(&path, text).unwrap();
            #[cfg(unix)]
            fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600))
                .unwrap();
            assert!(matches!(
                Authority::load_or_create(home.path()),
                Err(AuthorityError::Damaged(..))
            ));
            assert_eq!(fs::read_to_string(&path).unwrap(), text);
        }
    }

    #[test]
    fn can_be_limited_to_hosts() {
        let home = tempfile::tempdir().unwrap();
        let only = ["Example.test".to_owned(), "127.0.0.1".to_owned()];
        let authority = Authority::create(home.path(), &only).unwrap();
        assert_eq!(
            authority.card().unwrap().only,
            ["example.test", "127.0.0.1"]
        );
        for wrong in ["*.test", "", "a b", "https://x"] {
            let home = tempfile::tempdir().unwrap();
            assert!(matches!(
                Authority::create(home.path(), &[wrong.into()]),
                Err(AuthorityError::Name(_))
            ));
        }
    }

    #[test]
    fn gives_the_same_settings_for_the_same_host() {
        let authority = Authority::temporary().unwrap();
        let versions = [b"h2".to_vec()];
        let one = authority.server_config("example.test", &versions).unwrap();
        assert!(Arc::ptr_eq(
            &one,
            &authority.server_config("EXAMPLE.test", &versions).unwrap()
        ));
        assert!(!Arc::ptr_eq(
            &one,
            &authority.server_config("example.test", &[]).unwrap()
        ));
        assert_eq!(authority.leaf_key_hash().len(), 44);
        assert!(authority.server_config("::1", &[]).is_ok());
    }
}
