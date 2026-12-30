//! Client HTTPS de l'agent vers l'appliance : connexion sortante seulement, certificat de l'appliance épinglé par
//! son empreinte SHA-256 (donnée à l'enrôlement), jeton de l'agent en en-tête Authorization.

use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub fn parse_pin(s: &str) -> Result<[u8; 32], String> {
    let h: String = s.chars().filter(|c| *c != ':' && !c.is_whitespace()).collect::<String>().to_lowercase();
    let v = hex::decode(&h).map_err(|_| format!("empreinte SHA-256 invalide : {s}"))?;
    v.try_into().map_err(|_| format!("empreinte SHA-256 invalide (32 octets attendus) : {s}"))
}

#[derive(Debug)]
struct Pin {
    pin: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Pin {
    fn verify_server_cert(&self, end_entity: &CertificateDer<'_>, _i: &[CertificateDer<'_>], _n: &ServerName<'_>,
                          _o: &[u8], _t: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        let got = Sha256::digest(end_entity.as_ref());
        if got.as_slice() != self.pin {
            return Err(rustls::Error::General(format!(
                "certificat de l'appliance inattendu (empreinte {}) : certificat changé ? réenrôler l'agent",
                hex::encode(got))));
        }
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct)
                              -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(m, c, d, &self.provider.signature_verification_algorithms)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct)
                              -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(m, c, d, &self.provider.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

#[derive(Clone)]
pub struct Client {
    agent: ureq::Agent,
    base: String,
    auth: Option<String>,
}

fn err(e: ureq::Error) -> String {
    match e {
        ureq::Error::Status(code, r) => {
            let body = r.into_string().unwrap_or_default();
            let detail = serde_json::from_str::<Value>(&body).ok()
                .and_then(|v| v.get("detail").map(|d| d.as_str().map(String::from).unwrap_or_else(|| d.to_string())))
                .unwrap_or(body);
            format!("HTTP {code} : {}", detail.chars().take(500).collect::<String>())
        }
        ureq::Error::Transport(t) => format!("appliance injoignable : {t}"),
    }
}

impl Client {
    pub fn new(base: &str, fingerprint: &str, auth: Option<String>) -> Result<Client, String> {
        let base = base.trim_end_matches('/').to_string();
        if !base.starts_with("https://") {
            return Err("adresse de l'appliance : https://… attendu".into());
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Pin { pin: parse_pin(fingerprint)?, provider }))
            .with_no_client_auth();
        let agent = ureq::AgentBuilder::new()
            .tls_config(Arc::new(cfg))
            .timeout_connect(Duration::from_secs(15))
            .user_agent(concat!("kastel-hv-agent/", env!("CARGO_PKG_VERSION")))
            .build();
        Ok(Client { agent, base, auth })
    }

    fn req(&self, method: &str, path: &str, timeout: Duration) -> ureq::Request {
        let mut r = self.agent.request(method, &format!("{}{}", self.base, path)).timeout(timeout);
        if let Some(a) = &self.auth {
            r = r.set("Authorization", &format!("Bearer {a}"));
        }
        r
    }

    pub fn post_json(&self, path: &str, body: &Value, timeout: Duration) -> Result<Value, String> {
        let r = self.req("POST", path, timeout).send_json(body.clone()).map_err(err)?;
        r.into_json::<Value>().map_err(|e| format!("réponse illisible : {e}"))
    }

    /// GET JSON ; None sur 204 (rien à faire).
    pub fn get_json(&self, path: &str, timeout: Duration) -> Result<Option<Value>, String> {
        let r = self.req("GET", path, timeout).call().map_err(err)?;
        if r.status() == 204 {
            return Ok(None);
        }
        r.into_json::<Value>().map(Some).map_err(|e| format!("réponse illisible : {e}"))
    }

    /// Envoi d'un flux (corps chunked) ; renvoie la réponse JSON (résultat du moteur de l'appliance).
    pub fn post_stream(&self, path: &str, body: impl Read) -> Result<Value, String> {
        let r = self.req("POST", path, Duration::from_secs(24 * 3600))
            .set("Content-Type", "application/x-kastel-frames")
            .send(body)
            .map_err(err)?;
        r.into_json::<Value>().map_err(|e| format!("réponse illisible : {e}"))
    }

    /// Lecture d'un flux (restauration).
    pub fn get_reader(&self, path: &str) -> Result<Box<dyn Read + Send + Sync + 'static>, String> {
        let r = self.req("GET", path, Duration::from_secs(24 * 3600)).call().map_err(err)?;
        Ok(r.into_reader())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empreintes() {
        let p = "AB:".repeat(31) + "AB";
        assert_eq!(parse_pin(&p).unwrap(), [0xab; 32]);
        assert!(parse_pin("abcd").is_err());
        assert!(Client::new("http://x", &"00".repeat(32), None).is_err());
        assert!(Client::new("https://x/", &"00".repeat(32), None).is_ok());
    }
}
