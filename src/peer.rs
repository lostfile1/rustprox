//! Node identities and peer addresses.

use crate::crypto::{self, Key};
use std::fmt;
use std::net::SocketAddr;
use std::str::FromStr;
use x25519_dalek::{PublicKey, StaticSecret};

/// A node's long-term X25519 key pair.
#[derive(Clone)]
pub struct Identity {
    secret: StaticSecret,
    public: Key,
}

impl Identity {
    pub fn generate() -> Self {
        Self::from_secret(crypto::random())
    }

    pub fn from_secret(bytes: Key) -> Self {
        let secret = StaticSecret::from(bytes);
        let public = PublicKey::from(&secret).to_bytes();
        Identity { secret, public }
    }

    pub fn secret_bytes(&self) -> Key {
        self.secret.to_bytes()
    }

    pub fn public(&self) -> Key {
        self.public
    }

    /// Diffie-Hellman with `their` public key. `None` for degenerate keys.
    pub fn dh(&self, their: &Key) -> Option<Key> {
        let shared = self.secret.diffie_hellman(&PublicKey::from(*their));
        shared.was_contributory().then(|| shared.to_bytes())
    }
}

/// Short identifier a hop uses to find its own build record.
pub fn id_hint(public: &Key) -> [u8; 16] {
    let h = crypto::hash(&[b"rustprox id", public]);
    h[..16].try_into().unwrap()
}

/// Everything needed to reach another node: its public key and UDP address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Peer {
    pub key: Key,
    pub addr: SocketAddr,
}

impl fmt::Display for Peer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}", crypto::to_hex(&self.key), self.addr)
    }
}

impl FromStr for Peer {
    type Err = String;

    /// Parses `<64 hex chars>@<ip:port>`.
    fn from_str(s: &str) -> Result<Self, String> {
        let (key, addr) = s.split_once('@').ok_or("expected <key>@<ip:port>")?;
        Ok(Peer {
            key: crypto::from_hex(key).ok_or("key must be 64 hex characters")?,
            addr: addr.parse().map_err(|e| format!("bad address: {e}"))?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dh_agrees() {
        let (a, b) = (Identity::generate(), Identity::generate());
        assert_eq!(a.dh(&b.public()), b.dh(&a.public()));
        assert!(a.dh(&[0; 32]).is_none());
    }

    #[test]
    fn peer_string_roundtrip() {
        let p = Peer {
            key: Identity::generate().public(),
            addr: "127.0.0.1:7000".parse().unwrap(),
        };
        assert_eq!(p.to_string().parse::<Peer>().unwrap(), p);
        assert!("nope".parse::<Peer>().is_err());
    }
}
