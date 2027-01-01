//! GPUX/2 authenticated ephemeral P-256 ECDH. See docs/GPUX_SECURITY.md.
use super::protocol::AeadKey;
use anyhow::{ensure, Context, Result};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use p256::{ecdh::EphemeralSecret, elliptic_curve::rand_core::OsRng, PublicKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const HELLO_SIZE: usize = 143;
type HmacSha256 = Hmac<Sha256>;

pub fn valid_token(token: &str) -> bool {
    token.len() == 64 && token.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn psk(token: &str) -> Result<Zeroizing<Vec<u8>>> {
    ensure!(
        valid_token(token),
        "GPUX/2 token must be 64 hex characters from 32 random bytes"
    );
    (0..32)
        .map(|i| u8::from_str_radix(&token[2 * i..2 * i + 2], 16))
        .collect::<std::result::Result<Vec<_>, _>>()
        .map(Zeroizing::new)
        .context("Invalid GPUX/2 token")
}

fn hello(kind: u8, id: u64, secret: &EphemeralSecret) -> Result<Vec<u8>> {
    let mut wire = b"GPUH".to_vec();
    wire.extend([2, kind]);
    wire.extend(id.to_be_bytes());
    let mut random = [0; 32];
    getrandom::getrandom(&mut random)
        .map_err(|error| anyhow::anyhow!("GPUX handshake RNG: {error}"))?;
    wire.extend(random);
    wire.extend(secret.public_key().to_sec1_bytes());
    ensure!(wire.len() == 111, "Unexpected P-256 public key encoding");
    Ok(wire)
}

fn mac(psk: &[u8], label: &[u8], client: &[u8], hello: &[u8]) -> HmacSha256 {
    let mut mac = HmacSha256::new_from_slice(psk).expect("HMAC accepts 32-byte keys");
    mac.update(label);
    mac.update(client);
    mac.update(hello);
    mac
}

fn check_header(wire: &[u8], kind: u8, id: u64) -> Result<()> {
    ensure!(
        wire.len() == HELLO_SIZE && wire[..6] == [b'G', b'P', b'U', b'H', 2, kind],
        "Invalid GPUX/2 hello"
    );
    ensure!(
        wire[6..14] == id.to_be_bytes(),
        "GPUX hello connection mismatch"
    );
    Ok(())
}

fn session_key(
    psk: &[u8],
    secret: EphemeralSecret,
    client: &[u8],
    server: &[u8],
    peer: &[u8],
) -> Result<(AeadKey, [u8; 32])> {
    let public_key = PublicKey::from_sec1_bytes(peer).context("Invalid peer P-256 public key")?;
    let shared = secret.diffie_hellman(&public_key);
    let mut hash = Sha256::new();
    hash.update(client);
    hash.update(server);
    let transcript: [u8; 32] = hash.finalize().into();
    // Reserve before copying secrets: Vec reallocation would leave an unwiped
    // copy of the ECDH secret in the allocator's freed memory.
    let mut ikm = Zeroizing::new(Vec::with_capacity(64));
    ikm.extend_from_slice(shared.raw_secret_bytes());
    ikm.extend_from_slice(psk);
    let mut material = Zeroizing::new([0u8; 36]);
    Hkdf::<Sha256>::new(Some(&transcript), &ikm)
        .expand(b"GPUX/2 session", material.as_mut())
        .map_err(|_| anyhow::anyhow!("GPUX HKDF failed"))?;
    Ok((
        AeadKey {
            key: material[..32].try_into()?,
            nonce_salt: material[32..].try_into()?,
        },
        transcript,
    ))
}

pub struct ClientHandshake {
    psk: Zeroizing<Vec<u8>>,
    secret: Option<EphemeralSecret>,
    pub hello: Vec<u8>,
    id: u64,
}

impl ClientHandshake {
    pub fn new(token: &str, id: u64) -> Result<Self> {
        let psk = psk(token)?;
        let secret = EphemeralSecret::random(&mut OsRng);
        let mut hello = hello(1, id, &secret)?;
        let tag = mac(&psk, b"GPUX/2 client hello", &[], &hello)
            .finalize()
            .into_bytes();
        hello.extend(tag);
        Ok(Self {
            psk,
            secret: Some(secret),
            hello,
            id,
        })
    }

    pub fn finish(&mut self, wire: &[u8]) -> Result<(AeadKey, [u8; 32])> {
        check_header(wire, 2, self.id)?;
        mac(&self.psk, b"GPUX/2 server hello", &self.hello, &wire[..111])
            .verify_slice(&wire[111..])
            .context("GPUX server authentication failed")?;
        // Validate the point before consuming the ephemeral secret.
        PublicKey::from_sec1_bytes(&wire[46..111]).context("Invalid server P-256 public key")?;
        let secret = self
            .secret
            .take()
            .context("GPUX handshake already consumed")?;
        session_key(&self.psk, secret, &self.hello, wire, &wire[46..111])
    }
}

// Also used by driver-free test peers to verify both directions of the protocol.
#[cfg(test)]
pub(crate) fn server_hello(token: &str, client: &[u8]) -> Result<(Vec<u8>, AeadKey, [u8; 32])> {
    ensure!(client.len() == HELLO_SIZE, "Invalid GPUX client hello size");
    let id = u64::from_be_bytes(client[6..14].try_into()?);
    check_header(client, 1, id)?;
    let psk = psk(token)?;
    mac(&psk, b"GPUX/2 client hello", &[], &client[..111]).verify_slice(&client[111..])?;
    let secret = EphemeralSecret::random(&mut OsRng);
    let mut server = hello(2, id, &secret)?;
    server.extend(
        mac(&psk, b"GPUX/2 server hello", client, &server)
            .finalize()
            .into_bytes(),
    );
    let (key, transcript) = session_key(&psk, secret, client, &server, &client[46..111])?;
    Ok((server, key, transcript))
}

#[cfg(test)]
mod tests {
    use super::*;
    const TOKEN: &str = "d521ac49d14ab6e1be4e4a0ac8c8d1b1221b91e97e617f02e18e81c56e4bb53c";
    #[test]
    fn authenticated_agreement_is_fresh_and_rejects_tampering() {
        let mut client = ClientHandshake::new(TOKEN, 7).unwrap();
        let (reply, server_key, transcript) = server_hello(TOKEN, &client.hello).unwrap();
        let mut tampered = reply.clone();
        tampered[15] ^= 1;
        assert!(client.finish(&tampered).is_err());
        let (client_key, client_transcript) = client.finish(&reply).unwrap();
        assert_eq!(client_key.key, server_key.key);
        assert_eq!(client_key.nonce_salt, server_key.nonce_salt);
        assert_eq!(client_transcript, transcript);
        assert!(client.finish(&reply).is_err());
        let (new_reply, new_key, _) = server_hello(TOKEN, &client.hello).unwrap();
        assert_ne!(reply, new_reply);
        assert_ne!(server_key.key, new_key.key);
        assert!(server_hello(&"a".repeat(64), &client.hello).is_err());
        assert!(!valid_token("short-password"));
    }
}
