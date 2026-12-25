//! Encrypted copies. The goal is that the content cannot run and does not alarm
//! other antivirus programs, not that it stays secret from this user.
//!
//! Layout: `MAGIC`, then chunks of `CHUNK` bytes, each followed by its tag. The
//! last chunk is always shorter than `CHUNK`, so a cut off file is noticed.

use std::io::{self, Read, Write};

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use sha2::{Digest, Sha256};

use crate::Error;

const MAGIC: &[u8; 8] = b"HXWALLQ1";
const CHUNK: usize = 64 * 1024;
const TAG: usize = 16;

/// Used for a single blob, which is why the nonce can be a simple counter.
pub type BlobKey = [u8; 32];

struct Sealer {
    cipher: ChaCha20Poly1305,
    counter: u64,
}

impl Sealer {
    fn new(key: &BlobKey) -> Self {
        Self {
            cipher: ChaCha20Poly1305::new(&Key::from(*key)),
            counter: 0,
        }
    }

    fn next_nonce(&mut self, last: bool) -> Nonce {
        let mut nonce = [0; 12];
        nonce[0] = u8::from(last);
        nonce[4..].copy_from_slice(&self.counter.to_le_bytes());
        self.counter += 1;
        Nonce::from(nonce)
    }
}

/// Returns the SHA-256 of what was read.
pub fn seal(mut input: impl Read, mut output: impl Write, key: &BlobKey) -> io::Result<[u8; 32]> {
    let mut sealer = Sealer::new(key);
    let mut hasher = Sha256::new();
    let mut buffer = vec![0; CHUNK];
    output.write_all(MAGIC)?;
    loop {
        let length = read_full(&mut input, &mut buffer)?;
        let last = length < CHUNK;
        hasher.update(&buffer[..length]);
        let nonce = sealer.next_nonce(last);
        let sealed = sealer
            .cipher
            .encrypt(&nonce, &buffer[..length])
            .map_err(|_| io::Error::other("encryption failed"))?;
        output.write_all(&sealed)?;
        if last {
            return Ok(hasher.finalize().into());
        }
    }
}

/// Returns the SHA-256 of what was written, or `Damaged` if the blob is not intact.
pub fn unseal(
    mut input: impl Read,
    mut output: impl Write,
    key: &BlobKey,
) -> Result<[u8; 32], Error> {
    let mut magic = [0; MAGIC.len()];
    if read_full(&mut input, &mut magic)? < magic.len() || magic != *MAGIC {
        return Err(Error::Damaged);
    }
    let mut sealer = Sealer::new(key);
    let mut hasher = Sha256::new();
    let mut buffer = vec![0; CHUNK + TAG];
    loop {
        let length = read_full(&mut input, &mut buffer)?;
        let last = length < buffer.len();
        let nonce = sealer.next_nonce(last);
        let plain = sealer
            .cipher
            .decrypt(&nonce, &buffer[..length])
            .map_err(|_| Error::Damaged)?;
        hasher.update(&plain);
        output.write_all(&plain)?;
        if last {
            return Ok(hasher.finalize().into());
        }
    }
}

/// Fills the buffer unless the input ends first.
fn read_full(input: &mut impl Read, buffer: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        match input.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: BlobKey = [7; 32];

    fn sealed(data: &[u8]) -> Vec<u8> {
        let mut blob = Vec::new();
        let hash = seal(data, &mut blob, &KEY).unwrap();
        assert_eq!(hash, <[u8; 32]>::from(Sha256::digest(data)));
        blob
    }

    #[test]
    fn every_length_survives() {
        for length in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK] {
            let data: Vec<u8> = (0..length).map(|i| (i % 251) as u8).collect();
            let mut back = Vec::new();
            unseal(&sealed(&data)[..], &mut back, &KEY).unwrap();
            assert_eq!(back, data, "{length}");
        }
    }

    #[test]
    fn any_change_is_noticed() {
        let blob = sealed(&vec![1; 2 * CHUNK]);
        let one_chunk = MAGIC.len() + CHUNK + TAG;
        let mut flipped = blob.clone();
        flipped[one_chunk + 3] ^= 1;
        let mut swapped = blob.clone();
        swapped[MAGIC.len()..].rotate_left(CHUNK + TAG);
        let mut longer = blob.clone();
        longer.push(0);
        for bad in [&flipped, &swapped, &longer, &blob[..one_chunk].to_vec()] {
            let result = unseal(&bad[..], io::sink(), &KEY);
            assert!(matches!(result, Err(Error::Damaged)));
        }
        assert!(unseal(&blob[..], io::sink(), &[8; 32]).is_err());
        assert!(unseal(&b"HX"[..], io::sink(), &KEY).is_err());
    }
}
