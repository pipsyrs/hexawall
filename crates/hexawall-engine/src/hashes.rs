const HASH_SIZE: usize = 32;

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum HashListError {
    #[error("hash list length is not a multiple of {HASH_SIZE}")]
    Length,
    #[error("hash list is not sorted or has duplicates")]
    Order,
}

/// Sorted SHA-256 values stored back to back, searched without extra memory.
#[derive(Debug, Default)]
pub struct HashList(Vec<[u8; HASH_SIZE]>);

impl HashList {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HashListError> {
        let (hashes, rest) = bytes.as_chunks::<HASH_SIZE>();
        if !rest.is_empty() {
            return Err(HashListError::Length);
        }
        // Binary search silently misses entries in an unsorted list.
        if !hashes.is_sorted_by(|a, b| a < b) {
            return Err(HashListError::Order);
        }
        Ok(Self(hashes.to_vec()))
    }

    pub fn contains(&self, hash: &[u8; HASH_SIZE]) -> bool {
        self.0.binary_search(hash).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_only_listed_hashes() {
        let bytes: Vec<u8> = [1u8, 5, 9].iter().flat_map(|b| [*b; HASH_SIZE]).collect();
        let list = HashList::from_bytes(&bytes).unwrap();
        assert!(list.contains(&[1; HASH_SIZE]));
        assert!(list.contains(&[9; HASH_SIZE]));
        assert!(!list.contains(&[2; HASH_SIZE]));
    }

    #[test]
    fn rejects_damaged_lists() {
        assert_eq!(
            HashList::from_bytes(&[0; 33]).unwrap_err(),
            HashListError::Length
        );
        let unsorted: Vec<u8> = [5u8, 1].iter().flat_map(|b| [*b; HASH_SIZE]).collect();
        assert_eq!(
            HashList::from_bytes(&unsorted).unwrap_err(),
            HashListError::Order
        );
    }
}
