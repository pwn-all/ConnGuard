//! Argon2id proof of work. The server links this crate; the browser runs the
//! same code as `static-web/guard/pow.wasm` (built by `pow/build.sh`).
//!
//! A nonce solves a challenge when the first eight bytes of
//! `Argon2id(password = nonce, salt = challenge)`, read as a big-endian number,
//! are at most `u64::MAX / difficulty`: `difficulty` hashes on average.

use argon2::{Algorithm, Argon2, Block, Params, Version};

pub const SALT_LEN: usize = 16;

/// `memory` is reused between calls: allocating it costs as much as hashing.
pub fn solves(
    salt: &[u8; SALT_LEN],
    nonce: u32,
    memory_kib: u32,
    iterations: u32,
    difficulty: u32,
    memory: &mut Vec<Block>,
) -> bool {
    let Ok(params) = Params::new(memory_kib, iterations, 1, Some(32)) else {
        return false;
    };
    memory.resize(params.block_count(), Block::default());
    let mut hash = [0u8; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(&nonce.to_be_bytes(), salt, &mut hash, memory)
        .is_ok()
        && u64::from_be_bytes(hash[..8].try_into().unwrap())
            <= u64::MAX / u64::from(difficulty.max(1))
}

/// The worker's side: it writes the salt to `salt()` and calls `search()`.
#[cfg(target_arch = "wasm32")]
mod browser {
    use super::*;
    use std::cell::RefCell;

    thread_local! {
        static STATE: RefCell<([u8; SALT_LEN], Vec<Block>)> = const { RefCell::new(([0; SALT_LEN], Vec::new())) };
    }

    #[unsafe(no_mangle)]
    extern "C" fn salt() -> *mut u8 {
        STATE.with(|s| s.borrow_mut().0.as_mut_ptr())
    }

    /// Tries one nonce: 1 when it solves the challenge.
    #[unsafe(no_mangle)]
    extern "C" fn attempt(nonce: u32, memory_kib: u32, iterations: u32, difficulty: u32) -> u32 {
        STATE.with(|s| {
            let (salt, memory) = &mut *s.borrow_mut();
            solves(salt, nonce, memory_kib, iterations, difficulty, memory).into()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn difficulty_is_the_expected_number_of_hashes() {
        let mut memory = Vec::new();
        let solved = |difficulty, memory: &mut Vec<Block>| {
            (0..400)
                .filter(|&nonce| solves(&[7; SALT_LEN], nonce, 8, 1, difficulty, memory))
                .count()
        };
        assert_eq!(solved(1, &mut memory), 400);
        let tenth = solved(10, &mut memory);
        assert!(
            (20..=62).contains(&tenth),
            "{tenth} of 400 at difficulty 10"
        );
        assert!(
            !solves(&[7; SALT_LEN], 0, 0, 1, 1, &mut memory),
            "invalid parameters"
        );
    }
}
