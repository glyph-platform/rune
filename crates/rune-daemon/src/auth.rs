use anyhow::Context;
use rand::RngCore;
use std::fs;
use std::path::{Path, PathBuf};

pub const DEFAULT_AUTH_TOKEN_FILENAME: &str = "auth.token";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthToken(String);

impl AuthToken {
    /// Create an AuthToken from an existing token string.
    pub fn new(token: impl Into<String>) -> Self {
        Self(token.into())
    }

    /// Generate a cryptographically secure 256-bit (64 hex characters) token.
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        Self(data_encoding::HEXLOWER.encode(&bytes))
    }

    /// Constant-time verification of a candidate token string against this token.
    pub fn verify(&self, candidate: &str) -> bool {
        let a = self.0.as_bytes();
        let b = candidate.as_bytes();
        if a.len() != b.len() {
            return false;
        }
        let mut diff = 0u8;
        for (x, y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
        diff == 0
    }

    /// Return string slice representation.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Default file path: `~/.rune/auth.token`
    pub fn default_path() -> PathBuf {
        let base = std::env::var("USERPROFILE")
            .or_else(|_| std::env::var("HOME"))
            .unwrap_or_else(|_| ".".into());
        PathBuf::from(base)
            .join(".rune")
            .join(DEFAULT_AUTH_TOKEN_FILENAME)
    }

    /// Load token from file or generate and save if it doesn't exist.
    pub fn load_or_create(path: &Path) -> anyhow::Result<Self> {
        if path.exists() {
            let content = fs::read_to_string(path)
                .with_context(|| format!("Failed to read auth token from {:?}", path))?;
            let trimmed = content.trim();
            if !trimmed.is_empty() {
                return Ok(Self::new(trimmed));
            }
        }

        let token = Self::generate();
        token.save_to_file(path)?;
        Ok(token)
    }

    /// Save token to file with restrictive OS permissions (0600 on Unix).
    pub fn save_to_file(&self, path: &Path) -> anyhow::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("Failed to create directory {:?}", parent))?;
        }

        fs::write(path, self.0.as_bytes())
            .with_context(|| format!("Failed to write auth token to {:?}", path))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = fs::Permissions::from_mode(0o600);
            fs::set_permissions(path, perms)
                .with_context(|| format!("Failed to set permissions 0600 on {:?}", path))?;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_auth_token_generation_and_verification() {
        let token = AuthToken::generate();
        assert_eq!(token.as_str().len(), 64);
        assert!(token.verify(token.as_str()));
        assert!(!token.verify("invalid-token"));
        assert!(!token.verify(""));
    }

    #[test]
    fn test_auth_token_file_persistence() {
        let test_dir =
            std::env::temp_dir().join(format!("rune-auth-test-{}", rand::random::<u64>()));
        let token_path = test_dir.join("auth.token");

        let token1 = AuthToken::load_or_create(&token_path).unwrap();
        assert!(token_path.exists());

        let token2 = AuthToken::load_or_create(&token_path).unwrap();
        assert_eq!(token1, token2);

        let _ = fs::remove_dir_all(&test_dir);
    }
}
