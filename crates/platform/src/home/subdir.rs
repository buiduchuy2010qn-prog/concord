use std::io;
use std::path::{Path, PathBuf};

use super::{HomeDir, invalid};

impl HomeDir {
    pub fn confine_profile_file(&self, path: impl AsRef<Path>) -> io::Result<PathBuf> {
        Ok(self.join(self.profile_relative(path.as_ref())?))
    }

    /// Like [`Self::confine_profile_file`], additionally requiring a non-empty relative path
    /// below the home root so neither the lexical nor canonical home root itself is accepted.
    pub fn confine_profile_subdir(&self, path: impl AsRef<Path>) -> io::Result<PathBuf> {
        let relative = self.profile_relative(path.as_ref())?;
        if relative.as_os_str().is_empty() {
            return Err(invalid("must be a subdirectory of home directory"));
        }
        Ok(self.join(relative))
    }

    fn profile_relative(&self, path: &Path) -> io::Result<PathBuf> {
        let relative = self.confined_relative(path)?;
        if let Some(first) = relative.components().next() {
            let text = first.as_os_str().to_string_lossy();
            let lower = text.to_ascii_lowercase();
            if lower == "mitm"
                || lower.starts_with("database.sqlite")
                || lower == "shared_preferences.json"
            {
                return Err(invalid("profile cannot access protected host state"));
            }
        }
        Ok(relative)
    }
}
