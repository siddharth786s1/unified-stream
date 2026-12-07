//! UTF-8 clipboard synchronization with `xxh3` loop-prevention hashing.

use arboard::Clipboard;
use xxhash_rust::xxh3::xxh3_64;

use crate::InputError;

/// Abstract clipboard backend for deterministic testing without touching the OS clipboard.
pub trait ClipboardBackend: Send {
    /// Reads current UTF-8 text from the clipboard.
    fn get_text(&mut self) -> Result<String, InputError>;

    /// Writes UTF-8 text to the clipboard.
    fn set_text(&mut self, text: &str) -> Result<(), InputError>;
}

/// System clipboard backend powered by `arboard`.
pub struct ArboardClipboard {
    inner: Clipboard,
}

impl std::fmt::Debug for ArboardClipboard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArboardClipboard").finish_non_exhaustive()
    }
}

impl ArboardClipboard {
    /// Opens the OS clipboard handle.
    pub fn new() -> Result<Self, InputError> {
        let inner = Clipboard::new()
            .map_err(|err| InputError::ClipboardError(format!("clipboard init failed: {err}")))?;
        Ok(Self { inner })
    }
}

impl ClipboardBackend for ArboardClipboard {
    fn get_text(&mut self) -> Result<String, InputError> {
        self.inner
            .get_text()
            .map_err(|err| InputError::ClipboardError(format!("clipboard read failed: {err}")))
    }

    fn set_text(&mut self, text: &str) -> Result<(), InputError> {
        self.inner
            .set_text(text.to_owned())
            .map_err(|err| InputError::ClipboardError(format!("clipboard write failed: {err}")))
    }
}

/// Polls local clipboard text changes and prevents echoing back remote writes.
pub struct ClipboardWatcher {
    backend: Box<dyn ClipboardBackend>,
    last_hash: Option<u64>,
}

impl std::fmt::Debug for ClipboardWatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClipboardWatcher")
            .field("last_hash", &self.last_hash)
            .finish_non_exhaustive()
    }
}

impl ClipboardWatcher {
    /// Creates a [`ClipboardWatcher`] attached to the OS clipboard via `arboard`.
    pub fn new() -> Result<Self, InputError> {
        Ok(Self::with_backend(Box::new(ArboardClipboard::new()?)))
    }

    /// Creates a [`ClipboardWatcher`] with a custom [`ClipboardBackend`] (for testing).
    pub fn with_backend(backend: Box<dyn ClipboardBackend>) -> Self {
        Self {
            backend,
            last_hash: None,
        }
    }

    /// Returns `Some(text)` if the clipboard currently contains non-empty UTF-8 text
    /// whose `xxh3` hash differs from the last observed or written value.
    pub fn poll_text_change(&mut self) -> Option<String> {
        let text = self.backend.get_text().ok()?;
        if text.is_empty() {
            return None;
        }
        let hash = xxh3_64(text.as_bytes());
        if self.last_hash == Some(hash) {
            return None;
        }
        self.last_hash = Some(hash);
        Some(text)
    }

    /// Writes `text` to the clipboard and records its `xxh3` hash so the next
    /// [`poll_text_change`](Self::poll_text_change) does not echo it back.
    pub fn set_text(&mut self, text: &str) -> Result<(), InputError> {
        let hash = xxh3_64(text.as_bytes());
        self.backend.set_text(text)?;
        self.last_hash = Some(hash);
        Ok(())
    }
}
