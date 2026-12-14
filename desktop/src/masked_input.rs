use std::{any::TypeId, ops::Range};

use eframe::egui::TextBuffer;
use secrecy::{ExposeSecret, ExposeSecretMut, SecretBox};

/// egui receives only the mask, including in its layout and undo history.
pub(super) struct MaskedInput<'a> {
    secret: &'a mut SecretBox<String>,
    mask: String,
    pub(super) edited: bool,
}

impl<'a> MaskedInput<'a> {
    pub(super) fn new(secret: &'a mut SecretBox<String>) -> Self {
        Self {
            mask: "*".repeat(secret.expose_secret().chars().count()),
            secret,
            edited: false,
        }
    }

    fn edit(&mut self, range: Range<usize>, insert: &str) {
        let current = self.secret.expose_secret();
        let byte_index = |index| {
            current
                .char_indices()
                .nth(index)
                .map_or(current.len(), |(offset, _)| offset)
        };
        let start = byte_index(range.start);
        let end = byte_index(range.end);
        if start == end && insert.is_empty() {
            return;
        }

        // Do not reallocate or truncate a live secret in place. Dropping
        // the replaced allocation wipes removed bytes and spare capacity.
        let mut next = SecretBox::new(Box::new(String::with_capacity(
            current.len() - (end - start) + insert.len(),
        )));
        let buffer = next.expose_secret_mut();
        buffer.push_str(&current[..start]);
        buffer.push_str(insert);
        buffer.push_str(&current[end..]);
        self.mask = "*".repeat(buffer.chars().count());
        *self.secret = next;
        self.edited = true;
    }
}

impl TextBuffer for MaskedInput<'_> {
    fn is_mutable(&self) -> bool {
        true
    }

    fn as_str(&self) -> &str {
        &self.mask
    }

    fn insert_text(&mut self, text: &str, char_index: usize) -> usize {
        self.edit(char_index..char_index, text);
        text.chars().count()
    }

    fn delete_char_range(&mut self, char_range: Range<usize>) {
        self.edit(char_range, "");
    }

    fn replace_with(&mut self, _mask: &str) {
        // Undo and redo only know the mask, not the content of this buffer.
    }

    fn type_id(&self) -> TypeId {
        TypeId::of::<MaskedInput<'static>>()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn editing_unicode_keeps_the_real_content_out_of_the_text_buffer_view() {
        let mut secret = SecretBox::new(Box::new(String::from("á🪁z")));
        {
            let mut field = MaskedInput::new(&mut secret);
            assert_eq!(field.as_str(), "***");
            field.delete_char_range(1..2);
            assert_eq!(field.as_str(), "**");
            assert_eq!(field.insert_text("密", 1), 1);
            assert_eq!(field.as_str(), "***");
            field.replace_with("*");
            assert_eq!(field.as_str(), "***");
            assert!(field.edited);
        }
        assert_eq!(secret.expose_secret(), "á密z");
    }
}
