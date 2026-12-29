//! Typed destructive-action review. A resized/hidden review is never actionable.
use crate::surface::Rect;
use crate::ui::display_safe;
use chain_owner_client::TrashOperation;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

#[derive(Clone, Copy)]
pub enum Operation {
    Trash(TrashOperation),
    UseRecoveryCode,
}

pub struct Review {
    pub operation: Operation,
    pub summary: chain_engine::wire::Summary,
    pub revision: String,
    pub typed: String,
}
impl Review {
    pub fn word(&self) -> &'static str {
        match self.operation {
            Operation::UseRecoveryCode => "USE",
            Operation::Trash(TrashOperation::Archive) => "ARCHIVE",
            Operation::Trash(TrashOperation::Unarchive) => "RESTORE",
            Operation::Trash(TrashOperation::Restore(_)) => "RESTORE",
            _ => "DELETE",
        }
    }
    pub fn heading(&self) -> &'static str {
        match self.operation {
            Operation::UseRecoveryCode => "Use this recovery code?",
            Operation::Trash(TrashOperation::Archive) => "Archive this entry?",
            Operation::Trash(TrashOperation::Unarchive) => "Unarchive this entry?",
            Operation::Trash(TrashOperation::Move) => "Move to Recycle Bin?",
            Operation::Trash(TrashOperation::Restore(_)) => "Restore this entry?",
            Operation::Trash(TrashOperation::Purge) => "Permanently delete this entry?",
        }
    }
    pub fn warning(&self) -> &'static str {
        match self.operation {
            Operation::UseRecoveryCode => "Marks this code used in Chain before showing it for 20 seconds. Submit it to the service yourself. This does not coordinate use on another device.",
            Operation::Trash(TrashOperation::Archive) => "Keep indefinitely. Linked codes move too. Agent permissions will be revoked.",
            Operation::Trash(TrashOperation::Unarchive) => "Return to the library. Agent permissions stay revoked.",
            Operation::Trash(TrashOperation::Move) => {
                "Recoverable for 30 days. Permissions and OTP links are removed."
            }
            Operation::Trash(TrashOperation::Restore(_)) => "Permissions and OTP links must be set up again.",
            Operation::Trash(TrashOperation::Purge) => "This cannot be undone.",
        }
    }
    pub fn lines(&self, width: u16) -> Vec<String> {
        let mut lines = wrap(self.heading(), width);
        lines.push(String::new());
        lines.extend(wrap(&display_safe(&self.summary.label), width));
        lines.push(String::new());
        lines.extend(wrap(self.warning(), width));
        lines.push(String::new());
        lines.push(format!("Type {}: {}", self.word(), self.typed));
        lines.push("Enter confirms · Esc cancels".into());
        lines
    }
    pub fn fits(&self, area: Rect) -> bool {
        area.width >= 50
            && area.height >= 12
            && self.lines(area.width.saturating_sub(8).min(62)).len() + 2
                <= usize::from(area.height.saturating_sub(2))
    }
    pub fn key(&mut self, key: KeyEvent) -> bool {
        if key
            .modifiers
            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT | KeyModifiers::SUPER)
        {
            return false;
        }
        match key.code {
            KeyCode::Enter => return self.typed == self.word(),
            KeyCode::Backspace => {
                self.typed.pop();
            }
            KeyCode::Char(c) if c.is_ascii_alphabetic() && self.typed.len() < 7 => {
                self.typed.push(c)
            }
            _ => {}
        }
        false
    }
}
pub use crate::surface::wrap;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn wrap_prefers_spaces_and_keeps_every_grapheme() {
        let text = "Includes 1 shared grant(s): OTHER clients lose access too.";
        let lines = wrap(text, 30);
        assert_eq!(lines.concat(), text, "nothing dropped");
        assert!(lines
            .iter()
            .all(|l| unicode_width::UnicodeWidthStr::width(l.as_str()) <= 30));
        assert_eq!(lines[0], "Includes 1 shared grant(s): ");
        assert_eq!(
            wrap("abcdefghij", 4),
            ["abcd", "efgh", "ij"],
            "long words still split"
        );
        assert_eq!(wrap("界界界", 4), ["界界", "界"]);
    }
    #[test]
    fn recovery_review_shows_local_use_warning_and_requires_exact_word() {
        let summary = serde_json::from_value(json!({"id":"00000000-0000-0000-0000-000000000100","label":"Synthetic recovery","category":"recovery-code","createdAt":"2026-01-01T00:00:00Z","updatedAt":"2026-01-01T00:00:00Z"})).unwrap();
        let mut review = Review {
            operation: Operation::UseRecoveryCode,
            summary,
            revision: "unused".into(),
            typed: String::new(),
        };
        assert!(review
            .lines(62)
            .join(" ")
            .contains("Submit it to the service yourself."));
        assert!(!review.fits(Rect::new(0, 0, 50, 12)));
        assert!(review.fits(Rect::new(0, 0, 100, 30)));
        for c in "use".chars() {
            review.key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE));
        }
        assert!(!review.key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)));
        review.typed.clear();
        for c in "USE".chars() {
            review.key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::SHIFT));
        }
        assert!(review.key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)));
    }
    #[test]
    fn full_label_and_warning_must_fit_before_confirmation() {
        let summary=serde_json::from_value(json!({"id":"00000000-0000-0000-0000-000000000100","label":"Synthetic".repeat(25),"category":"login","createdAt":"2026-01-01T00:00:00Z","updatedAt":"2026-01-01T00:00:00Z"})).unwrap();
        let mut review = Review {
            summary,
            revision: "unused".into(),
            operation: Operation::Trash(TrashOperation::Purge),
            typed: String::new(),
        };
        assert!(!review.fits(Rect::new(0, 0, 50, 12)));
        assert!(review.fits(Rect::new(0, 0, 100, 30)));
        assert!(!review.key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)));
        for c in "DELETE".chars() {
            review.key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::SHIFT));
        }
        assert!(review.key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)));
        assert!(!review.key(KeyEvent::new(KeyCode::Enter, KeyModifiers::ALT)));
        let wrapped = wrap("👩🏽‍💻 café", 3);
        assert_eq!(wrapped.concat(), "👩🏽‍💻 café");
        assert!(wrapped
            .iter()
            .all(|line| unicode_width::UnicodeWidthStr::width(line.as_str()) <= 3));
    }
}
