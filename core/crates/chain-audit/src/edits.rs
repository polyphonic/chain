//! Only known edit actions can be written as receipt metadata.
macro_rules! actions {
    ($($variant:ident => ($name:literal, $operation:literal)),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
        pub enum Edit { $($variant),+ }
        impl Edit {
            pub fn parse(name: &str) -> Option<Self> {
                match name { $($name => Some(Self::$variant),)+ _ => None }
            }
            pub fn name(self) -> &'static str {
                match self { $(Self::$variant => $name,)+ }
            }
            pub fn operation(self) -> &'static str {
                match self { $(Self::$variant => $operation,)+ }
            }
        }
    }
}
actions! {
    Create => ("record.create", "create"),
    Edit => ("record.edit", "update"),
    Password => ("record.password.edit", "update"),
    Username => ("record.username.edit", "update"),
    Tags => ("record.tags", "update"),
    Move => ("record.move", "update"),
    Delete => ("record.delete", "update"),
    CreateGroup => ("group.create", "create"),
    RenameGroup => ("group.rename", "update"),
    DeleteGroup => ("group.delete", "delete"),
    Factors => ("database.factors", "update"),
    Import => ("database.import", "credentialImport"),
    Transfer => ("credentialImport", "credentialImport"),
    Favorite => ("favorite", "update"),
    SetFavorite => ("favorite.set", "update"),
    AddFavorite => ("favorite.add", "update"),
    RemoveFavorite => ("favorite.remove", "update"),
    Trash => ("trash.move", "update"),
    Archive => ("archive.move", "update"),
    Unarchive => ("archive.restore", "update"),
    Restore => ("trash.restore", "update"),
    Purge => ("trash.purge", "delete"),
    Expire => ("trash.expire", "delete"),
    Attach => ("attachment.add", "update"),
    RemoveAttachment => ("attachment.remove", "update"),
    Consume => ("recovery.consume", "update"),
    LinkCode => ("otp.link", "update"),
}
