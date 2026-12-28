pub fn password() -> String {
    uuid::Uuid::new_v4().to_string()
}
