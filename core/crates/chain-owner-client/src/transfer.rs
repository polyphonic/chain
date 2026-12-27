//! Human-authenticated transfers over the native owner pipe. Both ends agree on
//! the current record image and the destination UUID. No secrets go in argv.
use super::*;
use chain_engine::{
    policy::Category,
    record::{Interchange, Item},
};

pub struct PasswordTransfer {
    pipe: Pipe,
    cancel: AtomicBool,
}
impl PasswordTransfer {
    pub fn unlock(config: &Config) -> Result<Self, Failure> {
        config.validate()?;
        if config.create.is_some() {
            return Err(Failure::InvalidInput);
        }
        let mut conn = Self {
            pipe: Pipe::start(config, Arc::new(Mutex::new(None)), false)?,
            cancel: AtomicBool::new(false),
        };
        let caps = conn.request("initialize", json!({}))?;
        let methods = caps
            .get("methods")
            .and_then(Value::as_array)
            .ok_or(Failure::Protocol)?;
        if caps.get("protocolVersion") != Some(&json!(1))
            || caps.get("ownerSession") != Some(&json!(true))
            || [
                "session.unlock",
                "vault.status",
                "record.list",
                "record.get",
                "record.create",
            ]
            .iter()
            .any(|m| !methods.contains(&json!(m)))
        {
            return Err(Failure::Protocol);
        }
        status(&conn.request("session.unlock", json!({}))?)?;
        let vault = conn.request("vault.status", json!({}))?;
        if vault.get("initialized") != Some(&json!(true))
            || !vault
                .pointer("/descriptor/id")
                .and_then(Value::as_str)
                .is_some_and(|id| id.eq_ignore_ascii_case(&config.vault))
        {
            return Err(Failure::NotInitialized);
        }
        Ok(conn)
    }
    fn request(&mut self, method: &str, params: Value) -> Result<Value, Failure> {
        self.pipe.request(method, params, &self.cancel)
    }
    pub fn passwords(&mut self) -> Result<Vec<(String, String)>, Failure> {
        let rows = wire::summaries(self.request("record.list", json!({}))?)?;
        Ok(rows
            .into_iter()
            .filter(eligible)
            .map(|s| (s.id, s.label))
            .collect())
    }
    pub fn export(&mut self, id: &str) -> Result<(String, Interchange), Failure> {
        let allowed = wire::summaries(self.request("record.list", json!({}))?)?
            .into_iter()
            .find(|s| s.id.eq_ignore_ascii_case(id) && eligible(s))
            .ok_or(Failure::InvalidInput)?;
        let response = self.request("record.get", json!({"id":id}))?;
        let env = Envelope::parse(response.clone(), &allowed)?;
        if !eligible(&env.item.summary) {
            return Err(Failure::InvalidInput);
        }
        Ok((env.revision, portable(&response)?))
    }
    pub fn insert(&mut self, id: &str, record: &Interchange) -> Result<(), Failure> {
        let payload = wire::json(record.encode().as_bytes(), 1024 * 1024)?;
        let saved = self.request(
            "record.create",
            json!({"id":id,"record":payload,"allowDuplicate":false}),
        )?;
        if !saved
            .pointer("/item/summary/id")
            .and_then(Value::as_str)
            .is_some_and(|v| v.eq_ignore_ascii_case(id))
            || portable(&saved)? != *record
        {
            return Err(Failure::Protocol);
        }
        Ok(())
    }
}
fn eligible(s: &Summary) -> bool {
    s.category == Category::Password
        && s.storage_policy.as_deref() != Some("localOnly")
        && s.id != chain_engine::record::FOLDER_CATALOG_ID
}
fn portable(response: &Value) -> Result<Interchange, Failure> {
    let raw = response.get("item").ok_or(Failure::Protocol)?;
    let bytes = serde_json::to_vec(raw).map_err(|_| Failure::Protocol)?;
    let item = Item::decode(&bytes).map_err(|_| Failure::Protocol)?;
    Interchange::portable_password(&item).map_err(|_| Failure::InvalidInput)
}
