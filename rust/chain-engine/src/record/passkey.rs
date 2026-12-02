//! WebAuthn bytes for the existing ES256 platform authenticator.
//! The host verifies the user, holds the signing key and signs the assertion.
use super::{json::Json, Code, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use minicbor::Encoder;
use sha2::{Digest, Sha256};

fn field<'a>(row: &'a Json, key: &str) -> Result<&'a str> {
    row.get(key).ok_or(Code::InvalidInput)?.str()
}

fn bytes(row: &Json, name: &str, max: usize) -> Result<Vec<u8>> {
    let encoded = field(row, name)?;
    if encoded.len() > max.div_ceil(3) * 4 {
        return Err(Code::InvalidInput);
    }
    let decoded = STANDARD.decode(encoded).map_err(|_| Code::InvalidInput)?;
    if decoded.is_empty() || decoded.len() > max {
        return Err(Code::InvalidInput);
    }
    Ok(decoded)
}

fn auth_data(row: &Json, rp: &str, attested: bool) -> Result<Vec<u8>> {
    if !super::validate::valid_relying_party(rp) {
        return Err(Code::InvalidInput);
    }
    let mut data = Sha256::digest(rp.as_bytes()).to_vec();
    // UP, UV and BE. Only a host with backup evidence sets BS.
    let backup_state = match row.get("backedUp") {
        Some(Json::Bool(true)) => 0x10,
        None | Some(Json::Bool(false)) => 0,
        _ => return Err(Code::InvalidInput),
    };
    data.push(0x0d | backup_state | if attested { 0x40 } else { 0 });
    data.extend([0; 4]);
    Ok(data)
}

pub fn registration(row: &Json) -> Result<String> {
    let id = bytes(row, "id", 1023)?;
    let public = bytes(row, "publicKey", 65)?;
    if public.len() != 65 || public[0] != 4 {
        return Err(Code::InvalidInput);
    }
    let mut data = auth_data(row, field(row, "rp")?, true)?;
    data.extend([0; 16]); // AAGUID
    data.extend((id.len() as u16).to_be_bytes());
    data.extend(id);
    let mut cose = Encoder::new(data);
    cose.map(5)
        .and_then(|e| {
            e.u8(1)?
                .u8(2)?
                .u8(3)?
                .i8(-7)?
                .i8(-1)?
                .u8(1)?
                .i8(-2)?
                .bytes(&public[1..33])?
                .i8(-3)?
                .bytes(&public[33..])
        })
        .map_err(|_| Code::InvalidInput)?;
    let mut attestation = Encoder::new(Vec::new());
    attestation
        .map(3)
        .and_then(|e| {
            e.str("fmt")?
                .str("none")?
                .str("attStmt")?
                .map(0)?
                .str("authData")?
                .bytes(&cose.into_writer())
        })
        .map_err(|_| Code::InvalidInput)?;
    Ok(STANDARD.encode(attestation.into_writer()))
}

pub fn assertion(row: &Json) -> Result<String> {
    let rp = field(row, "rp")?;
    if rp != field(row, "requestedRP")? || bytes(row, "hash", 32)?.len() != 32 {
        return Err(Code::InvalidInput);
    }
    let id = bytes(row, "id", 1023)?;
    let canonical_id = STANDARD.encode(&id);
    let allowed = row.get("allowed").ok_or(Code::InvalidInput)?.array()?;
    if !allowed.is_empty()
        && !allowed
            .iter()
            .any(|v| v.str().is_ok_and(|v| v == canonical_id))
    {
        return Err(Code::InvalidInput);
    }
    Ok(STANDARD.encode(auth_data(row, rp, false)?))
}
