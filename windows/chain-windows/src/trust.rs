//! Check a machine installation through handles, independently of PATH and
//! the user-owned ACL policy for catalog and vault state.
use super::*;
use std::fs::File;
use windows_sys::Win32::{
    Foundation::{GENERIC_EXECUTE, GENERIC_READ, INVALID_HANDLE_VALUE},
    Security::{
        Authorization::ConvertStringSidToSidA,
        Cryptography::{szOID_ORGANIZATION_NAME, CertGetNameStringW, CERT_NAME_ATTR_TYPE},
        WinTrust::*,
    },
    Storage::FileSystem::{FILE_GENERIC_EXECUTE, FILE_GENERIC_READ},
};

struct Local(*mut core::ffi::c_void);
impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: both security APIs return LocalAlloc allocations.
        unsafe {
            LocalFree(self.0);
        }
    }
}

/// Only administrators, SYSTEM or the Windows Modules Installer may
/// control these paths. Refuse unknown ACE types even on a signed file.
pub fn machine_installation(file: &File) -> io::Result<()> {
    // SAFETY: the descriptor owns the ACL and SIDs for the duration of
    // this check. Validate each ACE before accessing its SID.
    unsafe {
        let (mut owner, mut acl, mut descriptor) =
            (ptr::null_mut(), ptr::null_mut(), ptr::null_mut());
        if GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            &mut acl,
            ptr::null_mut(),
            &mut descriptor,
        ) != 0
        {
            return Err(denied());
        }
        let _descriptor = Local(descriptor);
        if acl.is_null() || owner.is_null() || IsValidSid(owner) == 0 || IsValidAcl(acl) == 0 {
            return Err(denied());
        }
        let mut service = ptr::null_mut();
        if ConvertStringSidToSidA(
            c"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
                .as_ptr()
                .cast(),
            &mut service,
        ) == 0
        {
            return Err(denied());
        }
        let _service = Local(service);
        let trusted = |sid| {
            IsWellKnownSid(sid, WinLocalSystemSid) != 0
                || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
                || EqualSid(sid, service) != 0
        };
        if !trusted(owner) {
            return Err(denied());
        }
        for i in 0..u32::from((*acl).AceCount) {
            let mut raw = ptr::null_mut();
            if GetAce(acl, i, &mut raw) == 0 {
                return Err(denied());
            }
            let header = &*raw.cast::<ACE_HEADER>();
            if header.AceType == ACCESS_DENIED_ACE_TYPE as u8
                || u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0
            {
                continue;
            }
            if header.AceType != ACCESS_ALLOWED_ACE_TYPE as u8
                || usize::from(header.AceSize) < size_of::<ACCESS_ALLOWED_ACE>()
            {
                return Err(denied());
            }
            let ace = raw.cast::<ACCESS_ALLOWED_ACE>();
            let sid = ptr::addr_of_mut!((*ace).SidStart).cast();
            let read = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE | GENERIC_READ | GENERIC_EXECUTE;
            if IsValidSid(sid) == 0 || !trusted(sid) && (*ace).Mask & !read != 0 {
                return Err(denied());
            }
        }
    }
    Ok(())
}

/// Verify Authenticode offline and match the organization on the verified
/// leaf. The caller separately checks the fixed path and its ACL.
pub fn signed_program(file: &File, path: &Path, publisher: &str) -> io::Result<()> {
    let mut name: Vec<_> = path.as_os_str().encode_wide().collect();
    if name.contains(&0) {
        return Err(denied());
    }
    name.push(0);
    let mut subject = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: name.as_ptr(),
        hFile: file.as_raw_handle(),
        ..Default::default()
    };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 {
            pFile: &mut subject,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: the file, path and provider structures stay live through
    // CLOSE. Never use the signer of a separate, unverified certificate.
    let valid = unsafe {
        let ok = WinVerifyTrust(
            INVALID_HANDLE_VALUE,
            &mut action,
            ptr::addr_of_mut!(data).cast(),
        ) == 0;
        let matches = ok
            && !data.hWVTStateData.is_null()
            && (|| {
                let provider = WTHelperProvDataFromStateData(data.hWVTStateData);
                if provider.is_null() {
                    return false;
                }
                let signer = WTHelperGetProvSignerFromChain(provider, 0, 0, 0);
                if signer.is_null() {
                    return false;
                }
                let cert = WTHelperGetProvCertFromChain(signer, 0);
                if cert.is_null() || (*cert).pCert.is_null() {
                    return false;
                }
                let mut org = [0u16; 256];
                let len = CertGetNameStringW(
                    (*cert).pCert,
                    CERT_NAME_ATTR_TYPE,
                    0,
                    szOID_ORGANIZATION_NAME.cast(),
                    org.as_mut_ptr(),
                    org.len() as u32,
                ) as usize;
                len > 1
                    && len < org.len()
                    && publisher.encode_utf16().eq(org[..len - 1].iter().copied())
            })();
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(
            INVALID_HANDLE_VALUE,
            &mut action,
            ptr::addr_of_mut!(data).cast(),
        );
        matches
    };
    if !valid {
        return Err(denied());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_user_installation_and_wrong_or_missing_publisher() {
        let test = std::env::current_exe().unwrap();
        let file = File::open(&test).unwrap();
        assert!(machine_installation(&file).is_err());
        assert!(signed_program(&file, &test, "g10 Code GmbH").is_err());
        let system = Path::new(r"C:\Windows\System32\cmd.exe");
        let file = File::open(system).unwrap();
        assert!(signed_program(&file, system, "g10 Code GmbH").is_err());
    }
}
