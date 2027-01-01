//! Validate the Windows ACL of device-local policy and catalog storage. Portable
//! vault files may live on shared providers and use their own access policy.
#![cfg(windows)]
mod trust;
pub use trust::{machine_installation, signed_program};
use std::{
    io,
    os::windows::{
        ffi::OsStrExt,
        fs::MetadataExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    ptr,
};
use windows_sys::Win32::{
    Foundation::{LocalFree, HANDLE},
    Security::{
        Authorization::{GetNamedSecurityInfoW, GetSecurityInfo, SE_FILE_OBJECT},
        *,
    },
    Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_TRAVERSE, SYNCHRONIZE,
    },
    System::{
        SystemServices::{ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE},
        Threading::{
            GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
        },
    },
};
fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Device-local storage must be private and owned by this Windows account",
    )
}
fn token_user(process: HANDLE) -> io::Result<Vec<usize>> {
    let mut token = ptr::null_mut();
    // SAFETY: the OS initializes token on success. TOKEN_USER contains a SID pointer into the buffer.
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
        return Err(denied());
    }
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut length = 0;
    unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            ptr::null_mut(),
            0,
            &mut length,
        )
    };
    if length == 0 || length > 65536 {
        return Err(denied());
    }
    let mut buf = vec![0usize; (length as usize).div_ceil(size_of::<usize>())];
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buf.as_mut_ptr().cast(),
            length,
            &mut length,
        )
    } == 0
    {
        return Err(denied());
    }
    Ok(buf)
}
pub fn same_user_pid(pid: u32) -> io::Result<()> {
    // SAFETY: owned handles and aligned TOKEN_USER backing buffers remain live through EqualSid.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return Err(denied());
        }
        let handle = OwnedHandle::from_raw_handle(handle);
        let other = token_user(handle.as_raw_handle())?;
        let ours = token_user(GetCurrentProcess())?;
        if EqualSid(
            (*other.as_ptr().cast::<TOKEN_USER>()).User.Sid,
            (*ours.as_ptr().cast::<TOKEN_USER>()).User.Sid,
        ) == 0
        {
            return Err(denied());
        }
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Policy {
    Private,
    ProfileRoot,
}

pub fn private(path: &Path) -> io::Result<()> {
    check_path(path, Policy::Private)
}

/// Only for traversing the selected profile root to reach known private
/// subdirectories. Never use this to enumerate, read or write the root itself.
pub fn profile_root(path: &Path) -> io::Result<()> {
    check_path(path, Policy::ProfileRoot)
}

fn check_path(path: &Path, policy: Policy) -> io::Result<()> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || policy == Policy::ProfileRoot && !meta.is_dir()
    {
        return Err(denied());
    }
    let mut name: Vec<u16> = path.as_os_str().encode_wide().collect();
    if name.contains(&0) {
        return Err(denied());
    }
    name.push(0);
    check_access(Target::Path(&name), policy)
}

/// Validate the file used for I/O even if a parent directory was renamed.
pub fn private_file(file: &std::fs::File) -> io::Result<()> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: file owns this handle and info is a writable output structure.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0
        || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || info.nNumberOfLinks != 1
    {
        return Err(denied());
    }
    check_access(Target::File(file), Policy::Private)
}

enum Target<'a> {
    Path(&'a [u16]),
    File(&'a std::fs::File),
}

fn check_access(target: Target<'_>, policy: Policy) -> io::Result<()> {
    // SAFETY: the terminated path or open handle outlives the call. Both
    // routines return a LocalAlloc descriptor owning the owner and ACL pointers.
    unsafe {
        let (mut owner, mut acl, mut descriptor) =
            (ptr::null_mut(), ptr::null_mut(), ptr::null_mut());
        let flags = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        let error = match target {
            Target::Path(name) => GetNamedSecurityInfoW(
                name.as_ptr(), SE_FILE_OBJECT, flags, &mut owner, ptr::null_mut(),
                &mut acl, ptr::null_mut(), &mut descriptor,
            ),
            Target::File(file) => GetSecurityInfo(
                file.as_raw_handle(), SE_FILE_OBJECT, flags, &mut owner, ptr::null_mut(),
                &mut acl, ptr::null_mut(), &mut descriptor,
            ),
        };
        if error != 0 {
            return Err(io::Error::from_raw_os_error(error as i32));
        }
        struct Descriptor(*mut core::ffi::c_void);
        impl Drop for Descriptor {
            fn drop(&mut self) {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
        let _guard = Descriptor(descriptor);
        let token = token_user(GetCurrentProcess())?;
        let user = (*token.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        let profile = policy == Policy::ProfileRoot;
        if acl.is_null()
            || owner.is_null()
            || (EqualSid(user, owner) == 0
                && !(profile
                    && (IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0
                        || IsWellKnownSid(owner, WinLocalSystemSid) != 0)))
            || IsValidAcl(acl) == 0
        {
            return Err(denied());
        }
        for index in 0..u32::from((*acl).AceCount) {
            let mut ace = ptr::null_mut();
            if GetAce(acl, index, &mut ace) == 0 {
                return Err(denied());
            }
            let header = &*ace.cast::<ACE_HEADER>();
            if header.AceType == ACCESS_DENIED_ACE_TYPE as u8 {
                continue;
            }
            if header.AceType != ACCESS_ALLOWED_ACE_TYPE as u8
                || usize::from(header.AceSize) < size_of::<ACCESS_ALLOWED_ACE>()
            {
                return Err(denied());
            }
            let sid = ptr::addr_of_mut!((*ace.cast::<ACCESS_ALLOWED_ACE>()).SidStart).cast();
            if IsValidSid(sid) == 0 {
                return Err(denied());
            }
            // Windows can grant traversal of the profile to other principals.
            // Neither directory listing nor any write access is implied.
            if profile
                && (*ace.cast::<ACCESS_ALLOWED_ACE>()).Mask & !(FILE_TRAVERSE | SYNCHRONIZE) == 0
            {
                continue;
            }
            if EqualSid(user, sid) == 0
                && ![
                    WinLocalSystemSid,
                    WinBuiltinAdministratorsSid,
                    WinCreatorOwnerSid,
                    WinCreatorOwnerRightsSid,
                ]
                .iter()
                .any(|&kind| IsWellKnownSid(sid, kind) != 0)
            {
                return Err(denied());
            }
        }
    }
    Ok(())
}
