use std::{io, path::PathBuf};

fn cancelled() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "File selection cancelled")
}

#[cfg(unix)]
fn selected_path(output: std::process::Output) -> io::Result<PathBuf> {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
    if !output.status.success() {
        return Err(cancelled());
    }
    // Remove only the dialog's single output delimiter. A Unix path may contain newlines.
    let bytes = output.stdout.strip_suffix(b"\n").unwrap_or(&output.stdout);
    let path = PathBuf::from(OsStr::from_bytes(bytes));
    if !path.is_absolute() || path.to_str().is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Choose an absolute path with a Unicode filename",
        ));
    }
    Ok(path)
}

#[cfg(target_os = "macos")]
pub(super) fn save_as(filename: &str) -> io::Result<PathBuf> {
    selected_path(std::process::Command::new("/usr/bin/osascript")
        .args(["-e", "on run argv", "-e", r#"return POSIX path of (choose file name with prompt "Create Chain vault" default name (item 1 of argv))"#, "-e", "end run", "--", filename])
        .output()?)
}

#[cfg(target_os = "macos")]
pub(super) fn choose(create: bool) -> io::Result<PathBuf> {
    let script = if create {
        r#"POSIX path of (choose file name with prompt "Create Chain vault" default name "Personal.kdbx")"#
    } else {
        r#"POSIX path of (choose file with prompt "Open Chain vault")"#
    };
    selected_path(
        std::process::Command::new("/usr/bin/osascript")
            .args(["-e", script])
            .output()?,
    )
}

#[cfg(all(unix, not(target_os = "macos")))]
pub(super) fn choose(create: bool) -> io::Result<PathBuf> {
    use std::process::Command;
    let title = if create {
        "Create Chain vault"
    } else {
        "Open Chain vault"
    };
    let mut zenity = Command::new("/usr/bin/zenity");
    zenity.args([
        "--file-selection",
        "--title",
        title,
        "--file-filter=KeePass vaults | *.kdbx",
    ]);
    if create {
        zenity.args(["--save", "--filename=Personal.kdbx"]);
    }
    let mut kde = Command::new("/usr/bin/kdialog");
    kde.args(["--title", title]);
    if create {
        kde.args(["--getsavefilename", "Personal.kdbx", "*.kdbx"]);
    } else {
        kde.args(["--getopenfilename", ".", "*.kdbx"]);
    }
    let kde_desktop = std::env::var("XDG_CURRENT_DESKTOP")
        .unwrap_or_default()
        .split(':')
        .any(|desktop| desktop.eq_ignore_ascii_case("KDE"));
    let dialogs = if kde_desktop {
        [kde, zenity]
    } else {
        [zenity, kde]
    };
    if std::env::var_os("WAYLAND_DISPLAY").is_some() || std::env::var_os("DISPLAY").is_some() {
        for mut dialog in dialogs {
            match dialog.output() {
                Ok(output) => return selected_path(output),
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "No desktop file picker available. Enter a file path.",
    ))
}

#[cfg(windows)]
pub(super) fn choose(create: bool) -> io::Result<PathBuf> {
    use std::{ffi::OsString, os::windows::ffi::OsStringExt};
    use windows_sys::Win32::UI::Controls::Dialogs::*;
    let filter: Vec<_> = "KeePass vault (*.kdbx)\0*.kdbx\0\0"
        .encode_utf16()
        .collect();
    let extension: Vec<_> = "kdbx\0".encode_utf16().collect();
    let mut filename = vec![0u16; 32768];
    if create {
        for (dest, source) in filename.iter_mut().zip("Personal.kdbx".encode_utf16()) {
            *dest = source;
        }
    }
    let mut dialog = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        lpstrFilter: filter.as_ptr(),
        nFilterIndex: 1,
        lpstrDefExt: extension.as_ptr(),
        lpstrFile: filename.as_mut_ptr(),
        nMaxFile: filename.len() as u32,
        Flags: OFN_EXPLORER
            | OFN_NOCHANGEDIR
            | OFN_DONTADDTORECENT
            | OFN_PATHMUSTEXIST
            | OFN_NOTESTFILECREATE
            | if create { 0 } else { OFN_FILEMUSTEXIST },
        ..Default::default()
    };
    // SAFETY: The synchronous dialog owns no pointers after returning. The UTF-16
    // strings are terminated and nMaxFile describes the writable buffer in WCHARs.
    let accepted = unsafe {
        if create {
            GetSaveFileNameW(&mut dialog)
        } else {
            GetOpenFileNameW(&mut dialog)
        }
    };
    if accepted == 0 {
        // SAFETY: no arguments. Zero distinguishes user cancellation from a dialog error.
        let code = unsafe { CommDlgExtendedError() };
        return Err(if code == 0 {
            cancelled()
        } else {
            io::Error::other(format!(
                "Windows file picker failed ({code:#x}). Enter a file path."
            ))
        });
    }
    let end = filename
        .iter()
        .position(|c| *c == 0)
        .ok_or_else(|| io::Error::other("Incomplete file selection"))?;
    Ok(PathBuf::from(OsString::from_wide(&filename[..end])))
}
