# Mac USB transport

Chain uses the MIT license for [challenge_response 0.5.46](https://crates.io/crates/challenge_response/0.5.46). The registry archive has SHA-256 `951c671a3cd201dd2ce911801b82631a9524fd6485ba5c10b08279e72c23a741`. This copy includes the upstream license, README, original manifest and Rust sources except `src/usb/rusb.rs`.

The upstream `nusb` backend calls `busnum()`, which is Linux-only. Chain pins `nusb` 0.2.9 and uses `DeviceInfo::id()` to reopen the same device. On macOS this is the IOKit registry entry ID. Control transfers leave the system's HID and smart-card interfaces attached. Chain rejects incomplete HID reports, bounds the response buffer and limits each wait for the device to 30 seconds. The upstream slot commands and challenge format are unchanged.

Only the Mac app enables this dependency. Run `python3 Tests/terminal-dependencies.test.py` from the workspace root to check the target graphs. Test both slots with a spare configured key and a disposable KeePass file before relying on hardware unlock.
