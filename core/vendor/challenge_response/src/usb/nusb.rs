use std::time::Duration;

use nusb::{Device as NUSBDevice, Interface, MaybeFuture};

use crate::error::ChallengeResponseError;
use crate::usb::{Backend, Device, HID_GET_REPORT, HID_SET_REPORT, PRODUCT_ID, REPORT_TYPE_FEATURE, VENDOR_ID};

pub struct NUSBBackend {}

fn copy_report(buf: &mut [u8], report: &[u8]) -> Result<usize, ChallengeResponseError> {
    if report.len() != 8 || buf.len() != 8 {
        return Err(ChallengeResponseError::CanNotReadFromDevice);
    }
    buf.copy_from_slice(report);
    Ok(report.len())
}

#[test]
fn only_complete_hid_reports_are_accepted() {
    let mut buf = [0; 8];
    for n in [0, 1, 7, 9] {
        assert!(copy_report(&mut buf, &vec![1; n]).is_err());
        assert_eq!(buf, [0; 8]);
    }
    assert_eq!(copy_report(&mut buf, &[1; 8]).unwrap(), 8);
    assert_eq!(buf, [1; 8]);
}

impl Backend<NUSBDevice, Interface> for NUSBBackend {
    fn new() -> Result<Self, ChallengeResponseError> {
        Ok(Self {})
    }

    fn open_device(
        &mut self,
        id: nusb::DeviceId,
    ) -> Result<(NUSBDevice, Vec<Interface>), ChallengeResponseError> {
        let nusb_devices = match nusb::list_devices().wait() {
            Ok(d) => d,
            Err(e) => return Err(e.into()),
        };
        for device_info in nusb_devices {
            // macOS identifies a connected device by its IOKit registry entry.
            if device_info.id() != id {
                continue;
            }

            let device = match device_info.open().wait() {
                Ok(d) => d,
                Err(_) => {
                    return Err(ChallengeResponseError::OpenDeviceError);
                }
            };

            // Use device control transfers on macOS. Leave HID, FIDO and
            // smart-card interfaces with their system drivers.
            return Ok((device, Vec::new()));
        }

        Err(ChallengeResponseError::DeviceNotFound)
    }

    fn close_device(
        &self,
        mut _handle: NUSBDevice,
        _interfaces: Vec<Interface>,
    ) -> Result<(), ChallengeResponseError> {
        Ok(())
    }

    fn read(&self, handle: &mut NUSBDevice, buf: &mut [u8]) -> Result<usize, ChallengeResponseError> {
        let control_type = nusb::transfer::ControlType::Class;
        let control_in = nusb::transfer::ControlIn {
            control_type,
            recipient: nusb::transfer::Recipient::Interface,
            request: HID_GET_REPORT,
            value: REPORT_TYPE_FEATURE << 8,
            index: 0,
            length: 8,
        };

        match handle.control_in(control_in, Duration::new(2, 0)).wait() {
            Ok(r) => copy_report(buf, &r),
            Err(_) => Err(ChallengeResponseError::CanNotReadFromDevice),
        }
    }

    fn raw_write(&self, handle: &mut NUSBDevice, packet: &[u8]) -> Result<(), ChallengeResponseError> {
        let control_type = nusb::transfer::ControlType::Class;
        let control_out = nusb::transfer::ControlOut {
            control_type,
            recipient: nusb::transfer::Recipient::Interface,
            request: HID_SET_REPORT,
            value: REPORT_TYPE_FEATURE << 8,
            index: 0,
            data: packet,
        };

        match handle.control_out(control_out, Duration::new(2, 0)).wait() {
            Ok(_) => Ok(()),
            Err(_) => Err(ChallengeResponseError::CanNotWriteToDevice),
        }
    }

    fn find_device(&mut self) -> Result<Device, ChallengeResponseError> {
        match self.find_all_devices() {
            Ok(devices) => {
                if !devices.is_empty() {
                    Ok(devices[0].clone())
                } else {
                    Err(ChallengeResponseError::DeviceNotFound)
                }
            }
            Err(e) => Err(e),
        }
    }

    fn find_device_from_serial(&mut self, serial: u32) -> Result<Device, ChallengeResponseError> {
        let nusb_devices = nusb::list_devices().wait()?;
        for device_info in nusb_devices {
            let product_id = device_info.product_id();
            let vendor_id = device_info.vendor_id();

            if !VENDOR_ID.contains(&vendor_id) || !PRODUCT_ID.contains(&product_id) {
                continue;
            }

            let device_serial =
                match self.read_serial_from_device(device_info.id()) {
                    Ok(s) => s,
                    Err(_) => continue,
                };

            if device_serial == serial {
                return Ok(Device {
                    name: match device_info.manufacturer_string() {
                        Some(name) => Some(name.to_string()),
                        None => Some("unknown".to_string()),
                    },
                    serial: Some(serial),
                    product_id,
                    vendor_id,
                    id: device_info.id(),
                });
            }
        }
        Err(ChallengeResponseError::DeviceNotFound)
    }

    fn find_all_devices(&mut self) -> Result<Vec<Device>, ChallengeResponseError> {
        let mut devices: Vec<Device> = Vec::new();
        let nusb_devices = nusb::list_devices().wait()?;
        for device_info in nusb_devices {
            let product_id = device_info.product_id();
            let vendor_id = device_info.vendor_id();

            if !VENDOR_ID.contains(&vendor_id) || !PRODUCT_ID.contains(&product_id) {
                continue;
            }

            let device_serial = self
                .read_serial_from_device(device_info.id())
                .ok();

            devices.push(Device {
                name: match device_info.manufacturer_string() {
                    Some(name) => Some(name.to_string()),
                    None => Some("unknown".to_string()),
                },
                serial: device_serial,
                product_id,
                vendor_id,
                id: device_info.id(),
            });
        }
        Ok(devices)
    }
}
