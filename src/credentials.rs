// SPDX-License-Identifier: GPL-3.0-or-later

use hmac::Hmac;
use pbkdf2::pbkdf2;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

#[derive(Clone, Copy)]
pub(super) enum SaltSpec<'a> {
    DeviceSerialV1 { vendor: &'a str, serial: &'a str },
    LegacyScsiSalt(&'a [u8; 20]),
}

pub(super) fn derive(
    salt: SaltSpec<'_>,
    password: Zeroizing<String>,
) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    if password.is_empty() || password.len() > 256 || password.as_bytes().contains(&0) {
        return Err("Opal password must contain 1–256 UTF-8 bytes without NUL");
    }
    let mut challenge = Zeroizing::new([0; 32]);
    match salt {
        SaltSpec::DeviceSerialV1 { vendor, serial } => {
            let salt = device_salt(vendor, serial)?;
            pbkdf2::<Hmac<Sha256>>(password.as_bytes(), &salt, 600_000, &mut *challenge)
        }
        SaltSpec::LegacyScsiSalt(legacy_salt) => {
            pbkdf2::<Hmac<Sha1>>(password.as_bytes(), legacy_salt, 75_000, &mut *challenge)
        }
    }
    .map_err(|_| "unable to initialize the Opal password derivation")?;
    Ok(challenge)
}

fn device_salt(vendor: &str, serial: &str) -> Result<[u8; 32], &'static str> {
    if serial.is_empty() {
        return Err("device-serial-v1 requires a verified disk serial number");
    }
    // Length-prefix the vendor field so different vendor/serial splits cannot
    // have the same encoded input. Do not include an OS disk number or path.
    let mut salt = Sha256::new();
    salt.update((vendor.len() as u64).to_be_bytes());
    salt.update(vendor.as_bytes());
    salt.update(serial.as_bytes());
    Ok(salt.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn salt_depends_on_both_parts_of_the_device_identity() {
        let salt = device_salt("Example", "SERIAL1").unwrap();
        assert_eq!(salt, device_salt("Example", "SERIAL1").unwrap());
        assert_ne!(salt, device_salt("Example", "SERIAL2").unwrap());
        assert_ne!(salt, device_salt("ExampleS", "ERIAL1").unwrap());
        assert!(device_salt("Example", "").is_err());
    }

    #[test]
    fn device_serial_v1_matches_the_reference_derivation() {
        // Generated independently with hashlib.pbkdf2_hmac and hashlib.sha256.
        let salt = SaltSpec::DeviceSerialV1 {
            vendor: "Example",
            serial: "SERIAL1",
        };
        let challenge = derive(salt, Zeroizing::new("password".into())).unwrap();
        let hex: String = challenge.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(
            hex,
            "ec14f0b30efd7414f72255203b5b25b442569ae7652e011aadfb3f2d8e353a2a"
        );
    }

    #[test]
    fn both_profiles_reject_invalid_passwords_before_derivation() {
        let inquiry =
            crate::inquiry::Inquiry::parse(include_bytes!("../tests/fixtures/inquiry.bin"))
                .unwrap();
        let historical = inquiry.legacy_scsi_salt();
        for salt in [
            SaltSpec::DeviceSerialV1 {
                vendor: "Example",
                serial: "LAB-1",
            },
            SaltSpec::LegacyScsiSalt(&historical),
        ] {
            for invalid in [String::new(), "x".repeat(257), "a\0b".into()] {
                assert!(derive(salt, Zeroizing::new(invalid)).is_err());
            }
        }
    }
}
