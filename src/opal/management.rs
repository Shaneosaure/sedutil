// SPDX-License-Identifier: GPL-3.0-or-later

use super::{
    END_LIST, END_NAME, LIST, LOCKING_SP, NAME, OUT_LEN, Result, STATUS_TRAILER, Session,
    Transport, Zeroizing, call, finish, frame, get_columns, legacy_challenge, method_body,
    parse_columns, session_call, start_authenticated_session,
};
use crate::ProvisionStep;
use std::time::Duration;

const ADMIN_SP: [u8; 8] = [0, 0, 2, 5, 0, 0, 0, 1];
const SID: [u8; 8] = [0, 0, 0, 9, 0, 0, 0, 6];
const C_PIN_MSID: [u8; 8] = [0, 0, 0, 0x0b, 0, 0, 0x84, 2];
const C_PIN_SID: [u8; 8] = [0, 0, 0, 0x0b, 0, 0, 0, 1];
const PIN: u8 = 3;
const LIFECYCLE: u8 = 6;
const MANUFACTURED_INACTIVE: u64 = 8;
const ACTIVATE: [u8; 8] = [0, 0, 0, 6, 0, 0, 2, 3];
const PSID: [u8; 8] = [0, 0, 0, 9, 0, 1, 0xff, 1];
const REVERT: [u8; 8] = [0, 0, 0, 6, 0, 0, 2, 2];

pub(crate) fn revert_psid(
    transport: &mut impl Transport,
    com_id: u16,
    host: u32,
    psid: Zeroizing<String>,
) -> Result<()> {
    if !(1..=64).contains(&psid.len()) || !psid.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err("enter the PSID printed on the disk, without spaces".into());
    }
    let session = start_authenticated_session(
        transport,
        com_id,
        host,
        true,
        ADMIN_SP,
        Some((PSID, psid.as_bytes())),
    )?;
    drop(psid);
    let mut args = Vec::new();
    call(&mut args, ADMIN_SP, REVERT);
    args.extend_from_slice(&[LIST, END_LIST]);
    args.extend_from_slice(&STATUS_TRAILER);
    let request = frame(com_id, session, &args);
    let result = (|| -> Result<()> {
        transport.send(com_id, &request)?;
        let response = super::receive_with_timeout(transport, com_id, Duration::from_secs(60))?;
        let body = method_body(
            super::packet_payload(&response, com_id, session)?,
            "Revert Admin SP",
        )?;
        if body.0 != [LIST, END_LIST] {
            return Err("unexpected Revert result list".into());
        }
        Ok(())
    })();
    // The TPer aborts an Admin SP session after reporting Revert status.
    result.map_err(|error| {
        format!("PSID Revert was sent but not confirmed: {error}. Inspect the disk before retrying")
            .into()
    })
}

pub(crate) fn provision(
    transport: &mut impl Transport,
    com_id: u16,
    host: u32,
    step: ProvisionStep,
    password: Zeroizing<String>,
    salt: &[u8; 20],
) -> Result<()> {
    let challenge = legacy_challenge(password, salt)?;
    let msid = match step {
        ProvisionStep::TakeOwnership => Some(read_msid(transport, com_id, host)?),
        ProvisionStep::ActivateLockingSp => None,
    };
    let current_pin = msid.as_deref().map_or(challenge.as_slice(), Vec::as_slice);
    let session = start_authenticated_session(
        transport,
        com_id,
        host,
        true,
        ADMIN_SP,
        Some((SID, current_pin)),
    )?;
    drop(msid);

    let lifecycle = get_columns(com_id, session, LOCKING_SP, LIFECYCLE, LIFECYCLE);
    let state = session_call(
        transport,
        com_id,
        session,
        &lifecycle,
        "GET Locking SP lifecycle",
        |payload| match parse_columns(payload, "GET Locking SP lifecycle", LIFECYCLE)? {
            [Some(MANUFACTURED_INACTIVE)] => Ok(()),
            _ => Err("Locking SP is not in Manufactured-Inactive state".into()),
        },
    )?;
    if let Err(error) = state {
        return finish(transport, com_id, session, Err(error));
    }

    let (stage, request) = match step {
        ProvisionStep::TakeOwnership => ("SET SID PIN", set_sid_pin(com_id, session, &challenge)),
        ProvisionStep::ActivateLockingSp => {
            let mut args = Vec::new();
            call(&mut args, LOCKING_SP, ACTIVATE);
            args.extend_from_slice(&[LIST, END_LIST]);
            args.extend_from_slice(&STATUS_TRAILER);
            ("Activate Locking SP", frame(com_id, session, &args))
        }
    };
    drop(challenge);
    let response = session_call(transport, com_id, session, &request, stage, |payload| {
        if method_body(payload, stage)?.0 != [LIST, END_LIST] {
            return Err(format!("{stage}: unexpected result list").into());
        }
        Ok(())
    });
    drop(request);
    let result = response
        .map_err(|error| format!("{error}. Outcome uncertain; inspect the disk before retrying"))?;
    finish(transport, com_id, session, result)
}

fn read_msid(transport: &mut impl Transport, com_id: u16, host: u32) -> Result<Zeroizing<Vec<u8>>> {
    let session = start_authenticated_session(transport, com_id, host, true, ADMIN_SP, None)?;
    let request = get_columns(com_id, session, C_PIN_MSID, PIN, PIN);
    let value = session_call(
        transport,
        com_id,
        session,
        &request,
        "GET MSID PIN",
        parse_msid,
    )?;
    finish(transport, com_id, session, value)
}

fn parse_msid(payload: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let mut tokens = method_body(payload, "GET MSID PIN")?;
    tokens.expect(LIST)?;
    tokens.expect(LIST)?;
    tokens.expect(NAME)?;
    if tokens.uint()? != u64::from(PIN) {
        return Err("unexpected MSID PIN column".into());
    }
    let (bytes, pin) = tokens.atom()?;
    if !bytes || !(1..=64).contains(&pin.len()) {
        return Err("invalid MSID PIN".into());
    }
    tokens.expect(END_NAME)?;
    tokens.expect(END_LIST)?;
    tokens.expect(END_LIST)?;
    if !tokens.0.is_empty() {
        return Err("unexpected tokens after MSID PIN".into());
    }
    Ok(Zeroizing::new(pin.to_vec()))
}

fn set_sid_pin(com_id: u16, session: Session, challenge: &[u8; 32]) -> Zeroizing<[u8; OUT_LEN]> {
    let mut args = Zeroizing::new(Vec::with_capacity(80));
    call(&mut args, C_PIN_SID, super::SET);
    args.extend_from_slice(&[LIST, NAME, 1, LIST, NAME, PIN, 0xd0, 32]);
    args.extend_from_slice(challenge);
    args.extend_from_slice(&[END_NAME, END_LIST, END_NAME, END_LIST]);
    args.extend_from_slice(&STATUS_TRAILER);
    frame(com_id, session, &args)
}
