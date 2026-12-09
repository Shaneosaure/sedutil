// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]

use std::{
    error::Error,
    thread,
    time::{Duration, Instant},
};

use hmac::Hmac;
use pbkdf2::pbkdf2;
use serde::Serialize;
use sha1::Sha1;
use zeroize::Zeroizing;

use crate::Lr0Operation;

mod management;
pub(super) use management::{provision, revert_psid};

pub(super) type Result<T> = std::result::Result<T, Box<dyn Error>>;

const SM: [u8; 8] = [0, 0, 0, 0, 0, 0, 0, 0xff];
const START_SESSION: [u8; 8] = [0, 0, 0, 0, 0, 0, 0xff, 2];
const SYNC_SESSION: [u8; 8] = [0, 0, 0, 0, 0, 0, 0xff, 3];
const LOCKING_SP: [u8; 8] = [0, 0, 2, 5, 0, 0, 0, 2];
const ADMIN1: [u8; 8] = [0, 0, 0, 9, 0, 1, 0, 1];
const LR0: [u8; 8] = [0, 0, 8, 2, 0, 0, 0, 1];
const LOCKING_INFO: [u8; 8] = [0, 0, 8, 1, 0, 0, 0, 1];
const MAX_RANGES_COLUMN: u8 = 4;
const MAX_RANGES_PER_SCAN: u16 = 255;
const GET: [u8; 8] = [0, 0, 0, 6, 0, 0, 0, 0x16];
const SET: [u8; 8] = [0, 0, 0, 6, 0, 0, 0, 0x17];

const LIST: u8 = 0xf0;
const END_LIST: u8 = 0xf1;
const NAME: u8 = 0xf2;
const END_NAME: u8 = 0xf3;
const CALL: u8 = 0xf8;
const END_DATA: u8 = 0xf9;
const END_SESSION: u8 = 0xfa;
const STATUS_TRAILER: [u8; 6] = [END_DATA, LIST, 0, 0, 0, END_LIST];

const COM_HEADER: usize = 20;
const PACKET_HEADER: usize = 24;
const SUB_HEADER: usize = 12;
const HEADER: usize = COM_HEADER + PACKET_HEADER + SUB_HEADER;
pub(super) const OUT_LEN: usize = 512;
pub(super) const IN_LEN: usize = 2048;

pub(super) trait Transport {
    fn send(&mut self, com_id: u16, data: &[u8; OUT_LEN]) -> Result<()>;
    fn receive(&mut self, com_id: u16) -> Result<Vec<u8>>;
    fn prepare_lock(&self) -> Result<()>;
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Session {
    host: u32,
    tper: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct LockingRange {
    pub range_start: u64,
    pub range_length: u64,
    pub read_lock_enabled: bool,
    pub write_lock_enabled: bool,
    pub read_locked: bool,
    pub write_locked: bool,
}

#[derive(Debug, Serialize)]
pub struct SetLr0Result {
    pub changed: bool,
    pub lr0_before: LockingRange,
    pub lr0: LockingRange,
}

#[derive(Debug, Serialize)]
pub struct LockingInspection {
    pub max_ranges: u16,
    pub ranges: Vec<IndexedRange>,
}

#[derive(Debug, Serialize)]
pub struct IndexedRange {
    pub index: u16,
    #[serde(flatten)]
    pub state: LockingRange,
}

pub(super) fn read_lr0(
    transport: &mut impl Transport,
    com_id: u16,
    host: u32,
    compat_rw_session: bool,
    password: Zeroizing<String>,
    salt: &[u8; 20],
) -> Result<LockingRange> {
    let session = open_session(transport, com_id, host, compat_rw_session, password, salt)?;
    let values = read_range(transport, com_id, session, 0)?;
    finish(transport, com_id, session, values)
}

pub(super) fn read_locking(
    transport: &mut impl Transport,
    com_id: u16,
    host: u32,
    compat_rw_session: bool,
    password: Zeroizing<String>,
    salt: &[u8; 20],
    selected_range: Option<u16>,
) -> Result<LockingInspection> {
    let session = open_session(transport, com_id, host, compat_rw_session, password, salt)?;
    let result = read_locking_rows(transport, com_id, session, selected_range)?;
    finish(transport, com_id, session, result)
}

fn read_locking_rows(
    transport: &mut impl Transport,
    com_id: u16,
    session: Session,
    selected_range: Option<u16>,
) -> Result<Result<LockingInspection>> {
    let request = get_columns(
        com_id,
        session,
        LOCKING_INFO,
        MAX_RANGES_COLUMN,
        MAX_RANGES_COLUMN,
    );
    let max_ranges = match session_call(
        transport,
        com_id,
        session,
        &request,
        "GET LockingInfo.MaxRanges",
        parse_max_ranges,
    )? {
        Ok(value) => value,
        Err(error) => return Ok(Err(error)),
    };
    let span = match selected_range {
        Some(index) if index <= max_ranges => index..=index,
        Some(index) => {
            return Ok(Err(
                format!("LR{index} exceeds MaxRanges ({max_ranges})").into()
            ));
        }
        None if max_ranges <= MAX_RANGES_PER_SCAN => 0..=max_ranges,
        None => {
            return Ok(Err(format!(
                "MaxRanges is {max_ranges}. Select an individual range with --range"
            )
            .into()));
        }
    };
    let mut ranges = Vec::new();
    for index in span {
        match read_range(transport, com_id, session, index)? {
            Ok(state) => ranges.push(IndexedRange { index, state }),
            Err(error) => return Ok(Err(error)),
        }
    }
    Ok(Ok(LockingInspection { max_ranges, ranges }))
}

pub(super) fn set_lr0(
    transport: &mut impl Transport,
    com_id: u16,
    host: u32,
    operation: Lr0Operation,
    password: Zeroizing<String>,
    salt: &[u8; 20],
) -> Result<SetLr0Result> {
    let session = open_session(transport, com_id, host, true, password, salt)?;
    let before = match read_range(transport, com_id, session, 0)? {
        Ok(before) => before,
        Err(error) => return finish(transport, com_id, session, Err(error)),
    };
    let (expected, columns, value, operation) = match operation {
        Lr0Operation::EnableLocking => {
            if before.read_locked || before.write_locked {
                let error = "enable-lr0-locking requires LR0 to be unlocked";
                return finish(transport, com_id, session, Err(error.into()));
            }
            let expected = LockingRange {
                read_lock_enabled: true,
                write_lock_enabled: true,
                ..before
            };
            (expected, [5, 6], true, "LR0 locking activation")
        }
        Lr0Operation::Lock | Lr0Operation::Unlock => {
            let locked = operation == Lr0Operation::Lock;
            if locked {
                if !(before.read_lock_enabled && before.write_lock_enabled) {
                    let error = "lock-lr0 requires both LR0 locking-enable flags to be set. Run enable-lr0-locking while LR0 is unlocked";
                    return finish(transport, com_id, session, Err(error.into()));
                }
                if let Err(error) = transport.prepare_lock() {
                    return finish(transport, com_id, session, Err(error));
                }
            }
            let expected = LockingRange {
                read_locked: locked,
                write_locked: locked,
                ..before
            };
            let operation = if locked { "lock" } else { "unlock" };
            (expected, [7, 8], locked, operation)
        }
    };
    if before == expected {
        let result = SetLr0Result {
            changed: false,
            lr0_before: before,
            lr0: before,
        };
        return finish(transport, com_id, session, Ok(result));
    }

    let request = set_lr0_request(com_id, session, columns, value);
    let set = session_call(
        transport,
        com_id,
        session,
        &request,
        "SET LR0",
        parse_set_reply,
    )
    .map_err(|e| format!("{operation} outcome unknown: {e}. Inspect LR0 before retrying"))?;
    if let Err(error) = set {
        let error = format!("{operation} not confirmed: {error}. Inspect LR0 before retrying");
        return finish(transport, com_id, session, Err(error.into()));
    }

    let after = read_range(transport, com_id, session, 0).map_err(|e| {
        format!("SET LR0 acknowledged but verification failed: {e}. Inspect LR0 before retrying")
    })?;
    let result = after
        .map_err(|e| {
            format!(
                "SET LR0 acknowledged but verification failed: {e}. Inspect LR0 before retrying"
            )
            .into()
        })
        .and_then(|after| {
            if after != expected {
                return Err(
                    "LR0 readback differs from the requested state. Inspect LR0 before retrying"
                        .into(),
                );
            }
            Ok(SetLr0Result {
                changed: true,
                lr0_before: before,
                lr0: after,
            })
        });
    let verified = result.is_ok();
    finish(transport, com_id, session, result).map_err(|e| {
        if verified {
            format!("LR0 readback confirmed the {operation}, but closing the session failed: {e}")
                .into()
        } else {
            e
        }
    })
}

fn open_session(
    transport: &mut impl Transport,
    com_id: u16,
    host: u32,
    compat_rw_session: bool,
    password: Zeroizing<String>,
    salt: &[u8; 20],
) -> Result<Session> {
    let challenge = legacy_challenge(password, salt)?;
    start_authenticated_session(
        transport,
        com_id,
        host,
        compat_rw_session,
        LOCKING_SP,
        Some((ADMIN1, &*challenge)),
    )
}

fn legacy_challenge(password: Zeroizing<String>, salt: &[u8; 20]) -> Result<Zeroizing<[u8; 32]>> {
    if password.is_empty() || password.len() > 256 || password.as_bytes().contains(&0) {
        return Err("Opal password must contain 1–256 UTF-8 bytes without NUL".into());
    }

    let mut challenge = Zeroizing::new([0; 32]);
    pbkdf2::<Hmac<Sha1>>(password.as_bytes(), salt, 75_000, &mut *challenge)
        .map_err(|_| "unable to initialize the legacy Opal derivation")?;
    Ok(challenge)
}

fn start_authenticated_session(
    transport: &mut impl Transport,
    com_id: u16,
    host: u32,
    write: bool,
    sp: [u8; 8],
    authentication: Option<([u8; 8], &[u8])>,
) -> Result<Session> {
    let request = start_session(com_id, host, write, sp, authentication);
    transport
        .send(com_id, &request)
        .map_err(|e| format!("StartSession send: {e}"))?;
    drop(request);

    let response = receive(transport, com_id).map_err(|e| format!("SyncSession receive: {e}"))?;
    sync_session(packet_payload(&response, com_id, Session::default())?, host)
}

fn read_range(
    transport: &mut impl Transport,
    com_id: u16,
    session: Session,
    index: u16,
) -> Result<Result<LockingRange>> {
    let [high, low] = index.to_be_bytes();
    let object = if index == 0 {
        LR0
    } else {
        [0, 0, 8, 2, 0, 3, high, low]
    };
    let request = get_columns(com_id, session, object, 3, 8);
    let stage = format!("GET LR{index}");
    session_call(transport, com_id, session, &request, &stage, |payload| {
        parse_range(payload, index)
    })
}

// An outer error means there was no complete reply for this session. A
// response can still be pending, so the caller must stop sending commands.
// An inner error means the reply was consumed and the session can be closed.
fn session_call<T>(
    transport: &mut impl Transport,
    com_id: u16,
    session: Session,
    request: &[u8; OUT_LEN],
    stage: &str,
    parse: impl FnOnce(&[u8]) -> Result<T>,
) -> Result<Result<T>> {
    transport
        .send(com_id, request)
        .map_err(|e| format!("{stage} send: {e}"))?;
    let response = receive(transport, com_id).map_err(|e| format!("{stage} receive: {e}"))?;
    let payload =
        packet_payload(&response, com_id, session).map_err(|e| format!("{stage} reply: {e}"))?;
    Ok(parse(payload))
}

fn finish<T>(
    transport: &mut impl Transport,
    com_id: u16,
    session: Session,
    values: Result<T>,
) -> Result<T> {
    let close = close_session(transport, com_id, session);
    match (values, close) {
        (Ok(values), Ok(())) => Ok(values),
        (Err(error), Ok(())) | (Ok(_), Err(error)) => Err(error),
        (Err(error), Err(close_error)) => Err(format!("{error}. {close_error}").into()),
    }
}

fn close_session(transport: &mut impl Transport, com_id: u16, session: Session) -> Result<()> {
    let request = frame(com_id, session, &[END_SESSION]);
    transport
        .send(com_id, &request)
        .map_err(|e| format!("EndSession send: {e}"))?;
    let response = receive(transport, com_id).map_err(|e| format!("EndSession receive: {e}"))?;
    if packet_payload(&response, com_id, session)? != [END_SESSION] {
        return Err("invalid EndSession acknowledgement".into());
    }
    Ok(())
}

// Poll IF-RECV only. An OUT request, including StartSession, is never retried.
fn receive(transport: &mut impl Transport, com_id: u16) -> Result<Zeroizing<Vec<u8>>> {
    receive_with_timeout(transport, com_id, Duration::from_secs(2))
}

fn receive_with_timeout(
    transport: &mut impl Transport,
    com_id: u16,
    timeout: Duration,
) -> Result<Zeroizing<Vec<u8>>> {
    let deadline = Instant::now() + timeout;
    loop {
        thread::sleep(Duration::from_millis(25));
        let reply = Zeroizing::new(transport.receive(com_id)?);
        if reply.len() > IN_LEN {
            return Err("oversized Opal transport response".into());
        }
        let header = com_header(&reply, com_id)?;
        let pending = header[8..12] == 1u32.to_be_bytes() && header[12..20] == [0; 8];
        if !pending {
            return Ok(reply);
        }
        if Instant::now() >= deadline {
            return Err("timed out waiting for the TPer response".into());
        }
    }
}

fn start_session(
    com_id: u16,
    host: u32,
    write: bool,
    sp: [u8; 8],
    authentication: Option<([u8; 8], &[u8])>,
) -> Zeroizing<[u8; OUT_LEN]> {
    let mut args = Zeroizing::new(Vec::with_capacity(
        64 + authentication.map_or(0, |(_, pin)| pin.len()),
    ));
    call(&mut args, SM, START_SESSION);
    args.extend_from_slice(&[LIST, 0x84]);
    args.extend_from_slice(&host.to_be_bytes());
    uid(&mut args, sp);
    args.push(u8::from(write));
    if let Some((authority, challenge)) = authentication {
        let length = u8::try_from(challenge.len()).expect("validated Opal challenge");
        args.extend_from_slice(&[NAME, 0, 0xd0, length]);
        args.extend_from_slice(challenge);
        args.extend_from_slice(&[END_NAME, NAME, 3]);
        uid(&mut args, authority);
        args.push(END_NAME);
    }
    args.push(END_LIST);
    args.extend_from_slice(&STATUS_TRAILER);
    frame(com_id, Session::default(), &args)
}

fn get_columns(
    com_id: u16,
    session: Session,
    object: [u8; 8],
    first: u8,
    last: u8,
) -> Zeroizing<[u8; OUT_LEN]> {
    let mut args = Vec::new();
    call(&mut args, object, GET);
    args.extend_from_slice(&[
        LIST, LIST, NAME, 3, first, END_NAME, NAME, 4, last, END_NAME, END_LIST, END_LIST,
    ]);
    args.extend_from_slice(&STATUS_TRAILER);
    frame(com_id, session, &args)
}

fn set_lr0_request(
    com_id: u16,
    session: Session,
    [read, write]: [u8; 2],
    value: bool,
) -> Zeroizing<[u8; OUT_LEN]> {
    let mut args = Vec::new();
    call(&mut args, LR0, SET);
    let bit = u8::from(value);
    args.extend_from_slice(&[
        LIST, NAME, 1, LIST, NAME, read, bit, END_NAME, NAME, write, bit, END_NAME, END_LIST,
        END_NAME, END_LIST,
    ]);
    args.extend_from_slice(&STATUS_TRAILER);
    frame(com_id, session, &args)
}

fn parse_set_reply(payload: &[u8]) -> Result<()> {
    if method_body(payload, "SET LR0")?.0 != [LIST, END_LIST] {
        return Err("unexpected result list for SET LR0".into());
    }
    Ok(())
}

fn call(args: &mut Vec<u8>, invoking: [u8; 8], method: [u8; 8]) {
    args.push(CALL);
    uid(args, invoking);
    uid(args, method);
}

fn uid(args: &mut Vec<u8>, value: [u8; 8]) {
    args.push(0xa8);
    args.extend_from_slice(&value);
}

fn frame(com_id: u16, session: Session, payload: &[u8]) -> Zeroizing<[u8; OUT_LEN]> {
    let mut frame = Zeroizing::new([0; OUT_LEN]);
    let len = payload.len().next_multiple_of(4);
    frame[4..6].copy_from_slice(&com_id.to_be_bytes());
    frame[16..20].copy_from_slice(&((PACKET_HEADER + SUB_HEADER + len) as u32).to_be_bytes());
    frame[20..24].copy_from_slice(&session.tper.to_be_bytes());
    frame[24..28].copy_from_slice(&session.host.to_be_bytes());
    frame[40..44].copy_from_slice(&((SUB_HEADER + len) as u32).to_be_bytes());
    frame[52..56].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    frame[HEADER..HEADER + payload.len()].copy_from_slice(payload);
    frame
}

fn com_header(reply: &[u8], com_id: u16) -> Result<&[u8; COM_HEADER]> {
    let header = reply
        .first_chunk::<COM_HEADER>()
        .ok_or("truncated ComPacket header")?;
    if header[4..6] != com_id.to_be_bytes() || header[6..8] != [0, 0] {
        return Err("unexpected ComID or ComID extension".into());
    }
    Ok(header)
}

fn packet_payload(reply: &[u8], com_id: u16, session: Session) -> Result<&[u8]> {
    let com = com_header(reply, com_id)?;
    if com[8..16] != [0; 8] {
        return Err("incomplete or oversized Opal response".into());
    }
    let com_len = u32::from_be_bytes([com[16], com[17], com[18], com[19]]) as usize;
    let packet = reply[COM_HEADER..]
        .get(..com_len)
        .ok_or("truncated ComPacket")?;
    let (header, sub) = packet
        .split_first_chunk::<PACKET_HEADER>()
        .ok_or("truncated Packet header")?;
    if header[..4] != session.tper.to_be_bytes() || header[4..8] != session.host.to_be_bytes() {
        return Err("response session does not match the request".into());
    }
    let packet_len = u32::from_be_bytes([header[20], header[21], header[22], header[23]]) as usize;
    if packet_len != sub.len() {
        return Err("invalid Packet length or multiple Packets".into());
    }
    let (header, body) = sub
        .split_first_chunk::<SUB_HEADER>()
        .ok_or("truncated SubPacket header")?;
    if header[6..8] != [0, 0] {
        return Err("expected an Opal data SubPacket".into());
    }
    let len = u32::from_be_bytes([header[8], header[9], header[10], header[11]]) as usize;
    let payload = body
        .get(..len)
        .filter(|p| !p.is_empty())
        .ok_or("invalid SubPacket length")?;
    if len.next_multiple_of(4) != body.len() {
        return Err("invalid SubPacket padding or multiple SubPackets".into());
    }
    Ok(payload)
}

struct Tokens<'a>(&'a [u8]);

impl<'a> Tokens<'a> {
    fn peek(&self) -> Option<u8> {
        self.0.first().copied()
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let (value, rest) = self.0.split_at_checked(len).ok_or("truncated Opal token")?;
        self.0 = rest;
        Ok(value)
    }

    fn expect(&mut self, token: u8) -> Result<()> {
        if self.take(1)? != [token] {
            return Err("unexpected Opal control token".into());
        }
        Ok(())
    }

    fn atom(&mut self) -> Result<(bool, &'a [u8])> {
        let head = self.take(1)?[0];
        let (is_bytes, signed_or_continued, len) = match head {
            0x80..=0xbf => (head & 0x20 != 0, head & 0x10 != 0, usize::from(head & 0x0f)),
            0xc0..=0xdf => (
                head & 0x10 != 0,
                head & 8 != 0,
                (usize::from(head & 7) << 8) | usize::from(self.take(1)?[0]),
            ),
            0xe0..=0xe3 => {
                let len = self.take(3)?;
                (
                    head & 2 != 0,
                    head & 1 != 0,
                    usize::from(len[0]) << 16 | usize::from(len[1]) << 8 | usize::from(len[2]),
                )
            }
            _ => return Err("unsupported Opal atom".into()),
        };
        if signed_or_continued {
            return Err("signed or continued Opal atom".into());
        }
        Ok((is_bytes, self.take(len)?))
    }

    fn uint(&mut self) -> Result<u64> {
        if let Some(value @ 0..=0x3f) = self.peek() {
            self.take(1)?;
            return Ok(u64::from(value));
        }
        let (bytes, value) = self.atom()?;
        if bytes || value.is_empty() || value.len() > 8 {
            return Err("invalid Opal unsigned integer".into());
        }
        Ok(value
            .iter()
            .fold(0, |acc, &byte| (acc << 8) | u64::from(byte)))
    }

    fn uid(&mut self, expected: [u8; 8]) -> Result<()> {
        let (is_bytes, bytes) = self.atom()?;
        if !is_bytes || bytes != expected {
            return Err("unexpected Opal UID".into());
        }
        Ok(())
    }
}

fn method_body<'a>(payload: &'a [u8], stage: &str) -> Result<Tokens<'a>> {
    // EndData can occur inside a byte string, so identify the trailer only
    // while walking tokens. Its three elements are unsigned atoms.
    let mut scan = Tokens(payload);
    let body_len = loop {
        match scan.peek() {
            Some(END_DATA) => break payload.len() - scan.0.len(),
            Some(0..=0x3f | LIST | END_LIST | NAME | END_NAME | CALL | 0xff) => {
                scan.take(1)?;
            }
            Some(0x80..=0xe3) => {
                scan.atom()?;
            }
            _ => return Err("missing or invalid Opal method status trailer".into()),
        }
    };
    scan.expect(END_DATA)?;
    scan.expect(LIST)?;
    let status = scan.uint()?;
    if scan.uint()? != 0 || scan.uint()? != 0 {
        return Err("invalid reserved Opal method status values".into());
    }
    scan.expect(END_LIST)?;
    if !scan.0.is_empty() {
        return Err("unexpected tokens after Opal method status".into());
    }
    match status {
        0 => Ok(Tokens(&payload[..body_len])),
        1 => Err(format!("{stage}: NOT_AUTHORIZED (0x01)").into()),
        0x0c => Err(format!("{stage}: INVALID_PARAMETER (0x0c)").into()),
        0x12 => Err(format!("{stage}: AUTHORITY_LOCKED_OUT (0x12)").into()),
        _ => Err(format!("{stage}: Opal method status 0x{status:02x}").into()),
    }
}

fn sync_session(payload: &[u8], host: u32) -> Result<Session> {
    let mut tokens = method_body(payload, "StartSession")?;
    tokens.expect(CALL)?;
    tokens.uid(SM)?;
    tokens.uid(SYNC_SESSION)?;
    tokens.expect(LIST)?;
    if tokens.uint()? != u64::from(host) {
        return Err("SyncSession echoed an unexpected host session number".into());
    }
    let tper = u32::try_from(tokens.uint()?)?;
    if tper == 0 {
        return Err("SyncSession returned a zero TPer session number".into());
    }
    while tokens.peek() == Some(NAME) {
        tokens.expect(NAME)?;
        tokens.uint()?;
        match tokens.peek() {
            Some(0..=0x3f) => {
                tokens.uint()?;
            }
            _ => {
                tokens.atom()?;
            }
        }
        tokens.expect(END_NAME)?;
    }
    tokens.expect(END_LIST)?;
    if !tokens.0.is_empty() {
        return Err("unexpected SyncSession tokens".into());
    }
    Ok(Session { host, tper })
}

fn parse_columns<const N: usize>(
    payload: &[u8],
    stage: &str,
    first: u8,
) -> Result<[Option<u64>; N]> {
    let mut tokens = method_body(payload, stage)?;
    tokens.expect(LIST)?;
    tokens.expect(LIST)?;
    let mut columns = [None; N];
    while tokens.peek() == Some(NAME) {
        tokens.expect(NAME)?;
        let column = tokens.uint()?;
        let target = column
            .checked_sub(u64::from(first))
            .and_then(|offset| usize::try_from(offset).ok())
            .and_then(|offset| columns.get_mut(offset))
            .ok_or_else(|| format!("{stage}: unexpected column {column}"))?;
        if target.is_some() {
            return Err(format!("{stage}: duplicate column {column}").into());
        }
        *target = Some(tokens.uint()?);
        tokens.expect(END_NAME)?;
    }
    tokens.expect(END_LIST)?;
    tokens.expect(END_LIST)?;
    if !tokens.0.is_empty() {
        return Err(format!("{stage}: unexpected tokens").into());
    }
    Ok(columns)
}

fn parse_max_ranges(payload: &[u8]) -> Result<u16> {
    let [Some(max)] = parse_columns(payload, "GET LockingInfo.MaxRanges", MAX_RANGES_COLUMN)?
    else {
        return Err("GET LockingInfo.MaxRanges: missing MaxRanges value".into());
    };
    u16::try_from(max).map_err(|_| "MaxRanges does not fit the Locking Range UID".into())
}

fn parse_range(payload: &[u8], index: u16) -> Result<LockingRange> {
    let columns = parse_columns(payload, &format!("GET LR{index}"), 3)?;
    let [
        Some(range_start),
        Some(range_length),
        Some(read_enable @ 0..=1),
        Some(write_enable @ 0..=1),
        Some(read_locked @ 0..=1),
        Some(write_locked @ 0..=1),
    ] = columns
    else {
        return Err(format!("missing or invalid LR{index} column values").into());
    };
    Ok(LockingRange {
        range_start,
        range_length,
        read_lock_enabled: read_enable == 1,
        write_lock_enabled: write_enable == 1,
        read_locked: read_locked == 1,
        write_locked: write_locked == 1,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::*;

    const COM_ID: u16 = 0x1004;
    const HOST: u32 = 105;
    const SESSION: Session = Session {
        host: HOST,
        tper: 0x1234,
    };
    const SALT: [u8; 20] = *b"Samsung \0\0\0\0\0\0\0\0\0\0\0\0";

    fn sync_reply(host: u8) -> Vec<u8> {
        let mut payload = vec![
            0xf8, 0xa8, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xa8, 0, 0, 0, 0, 0, 0, 0xff, 3, 0xf0, 0x81,
            host, 0x82, 0x12, 0x34, 0xf1,
        ];
        payload.extend_from_slice(&STATUS_TRAILER);
        frame(COM_ID, Session::default(), &payload).to_vec()
    }

    #[test]
    fn ownership_reads_msid_then_sends_one_sid_set() {
        use crate::ProvisionStep;

        let close = frame(COM_ID, SESSION, &[END_SESSION]).to_vec();
        let mut msid = vec![LIST, LIST, NAME, 3, 0xa4];
        msid.extend_from_slice(b"msid");
        msid.extend_from_slice(&[END_NAME, END_LIST, END_LIST]);
        msid.extend_from_slice(&STATUS_TRAILER);
        let mut lifecycle = vec![LIST, LIST, NAME, 6, 8, END_NAME, END_LIST, END_LIST];
        lifecycle.extend_from_slice(&STATUS_TRAILER);
        let mut ack = vec![LIST, END_LIST];
        ack.extend_from_slice(&STATUS_TRAILER);
        let mut sim = Sim {
            received: [
                sync_reply(HOST as u8),
                frame(COM_ID, SESSION, &msid).to_vec(),
                close.clone(),
                sync_reply(HOST as u8),
                frame(COM_ID, SESSION, &lifecycle).to_vec(),
                frame(COM_ID, SESSION, &ack).to_vec(),
                close,
            ]
            .into(),
            ..Default::default()
        };
        provision(
            &mut sim,
            COM_ID,
            HOST,
            ProvisionStep::TakeOwnership,
            Zeroizing::new("new password".into()),
            &SALT,
        )
        .unwrap();
        assert_eq!(sim.sent.len(), 7);
        assert!(sim.sent[3].windows(4).any(|bytes| bytes == b"msid"));
        assert_eq!(&sim.sent[5][HEADER + 11..HEADER + 19], &SET);
        assert!(
            !sim.sent
                .iter()
                .any(|packet| packet.windows(12).any(|bytes| bytes == b"new password"))
        );
    }

    #[test]
    fn activation_does_not_send_another_command_when_the_reply_is_missing() {
        use crate::ProvisionStep;

        let mut lifecycle = vec![LIST, LIST, NAME, 6, 8, END_NAME, END_LIST, END_LIST];
        lifecycle.extend_from_slice(&STATUS_TRAILER);
        let mut sim = Sim {
            received: [
                sync_reply(HOST as u8),
                frame(COM_ID, SESSION, &lifecycle).to_vec(),
            ]
            .into(),
            ..Default::default()
        };
        let error = provision(
            &mut sim,
            COM_ID,
            HOST,
            ProvisionStep::ActivateLockingSp,
            Zeroizing::new("password".into()),
            &SALT,
        )
        .unwrap_err();
        assert!(error.to_string().contains("Outcome uncertain"));
        assert_eq!(sim.sent.len(), 3);
        assert_eq!(
            &sim.sent[2][HEADER + 11..HEADER + 19],
            &[0, 0, 0, 6, 0, 0, 2, 3]
        );
    }

    #[test]
    fn psid_revert_sends_one_revert_and_does_not_close_the_aborted_session() {
        let mut ack = vec![LIST, END_LIST];
        ack.extend_from_slice(&STATUS_TRAILER);
        let mut sim = Sim {
            received: [
                sync_reply(HOST as u8),
                frame(COM_ID, SESSION, &ack).to_vec(),
            ]
            .into(),
            ..Default::default()
        };
        revert_psid(
            &mut sim,
            COM_ID,
            HOST,
            Zeroizing::new("EXAMPLE0123456789".into()),
        )
        .unwrap();
        assert_eq!(sim.sent.len(), 2);
        assert_eq!(
            &sim.sent[1][HEADER + 11..HEADER + 19],
            &[0, 0, 0, 6, 0, 0, 2, 2]
        );
        assert!(
            sim.sent[0]
                .windows(17)
                .any(|bytes| bytes == b"EXAMPLE0123456789")
        );
        assert!(
            sim.sent[0]
                .windows(8)
                .any(|bytes| bytes == [0, 0, 0, 9, 0, 1, 0xff, 1])
        );
    }

    #[test]
    fn rejected_psid_never_sends_revert() {
        let mut rejected = vec![LIST, END_LIST];
        rejected.extend_from_slice(&[END_DATA, LIST, 1, 0, 0, END_LIST]);
        let mut sim = Sim {
            received: [frame(COM_ID, Session::default(), &rejected).to_vec()].into(),
            ..Default::default()
        };
        assert!(revert_psid(&mut sim, COM_ID, HOST, Zeroizing::new("invalid".into())).is_err());
        assert_eq!(sim.sent.len(), 1);
    }

    fn lr0_reply() -> Vec<u8> {
        lr0_reply_with_flags([1, 1], [1, 0])
    }

    fn lr0_reply_with_flags(
        [read_enabled, write_enabled]: [u8; 2],
        [read_locked, write_locked]: [u8; 2],
    ) -> Vec<u8> {
        let payload = [
            0xf0,
            0xf0,
            0xf2,
            3,
            0,
            0xf3,
            0xf2,
            4,
            0x85,
            1,
            0,
            0,
            0,
            1,
            0xf3,
            0xf2,
            5,
            read_enabled,
            0xf3,
            0xf2,
            6,
            write_enabled,
            0xf3,
            0xf2,
            7,
            read_locked,
            0xf3,
            0xf2,
            8,
            write_locked,
            0xf3,
            0xf1,
            0xf1,
            0xf9,
            0xf0,
            0,
            0,
            0,
            0xf1,
        ];
        frame(COM_ID, SESSION, &payload).to_vec()
    }

    #[derive(Default)]
    struct Sim {
        received: VecDeque<Vec<u8>>,
        sent: Vec<Vec<u8>>,
        offline: bool,
    }

    impl Transport for Sim {
        fn send(&mut self, com_id: u16, data: &[u8; OUT_LEN]) -> Result<()> {
            assert_eq!(com_id, COM_ID);
            self.sent.push(data.to_vec());
            Ok(())
        }

        fn receive(&mut self, com_id: u16) -> Result<Vec<u8>> {
            assert_eq!(com_id, COM_ID);
            self.received
                .pop_front()
                .ok_or_else(|| "simulated read failure".into())
        }

        fn prepare_lock(&self) -> Result<()> {
            assert_eq!(
                self.sent.len(),
                2,
                "prepare after StartSession and Get, before Set"
            );
            if !self.offline {
                return Err("simulated disk online".into());
            }
            Ok(())
        }
    }

    fn test_read(sim: &mut Sim) -> Result<LockingRange> {
        read_lr0(
            sim,
            COM_ID,
            HOST,
            false,
            Zeroizing::new("password".into()),
            &SALT,
        )
    }

    fn max_ranges_reply(value: &[u8]) -> Vec<u8> {
        let mut payload = vec![LIST, LIST, NAME, MAX_RANGES_COLUMN];
        payload.extend_from_slice(value);
        payload.extend_from_slice(&[END_NAME, END_LIST, END_LIST]);
        payload.extend_from_slice(&STATUS_TRAILER);
        frame(COM_ID, SESSION, &payload).to_vec()
    }

    fn test_read_locking(sim: &mut Sim, range: Option<u16>) -> Result<LockingInspection> {
        read_locking(
            sim,
            COM_ID,
            HOST,
            false,
            Zeroizing::new("password".into()),
            &SALT,
            range,
        )
    }

    #[test]
    fn reads_max_ranges_global_and_numbered_rows_in_one_session() {
        let mut sim = Sim {
            received: [
                sync_reply(HOST as u8),
                max_ranges_reply(&[1]),
                lr0_reply(),
                lr0_reply_with_flags([0, 1], [0, 1]),
                frame(COM_ID, SESSION, &[END_SESSION]).to_vec(),
            ]
            .into(),
            ..Default::default()
        };
        let report = test_read_locking(&mut sim, None).unwrap();
        assert_eq!(report.max_ranges, 1);
        assert_eq!(report.ranges[0].index, 0);
        assert_eq!(report.ranges[1].index, 1);
        assert!(report.ranges[0].state.read_locked && report.ranges[1].state.write_locked);
        assert_eq!(sim.sent.len(), 5);
        for (request, (object, first, last)) in sim.sent[1..4].iter().zip([
            (LOCKING_INFO, 4, 4),
            (LR0, 3, 8),
            ([0, 0, 8, 2, 0, 3, 0, 1], 3, 8),
        ]) {
            let payload = packet_payload(request, COM_ID, SESSION).unwrap();
            assert_eq!(&payload[..2], &[CALL, 0xa8]);
            assert_eq!(&payload[2..10], &object);
            assert_eq!(&payload[11..19], &GET);
            assert_eq!((payload[23], payload[27]), (first, last));
        }
        assert_eq!(
            packet_payload(&sim.sent[4], COM_ID, SESSION).unwrap(),
            [END_SESSION]
        );
    }

    #[test]
    fn reads_only_the_selected_range_when_max_ranges_is_large() {
        let mut sim = Sim {
            received: [
                sync_reply(HOST as u8),
                max_ranges_reply(&[0x82, 0x01, 0x01]),
                lr0_reply(),
                frame(COM_ID, SESSION, &[END_SESSION]).to_vec(),
            ]
            .into(),
            ..Default::default()
        };
        let report = test_read_locking(&mut sim, Some(257)).unwrap();
        assert_eq!(report.max_ranges, 257);
        assert_eq!(report.ranges.len(), 1);
        assert_eq!(report.ranges[0].index, 257);
        let payload = packet_payload(&sim.sent[2], COM_ID, SESSION).unwrap();
        assert_eq!(&payload[2..10], &[0, 0, 8, 2, 0, 3, 1, 1]);
        assert_eq!(sim.sent.len(), 4);
    }

    #[test]
    fn closes_after_invalid_range_selection_or_unrepresentable_max_ranges() {
        for (value, range, message) in [
            (&[0x01][..], Some(2), "exceeds MaxRanges"),
            (&[0x82, 0x01, 0x00][..], None, "Select an individual range"),
            (&[0x83, 0x01, 0x00, 0x00][..], None, "does not fit"),
        ] {
            let mut sim = Sim {
                received: [
                    sync_reply(HOST as u8),
                    max_ranges_reply(value),
                    frame(COM_ID, SESSION, &[END_SESSION]).to_vec(),
                ]
                .into(),
                ..Default::default()
            };
            let error = test_read_locking(&mut sim, range).unwrap_err();
            assert!(error.to_string().contains(message), "{error}");
            assert_eq!(sim.sent.len(), 3);
            assert_eq!(
                packet_payload(&sim.sent[2], COM_ID, SESSION).unwrap(),
                [END_SESSION]
            );
        }
    }

    #[test]
    fn stops_sending_on_a_missing_locking_info_reply() {
        let mut sim = Sim {
            received: [sync_reply(HOST as u8)].into(),
            ..Default::default()
        };
        let error = test_read_locking(&mut sim, None).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("GET LockingInfo.MaxRanges receive")
        );
        assert_eq!(sim.sent.len(), 2);
    }

    #[test]
    fn opens_read_only_session_reads_lr0_and_closes_it() {
        let mut pending = vec![0; COM_HEADER];
        pending[4..6].copy_from_slice(&COM_ID.to_be_bytes());
        pending[11] = 1;
        let mut sim = Sim {
            received: [
                pending,
                sync_reply(HOST as u8),
                lr0_reply(),
                frame(COM_ID, SESSION, &[0xfa]).to_vec(),
            ]
            .into(),
            ..Default::default()
        };

        let result = test_read(&mut sim).unwrap();
        assert_eq!(
            result,
            LockingRange {
                range_start: 0,
                range_length: 0x1_0000_0001,
                read_lock_enabled: true,
                write_lock_enabled: true,
                read_locked: true,
                write_locked: false,
            }
        );
        assert_eq!(sim.sent.len(), 3);
        assert!(sim.received.is_empty());
        let as_hex = |bytes: &[u8]| {
            bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        };
        assert_eq!(
            as_hex(packet_payload(&sim.sent[0], COM_ID, Session::default()).unwrap()),
            concat!(
                "f8a800000000000000ffa8000000000000ff02f08400000069",
                "a8000002050000000200f200d020",
                "1bc5e27dbd51bb10c5012ae2f002ce69a610ff4bd6eb0e5a80b9f02da879e78b",
                "f3f203a80000000900010001f3f1f9f0000000f1"
            )
        );
        assert_eq!(
            as_hex(packet_payload(&sim.sent[1], COM_ID, SESSION).unwrap()),
            "f8a80000080200000001a80000000600000016f0f0f20303f3f20408f3f1f1f9f0000000f1"
        );
        assert_eq!(
            packet_payload(&sim.sent[2], COM_ID, SESSION).unwrap(),
            &[0xfa]
        );
    }

    #[test]
    fn rw_compatibility_changes_only_the_session_write_flag() {
        let auth = Some((ADMIN1, &[0; 32][..]));
        let read_only = start_session(COM_ID, HOST, false, LOCKING_SP, auth);
        let read_write = start_session(COM_ID, HOST, true, LOCKING_SP, auth);
        let changes: Vec<_> = read_only
            .iter()
            .zip(read_write.iter())
            .enumerate()
            .filter(|(_, (a, b))| a != b)
            .collect();
        // CALL, two UIDs, list, encoded host ID, then the Locking SP UID.
        assert_eq!(changes, vec![(HEADER + 34, (&0, &1))]);
    }

    #[test]
    fn authentication_rejection_is_terminal() {
        for (status, error) in [
            (1, "NOT_AUTHORIZED"),
            (0x0c, "INVALID_PARAMETER"),
            (0x12, "AUTHORITY_LOCKED_OUT"),
        ] {
            let reply = frame(
                COM_ID,
                Session::default(),
                &[0xf0, 0xf1, 0xf9, 0xf0, status, 0, 0, 0xf1],
            );
            let mut sim = Sim {
                received: [reply.to_vec()].into(),
                ..Default::default()
            };
            assert!(test_read(&mut sim).unwrap_err().to_string().contains(error));
            assert_eq!(sim.sent.len(), 1);
        }
    }

    #[test]
    fn refuses_other_sessions_and_incomplete_transport() {
        for responses in [
            vec![],
            vec![sync_reply(106)],
            vec![sync_reply(105), vec![0; 20]],
        ] {
            let sends = if responses.len() == 2 { 2 } else { 1 };
            let mut sim = Sim {
                received: responses.into(),
                ..Default::default()
            };
            assert!(test_read(&mut sim).is_err());
            assert_eq!(sim.sent.len(), sends);
        }
        let reply = lr0_reply();
        assert!(packet_payload(&reply, COM_ID, Session::default()).is_err());
        assert!(packet_payload(&reply, 0x1005, SESSION).is_err());
    }

    #[test]
    fn malformed_get_reply_is_rejected_and_matching_session_is_closed() {
        let reply = frame(
            COM_ID,
            SESSION,
            &[0xf0, 0xf0, 0xf1, 0xf1, 0xf9, 0xf0, 0, 0, 0, 0xf1],
        );
        let mut sim = Sim {
            received: [
                sync_reply(105),
                reply.to_vec(),
                frame(COM_ID, SESSION, &[0xfa]).to_vec(),
            ]
            .into(),
            ..Default::default()
        };
        assert!(
            test_read(&mut sim)
                .unwrap_err()
                .to_string()
                .contains("missing or invalid LR0")
        );
        assert_eq!(sim.sent.len(), 3);
    }

    #[test]
    fn requires_a_valid_close_response() {
        let mut sim = Sim {
            received: [sync_reply(105), lr0_reply()].into(),
            ..Default::default()
        };
        assert!(
            test_read(&mut sim)
                .unwrap_err()
                .to_string()
                .contains("EndSession receive")
        );
        assert_eq!(sim.sent.len(), 3);
    }

    #[test]
    fn rejects_truncated_frames_and_tokens() {
        let reply = lr0_reply();
        let payload = packet_payload(&reply, COM_ID, SESSION).unwrap();
        let end = HEADER + payload.len().next_multiple_of(4);
        for prefix in 0..end {
            assert!(packet_payload(&reply[..prefix], COM_ID, SESSION).is_err());
        }
        for prefix in 0..payload.len() {
            assert!(parse_range(&payload[..prefix], 0).is_err());
        }
        let mut duplicate = payload.to_vec();
        duplicate[7] = 3;
        assert!(
            parse_range(&duplicate, 0)
                .unwrap_err()
                .to_string()
                .contains("duplicate")
        );
    }

    fn unlock_test(sim: &mut Sim) -> Result<SetLr0Result> {
        set_lr0(
            sim,
            COM_ID,
            HOST,
            Lr0Operation::Unlock,
            Zeroizing::new("password".into()),
            &SALT,
        )
    }

    fn set_reply() -> Vec<u8> {
        frame(
            COM_ID,
            SESSION,
            &[LIST, END_LIST, END_DATA, LIST, 0, 0, 0, END_LIST],
        )
        .to_vec()
    }

    fn unlocked_lr0_reply() -> Vec<u8> {
        lr0_reply_with_flags([1, 1], [0, 0])
    }

    #[test]
    fn enables_only_the_two_lr0_locking_flags_and_reads_them_back() {
        let mut sim = Sim {
            received: [
                sync_reply(105),
                lr0_reply_with_flags([0, 0], [0, 0]),
                set_reply(),
                unlocked_lr0_reply(),
                frame(COM_ID, SESSION, &[END_SESSION]).to_vec(),
            ]
            .into(),
            ..Default::default()
        };
        let result = set_lr0(
            &mut sim,
            COM_ID,
            HOST,
            Lr0Operation::EnableLocking,
            Zeroizing::new("password".into()),
            &SALT,
        )
        .unwrap();
        assert!(result.changed);
        assert_eq!(
            result.lr0,
            LockingRange {
                read_lock_enabled: true,
                write_lock_enabled: true,
                ..result.lr0_before
            }
        );
        assert_eq!(sim.sent.len(), 5);
        let set = packet_payload(&sim.sent[2], COM_ID, SESSION).unwrap();
        let hex: String = set.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "f8a80000080200000001a80000000600000017f0f201f0f20501f3f20601f3f1f3f1f9f0000000f1"
        );
        assert_eq!(sim.sent[1], sim.sent[3]);
        assert_eq!(
            packet_payload(&sim.sent[4], COM_ID, SESSION).unwrap(),
            &[END_SESSION]
        );
    }

    #[test]
    fn enable_locking_skips_set_when_already_enabled_or_locked() {
        for (initial, locked) in [(unlocked_lr0_reply(), false), (lr0_reply(), true)] {
            let mut sim = Sim {
                received: [
                    sync_reply(105),
                    initial,
                    frame(COM_ID, SESSION, &[END_SESSION]).to_vec(),
                ]
                .into(),
                ..Default::default()
            };
            let result = set_lr0(
                &mut sim,
                COM_ID,
                HOST,
                Lr0Operation::EnableLocking,
                Zeroizing::new("password".into()),
                &SALT,
            );
            if locked {
                assert!(
                    result
                        .unwrap_err()
                        .to_string()
                        .contains("LR0 to be unlocked")
                );
            } else {
                let result = result.unwrap();
                assert!(!result.changed);
                assert_eq!(result.lr0_before, result.lr0);
            }
            assert_eq!(sim.sent.len(), 3);
            assert_eq!(
                packet_payload(&sim.sent[2], COM_ID, SESSION).unwrap(),
                &[END_SESSION]
            );
        }
    }

    #[test]
    fn unlock_sets_only_the_two_lock_bits_and_reads_back_before_closing() {
        let mut sim = Sim {
            received: [
                sync_reply(105),
                lr0_reply_with_flags([1, 1], [1, 1]),
                set_reply(),
                unlocked_lr0_reply(),
                frame(COM_ID, SESSION, &[END_SESSION]).to_vec(),
            ]
            .into(),
            ..Default::default()
        };
        let result = unlock_test(&mut sim).unwrap();
        assert!(result.changed);
        assert!(result.lr0_before.read_locked && result.lr0_before.write_locked);
        assert!(!result.lr0.read_locked && !result.lr0.write_locked);
        assert!(result.lr0.read_lock_enabled && result.lr0.write_lock_enabled);
        assert_eq!(sim.sent.len(), 5);
        assert_eq!(sim.sent[0][HEADER + 34], 1);
        let set = packet_payload(&sim.sent[2], COM_ID, SESSION).unwrap();
        let hex: String = set.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "f8a80000080200000001a80000000600000017f0f201f0f20700f3f20800f3f1f3f1f9f0000000f1"
        );
        assert_eq!(sim.sent[1], sim.sent[3]);
        assert_eq!(
            packet_payload(&sim.sent[4], COM_ID, SESSION).unwrap(),
            &[END_SESSION]
        );
    }

    #[test]
    fn lock_sets_only_the_two_lock_bits_and_reads_back_before_closing() {
        let mut sim = Sim {
            received: [
                sync_reply(105),
                unlocked_lr0_reply(),
                set_reply(),
                lr0_reply_with_flags([1, 1], [1, 1]),
                frame(COM_ID, SESSION, &[END_SESSION]).to_vec(),
            ]
            .into(),
            offline: true,
            ..Default::default()
        };
        let result = set_lr0(
            &mut sim,
            COM_ID,
            HOST,
            Lr0Operation::Lock,
            Zeroizing::new("password".into()),
            &SALT,
        )
        .unwrap();
        assert!(result.changed);
        assert!(!result.lr0_before.read_locked && !result.lr0_before.write_locked);
        assert!(result.lr0.read_locked && result.lr0.write_locked);
        assert_eq!(sim.sent.len(), 5);
        let set = packet_payload(&sim.sent[2], COM_ID, SESSION).unwrap();
        let hex: String = set.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "f8a80000080200000001a80000000600000017f0f201f0f20701f3f20801f3f1f3f1f9f0000000f1"
        );
        assert_eq!(sim.sent[1], sim.sent[3]);
        assert_eq!(
            packet_payload(&sim.sent[4], COM_ID, SESSION).unwrap(),
            &[END_SESSION]
        );
    }

    #[test]
    fn lock_skips_set_when_already_locked_or_when_a_precondition_fails() {
        for (offline, lr0, error) in [
            (true, lr0_reply_with_flags([1, 1], [1, 1]), None),
            (false, unlocked_lr0_reply(), Some("simulated disk online")),
            (
                true,
                lr0_reply_with_flags([0, 1], [0, 0]),
                Some("locking-enable flags"),
            ),
        ] {
            let mut sim = Sim {
                received: [
                    sync_reply(105),
                    lr0,
                    frame(COM_ID, SESSION, &[END_SESSION]).to_vec(),
                ]
                .into(),
                offline,
                ..Default::default()
            };
            let result = set_lr0(
                &mut sim,
                COM_ID,
                HOST,
                Lr0Operation::Lock,
                Zeroizing::new("password".into()),
                &SALT,
            );
            if let Some(error) = error {
                assert!(result.unwrap_err().to_string().contains(error));
            } else {
                let result = result.unwrap();
                assert!(!result.changed);
                assert_eq!(result.lr0_before, result.lr0);
            }
            assert_eq!(sim.sent.len(), 3);
            assert_eq!(
                packet_payload(&sim.sent[2], COM_ID, SESSION).unwrap(),
                &[END_SESSION]
            );
        }
    }

    #[test]
    fn unlock_skips_set_when_lr0_is_already_unlocked() {
        let mut sim = Sim {
            received: [
                sync_reply(105),
                unlocked_lr0_reply(),
                frame(COM_ID, SESSION, &[END_SESSION]).to_vec(),
            ]
            .into(),
            ..Default::default()
        };
        let result = unlock_test(&mut sim).unwrap();
        assert!(!result.changed);
        assert_eq!(result.lr0_before, result.lr0);
        assert_eq!(sim.sent.len(), 3);
        assert_eq!(
            packet_payload(&sim.sent[2], COM_ID, SESSION).unwrap(),
            &[END_SESSION]
        );
    }

    #[test]
    fn unlock_does_not_replay_set_after_a_missing_reply() {
        let mut sim = Sim {
            received: [sync_reply(105), lr0_reply()].into(),
            ..Default::default()
        };
        assert!(
            unlock_test(&mut sim)
                .unwrap_err()
                .to_string()
                .contains("unlock outcome unknown")
        );
        assert_eq!(sim.sent.len(), 3);
    }

    #[test]
    fn rejected_set_closes_the_session_without_another_set_or_get() {
        let refused = frame(
            COM_ID,
            SESSION,
            &[LIST, END_LIST, END_DATA, LIST, 1, 0, 0, END_LIST],
        );
        let mut sim = Sim {
            received: [
                sync_reply(105),
                lr0_reply(),
                refused.to_vec(),
                frame(COM_ID, SESSION, &[END_SESSION]).to_vec(),
            ]
            .into(),
            ..Default::default()
        };
        let error = unlock_test(&mut sim).unwrap_err().to_string();
        assert!(error.contains("SET LR0: NOT_AUTHORIZED"));
        assert_eq!(sim.sent.len(), 4);
        assert_eq!(
            packet_payload(&sim.sent[3], COM_ID, SESSION).unwrap(),
            &[END_SESSION]
        );
    }

    #[test]
    fn unlock_fails_when_readback_still_reports_a_lock_or_changed_policy() {
        for readback in [lr0_reply(), lr0_reply_with_flags([0, 1], [0, 0])] {
            let mut sim = Sim {
                received: [
                    sync_reply(105),
                    lr0_reply(),
                    set_reply(),
                    readback,
                    frame(COM_ID, SESSION, &[END_SESSION]).to_vec(),
                ]
                .into(),
                ..Default::default()
            };
            assert!(
                unlock_test(&mut sim)
                    .unwrap_err()
                    .to_string()
                    .contains("readback differs")
            );
            assert_eq!(sim.sent.len(), 5);
        }
    }

    #[test]
    fn unlock_reports_verified_state_if_closing_fails_after_readback() {
        let mut sim = Sim {
            received: [
                sync_reply(105),
                lr0_reply(),
                set_reply(),
                unlocked_lr0_reply(),
            ]
            .into(),
            ..Default::default()
        };
        assert!(
            unlock_test(&mut sim)
                .unwrap_err()
                .to_string()
                .contains("readback confirmed the unlock")
        );
        assert_eq!(sim.sent.len(), 5);
    }

    #[test]
    fn rejects_invalid_passwords_before_any_io() {
        let mut sim = Sim::default();
        for invalid in [String::new(), "x".repeat(257), "a\0b".into()] {
            assert!(
                read_lr0(
                    &mut sim,
                    COM_ID,
                    HOST,
                    false,
                    Zeroizing::new(invalid),
                    &SALT
                )
                .is_err()
            );
            assert!(sim.sent.is_empty());
        }
    }
}
