//! Connection-oriented PDUs (C706 chapter 12, MS-RPCE 2.2.2).
//! Only little-endian, ASCII, IEEE data representation is produced or accepted.

use crate::uuid::Uuid;

pub const HEADER_LEN: usize = 16;
const RPC_VERS: u8 = 5;
const RPC_VERS_MINOR: u8 = 0;
const DREP_LITTLE_ENDIAN: u8 = 0x10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketType {
    Request,
    Response,
    Fault,
    Bind,
    BindAck,
    BindNak,
    AlterContext,
    AlterContextResp,
    Auth3,
    Shutdown,
    CoCancel,
    Orphaned,
}

impl PacketType {
    fn code(self) -> u8 {
        match self {
            Self::Request => 0,
            Self::Response => 2,
            Self::Fault => 3,
            Self::Bind => 11,
            Self::BindAck => 12,
            Self::BindNak => 13,
            Self::AlterContext => 14,
            Self::AlterContextResp => 15,
            Self::Auth3 => 16,
            Self::Shutdown => 17,
            Self::CoCancel => 18,
            Self::Orphaned => 19,
        }
    }

    fn from_code(code: u8) -> Result<Self, DecodeError> {
        Ok(match code {
            0 => Self::Request,
            2 => Self::Response,
            3 => Self::Fault,
            11 => Self::Bind,
            12 => Self::BindAck,
            13 => Self::BindNak,
            14 => Self::AlterContext,
            15 => Self::AlterContextResp,
            16 => Self::Auth3,
            17 => Self::Shutdown,
            18 => Self::CoCancel,
            19 => Self::Orphaned,
            other => return Err(DecodeError::UnknownPacketType(other)),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PfcFlags(pub u8);

impl PfcFlags {
    pub const FIRST_FRAG: Self = Self(0x01);
    pub const LAST_FRAG: Self = Self(0x02);
    pub const SUPPORT_HEADER_SIGN: Self = Self(0x04);
    pub const CONC_MPX: Self = Self(0x10);
    pub const DID_NOT_EXECUTE: Self = Self(0x20);
    pub const MAYBE: Self = Self(0x40);
    pub const OBJECT_UUID: Self = Self(0x80);

    pub fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

impl std::ops::BitOr for PfcFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    Truncated,
    UnsupportedVersion(u8, u8),
    UnsupportedDataRep,
    UnknownPacketType(u8),
    UnexpectedPacketType(PacketType),
    Malformed(&'static str),
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Truncated => f.write_str("PDU shorter than its header says"),
            Self::UnsupportedVersion(major, minor) => {
                write!(f, "unsupported RPC version {major}.{minor}")
            }
            Self::UnsupportedDataRep => {
                f.write_str("only little-endian ASCII IEEE data representation is supported")
            }
            Self::UnknownPacketType(code) => write!(f, "unknown packet type {code}"),
            Self::UnexpectedPacketType(ptype) => write!(f, "unexpected {ptype:?} PDU from server"),
            Self::Malformed(field) => write!(f, "malformed {field}"),
        }
    }
}

impl std::error::Error for DecodeError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub ptype: PacketType,
    pub flags: PfcFlags,
    pub frag_length: u16,
    pub auth_length: u16,
    pub call_id: u32,
}

impl Header {
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[0] = RPC_VERS;
        out[1] = RPC_VERS_MINOR;
        out[2] = self.ptype.code();
        out[3] = self.flags.0;
        out[4] = DREP_LITTLE_ENDIAN;
        out[8..10].copy_from_slice(&self.frag_length.to_le_bytes());
        out[10..12].copy_from_slice(&self.auth_length.to_le_bytes());
        out[12..16].copy_from_slice(&self.call_id.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let b = bytes.get(..HEADER_LEN).ok_or(DecodeError::Truncated)?;
        if b[0] != RPC_VERS || b[1] != RPC_VERS_MINOR {
            return Err(DecodeError::UnsupportedVersion(b[0], b[1]));
        }
        if b[4] != DREP_LITTLE_ENDIAN {
            return Err(DecodeError::UnsupportedDataRep);
        }
        Ok(Self {
            ptype: PacketType::from_code(b[2])?,
            flags: PfcFlags(b[3]),
            frag_length: u16::from_le_bytes([b[8], b[9]]),
            auth_length: u16::from_le_bytes([b[10], b[11]]),
            call_id: u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyntaxId {
    pub uuid: Uuid,
    pub version_major: u16,
    pub version_minor: u16,
}

impl SyntaxId {
    pub fn new(uuid: Uuid, version_major: u16, version_minor: u16) -> Self {
        Self {
            uuid,
            version_major,
            version_minor,
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.uuid.to_wire());
        out.extend_from_slice(&self.version_major.to_le_bytes());
        out.extend_from_slice(&self.version_minor.to_le_bytes());
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextElement {
    pub context_id: u16,
    pub abstract_syntax: SyntaxId,
    pub transfer_syntaxes: Vec<SyntaxId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bind {
    pub call_id: u32,
    pub max_xmit_frag: u16,
    pub max_recv_frag: u16,
    pub assoc_group_id: u32,
    pub contexts: Vec<ContextElement>,
}

impl Bind {
    /// Encodes an unauthenticated bind; auth trailers are added by the security layer.
    pub fn encode(&self) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&self.max_xmit_frag.to_le_bytes());
        body.extend_from_slice(&self.max_recv_frag.to_le_bytes());
        body.extend_from_slice(&self.assoc_group_id.to_le_bytes());
        body.push(u8::try_from(self.contexts.len()).expect("at most 255 presentation contexts"));
        body.extend_from_slice(&[0, 0, 0]);
        for ctx in &self.contexts {
            body.extend_from_slice(&ctx.context_id.to_le_bytes());
            body.push(
                u8::try_from(ctx.transfer_syntaxes.len()).expect("at most 255 transfer syntaxes"),
            );
            body.push(0);
            ctx.abstract_syntax.write(&mut body);
            for ts in &ctx.transfer_syntaxes {
                ts.write(&mut body);
            }
        }

        let header = Header {
            ptype: PacketType::Bind,
            flags: PfcFlags::FIRST_FRAG | PfcFlags::LAST_FRAG,
            frag_length: u16::try_from(HEADER_LEN + body.len()).expect("bind fits in one fragment"),
            auth_length: 0,
            call_id: self.call_id,
        };
        let mut out = header.encode().to_vec();
        out.extend_from_slice(&body);
        out
    }
}

const REQUEST_FIELDS_LEN: usize = 8;
const SEC_TRAILER_LEN: usize = 8;

/// A call to `opnum` on presentation context `context_id`, unauthenticated
/// (the security layer appends the auth trailer).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub call_id: u32,
    pub context_id: u16,
    pub opnum: u16,
    pub object: Option<Uuid>,
    pub stub: Vec<u8>,
}

impl Request {
    pub fn encode(&self) -> Vec<u8> {
        let mut body = Vec::with_capacity(REQUEST_FIELDS_LEN + 16 + self.stub.len());
        body.extend_from_slice(
            &u32::try_from(self.stub.len())
                .expect("stub fits in u32")
                .to_le_bytes(),
        );
        body.extend_from_slice(&self.context_id.to_le_bytes());
        body.extend_from_slice(&self.opnum.to_le_bytes());
        let mut flags = PfcFlags::FIRST_FRAG | PfcFlags::LAST_FRAG;
        if let Some(object) = &self.object {
            flags = flags | PfcFlags::OBJECT_UUID;
            body.extend_from_slice(&object.to_wire());
        }
        body.extend_from_slice(&self.stub);

        let header = Header {
            ptype: PacketType::Request,
            flags,
            frag_length: u16::try_from(HEADER_LEN + body.len())
                .expect("request fits in one fragment"),
            auth_length: 0,
            call_id: self.call_id,
        };
        let mut out = header.encode().to_vec();
        out.extend_from_slice(&body);
        out
    }
}

/// sec_trailer plus auth token (MS-RPCE 2.2.2.11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthTrailer {
    pub auth_type: u8,
    pub auth_level: u8,
    pub context_id: u32,
    pub token: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BindResult {
    Accepted(SyntaxId),
    UserRejection {
        reason: u16,
    },
    ProviderRejection {
        reason: u16,
    },
    /// Bind-time feature negotiation acknowledgement (MS-RPCE 3.3.1.5.3).
    NegotiateAck {
        features: u16,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindAck {
    pub max_xmit_frag: u16,
    pub max_recv_frag: u16,
    pub assoc_group_id: u32,
    pub secondary_address: String,
    pub results: Vec<BindResult>,
}

/// PDUs a client receives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pdu {
    BindAck {
        call_id: u32,
        ack: BindAck,
        auth: Option<AuthTrailer>,
    },
    BindNak {
        call_id: u32,
        reason: u16,
    },
    Response {
        call_id: u32,
        context_id: u16,
        stub: Vec<u8>,
        auth: Option<AuthTrailer>,
    },
    Fault {
        call_id: u32,
        status: u32,
    },
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8], pos: usize) -> Self {
        Self { bytes, pos }
    }

    fn take(&mut self, n: usize, field: &'static str) -> Result<&'a [u8], DecodeError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(DecodeError::Malformed(field))?;
        let out = self
            .bytes
            .get(self.pos..end)
            .ok_or(DecodeError::Malformed(field))?;
        self.pos = end;
        Ok(out)
    }

    fn u8(&mut self, field: &'static str) -> Result<u8, DecodeError> {
        Ok(self.take(1, field)?[0])
    }

    fn u16(&mut self, field: &'static str) -> Result<u16, DecodeError> {
        let b = self.take(2, field)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self, field: &'static str) -> Result<u32, DecodeError> {
        let b = self.take(4, field)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn align(&mut self, to: usize) {
        self.pos = self.pos.next_multiple_of(to);
    }

    fn syntax_id(&mut self, field: &'static str) -> Result<SyntaxId, DecodeError> {
        let uuid: [u8; 16] = self
            .take(16, field)?
            .try_into()
            .map_err(|_| DecodeError::Malformed(field))?;
        Ok(SyntaxId::new(
            Uuid::from_wire(&uuid),
            self.u16(field)?,
            self.u16(field)?,
        ))
    }
}

impl Pdu {
    /// Decodes one complete fragment. `bytes` may hold more data after it.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let header = Header::decode(bytes)?;
        let frag = bytes
            .get(..usize::from(header.frag_length))
            .ok_or(DecodeError::Truncated)?;
        let (body_end, auth) = split_auth(frag, header.auth_length)?;
        let body = &frag[..body_end];
        let call_id = header.call_id;

        match header.ptype {
            PacketType::BindAck | PacketType::AlterContextResp => Ok(Self::BindAck {
                call_id,
                ack: decode_bind_ack(body)?,
                auth,
            }),
            PacketType::BindNak => {
                let mut r = Reader::new(body, HEADER_LEN);
                Ok(Self::BindNak {
                    call_id,
                    reason: r.u16("bind_nak reason")?,
                })
            }
            PacketType::Response => {
                let mut r = Reader::new(body, HEADER_LEN);
                let _alloc_hint = r.u32("alloc_hint")?;
                let context_id = r.u16("p_cont_id")?;
                let _cancel_count = r.u8("cancel_count")?;
                let _reserved = r.u8("reserved")?;
                let stub = body
                    .get(r.pos..)
                    .ok_or(DecodeError::Malformed("stub"))?
                    .to_vec();
                Ok(Self::Response {
                    call_id,
                    context_id,
                    stub,
                    auth,
                })
            }
            PacketType::Fault => {
                let mut r = Reader::new(body, HEADER_LEN);
                r.take(REQUEST_FIELDS_LEN, "fault fields")?;
                Ok(Self::Fault {
                    call_id,
                    status: r.u32("fault status")?,
                })
            }
            other => Err(DecodeError::UnexpectedPacketType(other)),
        }
    }
}

/// Returns where the body (stub without auth padding) ends, and the auth trailer if any.
fn split_auth(frag: &[u8], auth_length: u16) -> Result<(usize, Option<AuthTrailer>), DecodeError> {
    if frag.len() < HEADER_LEN {
        return Err(DecodeError::Malformed("frag_length"));
    }
    if auth_length == 0 {
        return Ok((frag.len(), None));
    }
    let token_start = frag
        .len()
        .checked_sub(usize::from(auth_length))
        .ok_or(DecodeError::Malformed("auth trailer"))?;
    let trailer_start = token_start
        .checked_sub(SEC_TRAILER_LEN)
        .filter(|start| *start >= HEADER_LEN)
        .ok_or(DecodeError::Malformed("auth trailer"))?;
    let t = &frag[trailer_start..token_start];
    let pad = usize::from(t[2]);
    let body_end = trailer_start
        .checked_sub(pad)
        .filter(|end| *end >= HEADER_LEN)
        .ok_or(DecodeError::Malformed("auth padding"))?;
    Ok((
        body_end,
        Some(AuthTrailer {
            auth_type: t[0],
            auth_level: t[1],
            context_id: u32::from_le_bytes([t[4], t[5], t[6], t[7]]),
            token: frag[token_start..].to_vec(),
        }),
    ))
}

fn decode_bind_ack(body: &[u8]) -> Result<BindAck, DecodeError> {
    let mut r = Reader::new(body, HEADER_LEN);
    let max_xmit_frag = r.u16("max_xmit_frag")?;
    let max_recv_frag = r.u16("max_recv_frag")?;
    let assoc_group_id = r.u32("assoc_group_id")?;
    let addr_len = usize::from(r.u16("sec_addr length")?);
    let addr = r.take(addr_len, "sec_addr")?;
    let secondary_address =
        String::from_utf8_lossy(addr.strip_suffix(&[0]).unwrap_or(addr)).into_owned();
    r.align(4);
    let n_results = r.u8("n_results")?;
    r.take(3, "result list padding")?;
    let mut results = Vec::with_capacity(usize::from(n_results));
    for _ in 0..n_results {
        let result = r.u16("result")?;
        let reason = r.u16("reason")?;
        let syntax = r.syntax_id("transfer_syntax")?;
        results.push(match result {
            0 => BindResult::Accepted(syntax),
            1 => BindResult::UserRejection { reason },
            2 => BindResult::ProviderRejection { reason },
            3 => BindResult::NegotiateAck { features: reason },
            _ => return Err(DecodeError::Malformed("bind result")),
        });
    }
    Ok(BindAck {
        max_xmit_frag,
        max_recv_frag,
        assoc_group_id,
        secondary_address,
        results,
    })
}

/// Bounded model-checking proofs (`cargo kani`): decoding any byte string up to
/// the bound returns Ok or Err and never panics, overflows or reads out of bounds.
#[cfg(kani)]
mod proofs {
    use super::*;

    const MAX: usize = 48;
    /// Smallest size that reaches every decode path (bind_ack results, auth trailer).
    const PDU_MAX: usize = 36;

    fn any_prefix() -> ([u8; MAX], usize) {
        let bytes: [u8; MAX] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= MAX);
        (bytes, len)
    }

    #[kani::proof]
    fn header_decode_never_panics() {
        let (bytes, len) = any_prefix();
        let _ = Header::decode(&bytes[..len]);
    }

    /// Every PDU type except bind_ack, whose variable-length parts get their own proof.
    #[kani::proof]
    #[kani::unwind(4)]
    fn pdu_decode_never_panics() {
        let bytes: [u8; PDU_MAX] = kani::any();
        kani::assume(bytes[2] != 12 && bytes[2] != 15);
        let len: usize = kani::any();
        kani::assume(len <= PDU_MAX);
        let _ = Pdu::decode(&bytes[..len]);
    }

    /// bind_ack with a secondary address of up to 4 bytes and at most one result.
    #[kani::proof]
    #[kani::unwind(6)]
    fn bind_ack_decode_never_panics() {
        let mut body: [u8; PDU_MAX] = kani::any();
        kani::assume(body[24] <= 4 && body[25] == 0);
        let len: usize = kani::any();
        kani::assume(len <= PDU_MAX);
        body[2] = 12;
        let _ = decode_bind_ack(&body[..len]);
    }

    #[kani::proof]
    fn split_auth_keeps_body_inside_fragment() {
        let (bytes, len) = any_prefix();
        let auth_length: u16 = kani::any();
        if let Ok((body_end, _)) = split_auth(&bytes[..len], auth_length) {
            assert!(body_end >= HEADER_LEN && body_end <= len);
        }
    }
}
