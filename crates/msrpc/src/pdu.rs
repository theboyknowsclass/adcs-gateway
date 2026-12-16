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
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Truncated => f.write_str("PDU shorter than its header says"),
            Self::UnsupportedVersion(major, minor) => write!(f, "unsupported RPC version {major}.{minor}"),
            Self::UnsupportedDataRep => f.write_str("only little-endian ASCII IEEE data representation is supported"),
            Self::UnknownPacketType(code) => write!(f, "unknown packet type {code}"),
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
        Self { uuid, version_major, version_minor }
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
            body.push(u8::try_from(ctx.transfer_syntaxes.len()).expect("at most 255 transfer syntaxes"));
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
