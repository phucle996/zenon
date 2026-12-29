use zenon_core::{Lsn, PAGE_SIZE, PageId, Result, TabletId, ZenonError, crc32c, crc32c_append};

const _: () = assert!(PAGE_SIZE == 16_384);

pub const PAGE_MAGIC: u32 = 0x5A50_4147;
pub const PAGE_VERSION: u8 = 1;
pub const PAGE_HEADER_SIZE: usize = 64;
pub const PAGE_PAYLOAD_MAX: usize = PAGE_SIZE - PAGE_HEADER_SIZE;
pub const PAGE_FLAG_ALL_VISIBLE: u16 = 1 << 0;

const CRC_OFFSET: usize = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PageKind {
    HotRowLeaf = 1,
    HotRowInternal = 2,
    ColdPaxLeaf = 3,
    UndoPage = 4,
}

impl PageKind {
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::HotRowLeaf),
            2 => Some(Self::HotRowInternal),
            3 => Some(Self::ColdPaxLeaf),
            4 => Some(Self::UndoPage),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageHeader {
    pub magic: u32,
    pub page_id: PageId,
    pub tablet_id: TabletId,
    pub page_kind: PageKind,
    pub lsn: Lsn,
    pub row_count: u32,
    pub payload_len: u32,
    pub flags: u16,
    pub crc32c: u32,
}

impl PageHeader {
    #[inline]
    pub const fn new(
        page_id: PageId,
        tablet_id: TabletId,
        page_kind: PageKind,
        lsn: Lsn,
        row_count: u32,
        payload_len: u32,
        flags: u16,
    ) -> Self {
        Self {
            magic: PAGE_MAGIC,
            page_id,
            tablet_id,
            page_kind,
            lsn,
            row_count,
            payload_len,
            flags,
            crc32c: 0,
        }
    }

    #[inline(always)]
    pub const fn is_all_visible(&self) -> bool {
        (self.flags & PAGE_FLAG_ALL_VISIBLE) != 0
    }

    pub fn write_to(&self, page: &mut [u8; PAGE_SIZE]) {
        page[0..4].copy_from_slice(&self.magic.to_le_bytes());
        page[4] = PAGE_VERSION;
        page[5] = self.page_kind as u8;
        page[6..8].copy_from_slice(&self.flags.to_le_bytes());
        page[8..16].copy_from_slice(&self.page_id.0.to_le_bytes());
        page[16..24].copy_from_slice(&self.tablet_id.0.to_le_bytes());
        page[24..32].copy_from_slice(&self.lsn.0.to_le_bytes());
        page[32..36].copy_from_slice(&self.row_count.to_le_bytes());
        page[36..40].copy_from_slice(&self.payload_len.to_le_bytes());
        page[40..CRC_OFFSET].fill(0);
        page[CRC_OFFSET..PAGE_HEADER_SIZE].copy_from_slice(&self.crc32c.to_le_bytes());
    }

    pub fn read_from(page: &[u8; PAGE_SIZE]) -> Result<Self> {
        let magic = u32::from_le_bytes([page[0], page[1], page[2], page[3]]);
        if magic != PAGE_MAGIC {
            return Err(ZenonError::Corruption("invalid page magic".into()));
        }
        if page[4] != PAGE_VERSION {
            return Err(ZenonError::Corruption("unsupported page version".into()));
        }
        let Some(page_kind) = PageKind::from_u8(page[5]) else {
            return Err(ZenonError::Corruption("invalid page kind".into()));
        };
        let flags = u16::from_le_bytes([page[6], page[7]]);
        let page_id = PageId(u64::from_le_bytes(page[8..16].try_into().unwrap()));
        let tablet_id = TabletId(u64::from_le_bytes(page[16..24].try_into().unwrap()));
        let lsn = Lsn(u64::from_le_bytes(page[24..32].try_into().unwrap()));
        let row_count = u32::from_le_bytes(page[32..36].try_into().unwrap());
        let payload_len = u32::from_le_bytes(page[36..40].try_into().unwrap());
        if payload_len as usize > PAGE_PAYLOAD_MAX {
            return Err(ZenonError::Corruption(
                "page payload length overflow".into(),
            ));
        }
        if page[40..CRC_OFFSET].iter().any(|&b| b != 0) {
            return Err(ZenonError::Corruption(
                "non-zero reserved page header bytes".into(),
            ));
        }
        let crc = u32::from_le_bytes(page[CRC_OFFSET..PAGE_HEADER_SIZE].try_into().unwrap());
        Ok(Self {
            magic,
            page_id,
            tablet_id,
            page_kind,
            lsn,
            row_count,
            payload_len,
            flags,
            crc32c: crc,
        })
    }
}

#[inline]
pub fn seal_checksum(page: &mut [u8; PAGE_SIZE]) -> u32 {
    let crc = crc32c_append(crc32c(&page[..CRC_OFFSET]), &page[PAGE_HEADER_SIZE..]);
    page[CRC_OFFSET..PAGE_HEADER_SIZE].copy_from_slice(&crc.to_le_bytes());
    crc
}

#[inline]
pub fn verify_checksum(page: &[u8; PAGE_SIZE]) -> Result<PageHeader> {
    let header = PageHeader::read_from(page)?;
    let calc = crc32c_append(crc32c(&page[..CRC_OFFSET]), &page[PAGE_HEADER_SIZE..]);
    if calc != header.crc32c {
        return Err(ZenonError::Corruption("page crc32c mismatch".into()));
    }
    Ok(header)
}
