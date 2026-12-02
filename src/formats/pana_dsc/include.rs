use binrw::BinRead;
use crate::utils::common;

#[derive(BinRead)]
pub struct Header {
    _magic: [u8;4],     //b"UPD\x00"
    _header_size: u32,
    pub format_ver: u32,
    pub model_bytes: [u8;16],
    _platform_code: u16,
    pub version: u16,
    _u1: u32,
    _build_rev: u32,        //minute,hour,day,month
    _u2: u32,
    pub hash_mode: u32,
    _u3: u32,
    pub enc_mode: u32,
    pub payload_offset: u32,
    pub payload_size: u32,

    //for v1 - [u8;16] md5
    //for v2 - u32 crc32
}
impl Header {
    pub fn model(&self) -> String {
        common::string_from_bytes(&self.model_bytes)
    }
    pub fn version_str(&self) -> String {
        format!("{:x}.{:x}", self.version >> 8, self.version & 0xff)
    }
}

#[derive(BinRead)]
pub struct InnerHeader {
    _model_bytes: [u8;16],
    _platform_code: u16,
    _version: u16,
    _u1: u32,
    _build_rev: u32,    
    _u2: u32,
    pub in_header_size: u32,
    _in_list_size: u32,
    pub in_payload_offset: u32,
    _in_payload_size: u32,
}

#[derive(BinRead)]
pub struct ListEntry {
    name_bytes: [u8;12],
    pub offset: u32,
    pub size: u32,
    pub flash_offset: u32,
}
impl ListEntry {
    pub fn name(&self) -> String {
        common::string_from_bytes(&self.name_bytes)
    }
}


// v2
#[derive(BinRead)]
pub struct V2Inner {
    _brand_magic: [u8;32],       // "panasonic"
    _signature: [u8;64],
    _pad: [u8;64],
    _i_hdr: Header,             //same as outer, for sign
    _i_offset: u32,
    _i_size: u32,
    pub entry_count: u32,
    #[br(count=entry_count)] pub entries: Vec<V2ListEntry>,
}

#[derive(BinRead)]
pub struct V2ListEntry {
    name_bytes: [u8;12],
    pub offset: u32,
    pub size: u32,
    pub flash_offset: u32,
    pub flags: u32,
    pub hash: [u8;32],      //sha256
    pub iv: [u8;16],
    _pad: [u8;16],
}
impl V2ListEntry {
    pub fn name(&self) -> String {
        common::string_from_bytes(&self.name_bytes)
    }
    pub fn is_encrypted(&self) -> bool {
        return self.flags & 1 != 0
    }
}