use binrw::BinRead;

#[derive(BinRead)]
pub struct Header {
    _id: [u8;16],
    _cookie: [u8;16],
    pub update_type: u8,
    _unk: [u8;15],
    pub content_key: [u8;16],
    pub entries: [u32; 32],
}

//boot image
#[derive(BinRead)]
pub struct ImageSection {
    pub magic: u16,     //0xDB8E
    _header_checksum: u16,
    pub compressed_size: u32,
    pub decompressed_size: u32,
    _image_checksum: u32,
}

pub fn is_compressed_image(data: &[u8]) -> bool {
    if data.len() < 32 {
        return false;
    }
    if !data.starts_with(b"\xDB\x8E") {
        return false;
    }
    //main header doesnt seem to use valid checksum
    if data[16..32].iter().fold(0u8, |a, &b| a ^b) != 0 { //check if 0(checksum is xor, so it will xor out to 0)
        return false;
    }

    true
}