pub enum Operation {
    DecompressLzma,
    DecompressLz4Block(usize /*output size */),
    DecompressLz4Frame,

    // writes are final operations
    Write(String /* name */),
    WriteSparse(String /* name */),
    WriteLzo(String /* name */),
}

pub fn parse_number(s: &str) -> Option<usize> {
    if let Some(hex_str) = s.strip_prefix("0x") {
        usize::from_str_radix(hex_str, 16).ok()
    } else {
        usize::from_str_radix(s, 16).ok()
    }
}
