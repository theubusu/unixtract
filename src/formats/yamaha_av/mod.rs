mod include;
use std::any::Any;
use crate::AppContext;
use crate::utils::aes::decrypt_aes128_cbc_nopad;
use crate::utils::compression::decompress_zlib;

use std::path::{Path, PathBuf};
use std::fs::{self, OpenOptions};
use std::io::{Cursor, Seek, Write};
use binrw::BinReaderExt;

use crate::utils::common;
use include::*;

struct YamahaAvCtx {
    name: String,
    key: [u8;16],
    iv: [u8;16],
}

pub fn is_yamaha_av_file(app_ctx: &AppContext) -> Result<Option<Box<dyn Any>>, Box<dyn std::error::Error>> {
    let file = match app_ctx.file() {Some(f) => f, None => return Ok(None)};
    let enc_id = common::read_file(&file, 0, 16)?;

    for (name, keys) in app_ctx.keys.get_collection("YAMAHA_AV")? {
        let key: [u8;16] = keys[0].as_slice().try_into()?;
        let iv: [u8;16] = keys[1].as_slice().try_into()?;

        let dec_id = decrypt_aes128_cbc_nopad(&enc_id, &key, &iv)?;
        if dec_id == keys[2] { //id
            return Ok(Some(Box::new(YamahaAvCtx {name: name.to_string(), key, iv})));
        }
    }
    Ok(None)
}

pub fn extract_yamaha_av(app_ctx: &AppContext, ctx: Box<dyn Any>) -> Result<(), Box<dyn std::error::Error>> {
    let mut file = app_ctx.file().ok_or("Extractor expected file")?;
    let ctx = ctx.downcast::<YamahaAvCtx>().expect("Missing context");

    let mut hdr_d = common::read_exact(&mut file, 0x400)?;
    hdr_d = decrypt_aes128_cbc_nopad(&hdr_d, &ctx.key, &ctx.iv)?;
    let hdr: Header = Cursor::new(hdr_d).read_le()?;
    let entry_count = hdr.entries.iter().filter(|&&s| s>0).count();

    println!("File info - \nKey name: {}\nUpdate type: {}\nEntry count: {}\nContent key: {}", ctx.name, hdr.update_type, entry_count, hex::encode(hdr.content_key));
    if hdr.update_type != 5 {
        return Err("Unsupported update type".into());
    }

    let mut e_i = 0;
    for size in hdr.entries {
        if size == 0 {
            continue
        }
        let pad_size  = ((size + 1023) / 1024) * 1024;
        println!("\n({}/{}) - Size: {} ({})", e_i+1, entry_count, size, pad_size);

        let mut data = common::read_exact(&mut file, pad_size as usize)?;
        data = decrypt_aes128_cbc_nopad(&data, &hdr.content_key, &ctx.iv)?;

        fs::create_dir_all(&app_ctx.output_dir)?;
        let output_path = Path::new(&app_ctx.output_dir).join(format!("{}.bin", e_i+1));
        let mut out_file = OpenOptions::new().write(true).create(true).open(output_path)?;
        data.truncate(size as usize);
        out_file.write_all(&data)?;

        println!("- Saved file!");
        e_i +=1;

        //check compressed image
        if is_compressed_image(&data) {
            println!("-- Extracting compressed image...");
            extract_compressed_image(&data, &app_ctx.output_dir, e_i)?;
        }
    }

    Ok(())
}

fn extract_compressed_image(data: &[u8], output_dir: &PathBuf, i: usize) -> Result<(), Box<dyn std::error::Error>> {
    let outer_hdr: ImageSection = Cursor::new(&data).read_be()?;
    if outer_hdr.magic != 0xDB8E {
        return Err("invalid outer header magic".into());
    }
    println!("[img] image size: {}", outer_hdr.compressed_size);
    let mut img_data = data[0x10..0x10+outer_hdr.decompressed_size as usize].to_vec();
    //byteswap the data
    for chunk in img_data.chunks_exact_mut(4) {
        chunk.reverse();
    }
    let mut img_rdr = Cursor::new(img_data);
    let mut part_i = 0;
    let mut section_i = 0;
    let mut part_data: Vec<u8> = Vec::new();

    while img_rdr.stream_position()? < outer_hdr.decompressed_size as u64 {
        let section_hdr: ImageSection = img_rdr.read_be()?;
        if section_hdr.magic == 0xAAAA && section_hdr.decompressed_size == 0xAAAAAAAA { //break
            //part ends here
            let output_path = Path::new(output_dir).join(format!("{}_{}.bin", i, part_i+1));
            let mut out_file = OpenOptions::new().write(true).create(true).open(output_path)?;
            out_file.write_all(&part_data)?;
            part_data = Vec::new();
            section_i = 0;
            part_i += 1;
            continue;
        } else if section_hdr.magic != 0xDB8E {
            return Err("invalid inner section header magic".into());
        }
        println!("[img] part #{}, s #{}, comp.size: {}, decomp.size: {}", 
                part_i+1, section_i +1, section_hdr.compressed_size, section_hdr.decompressed_size);
        let pad_size  = ((section_hdr.compressed_size as usize + 3) / 4) * 4;   //padded to multiple of 4
        let mut section_data = common::read_exact(&mut img_rdr, pad_size)?;
        section_data = decompress_zlib(&section_data)?;
        part_data.extend_from_slice(&section_data);
        section_i += 1;
    }

    Ok(())
}