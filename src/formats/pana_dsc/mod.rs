mod include;
mod mt19937_crypto;
mod p_aes;
use std::any::Any;
use crate::AppContext;
use crate::utils::aes::decrypt_aes128_cbc_nopad;
use crate::utils::global::opt_dump_dec_hdr;

use std::path::Path;
use std::fs::{self, OpenOptions};
use std::io::{Cursor, Seek, Write};
use binrw::BinReaderExt;
use sha2::{Digest, Sha256};

use crate::utils::common;
use include::*;
use mt19937_crypto::decrypt_mt19937;
use p_aes::decrypt_aes128_cbc_5rounds;

pub fn is_pana_dsc_file(app_ctx: &AppContext) -> Result<Option<Box<dyn Any>>, Box<dyn std::error::Error>> {
    let file = match app_ctx.file() {Some(f) => f, None => return Ok(None)};

    let upd_magic = common::read_file(&file, 0, 4)?;
    if upd_magic == b"UPD\x00" {   //i wouldnt be suprised if something else uses the same magic
        Ok(Some(Box::new(())))
    } else {
        Ok(None)
    }
}

pub fn extract_pana_dsc(app_ctx: &AppContext, _ctx: Box<dyn Any>) -> Result<(), Box<dyn std::error::Error>> {
    let mut file = app_ctx.file().ok_or("Extractor expected file")?;

    let hdr: Header = file.read_le()?;
    println!("File info -\nFormat ver: 0x{:x}\nModel: {}\nVersion: {}\nHash mode: {}\nEnc mode: {}\nPayload size: {}",
            hdr.format_ver, hdr.model(), hdr.version_str(), hdr.hash_mode, hdr.enc_mode, hdr.payload_size);
    
    if hdr.format_ver == 0x101 {    //format v1
		let aes_iv: [u8;16] = common::read_file(&mut file, 0x80, 16)?.as_slice().try_into()?;
		let mut payload_data = common::read_file(&mut file, hdr.payload_offset.into(), hdr.payload_size as usize)?;
	
		if hdr.enc_mode == 1 {          //custom PRNG based
			let mt19937_key: [u8;16] = app_ctx.keys.get_key_as_arr::<16>("PANA_DSC_ENC1",0)?;
			payload_data = decrypt_mt19937(&payload_data, &mt19937_key);
			if !payload_data.starts_with(&hdr.model_bytes) {    //the inner header's model(first 0x10) must be the same as outer's
				return Err("decryption error".into());
			}
		} else if hdr.enc_mode == 2 {       //AES
			//try all keys, dont like matching by model
			let mut dec = false;
			for (name, keys) in app_ctx.keys.get_collection("PANA_DSC_ENC2")? {
				let aes_key: [u8;16] = keys.first().unwrap().as_slice().try_into()?;
				//decrypt first 16 bytes, tthe inner header's model(first 0x10) must be the same as outer's
				let dec_m = decrypt_aes128_cbc_nopad(&payload_data[..16], &aes_key, &aes_iv)?;
				if dec_m == hdr.model_bytes {
					println!("\nDecrypting data, using AES key {}...", name);
					//decrypt all data
					payload_data = decrypt_aes128_cbc_nopad(&payload_data, &aes_key, &aes_iv)?;
					dec = true;
					break
				}
			}
			if !dec {
				return Err("no matching AES key found".into());
			} 
		} else {
			return Err("unsupported encryption mode".into());
		}
	
		let mut data_rdr = Cursor::new(&payload_data);
		let inner_hdr: InnerHeader = data_rdr.read_le()?;
		opt_dump_dec_hdr(&app_ctx, &payload_data[..inner_hdr.in_payload_offset as usize], "inner_hdr_list")?;
	
		data_rdr.set_position(inner_hdr.in_header_size.into()); 
		//at list
		let entry_count: u32 = data_rdr.read_le()?;
		println!("Entry count: {}", entry_count);
	
		for i in 0..entry_count {
			let entry: ListEntry = data_rdr.read_le()?;
			println!("\n({}/{}) - {}, Offset: {}, Size: {}, Flash offset: {}", 
				i+1, entry_count, entry.name(), entry.offset, entry.size, entry.flash_offset);
	
			let data = &payload_data[entry.offset as usize..(entry.offset as usize + entry.size as usize)];
	
			fs::create_dir_all(&app_ctx.output_dir)?;
			let output_path = Path::new(&app_ctx.output_dir).join(format!("{}.bin", entry.name()));
			let mut out_file = OpenOptions::new().write(true).create(true).open(output_path)?;
			out_file.write_all(&data)?;
			println!("- Saved file!");
		}

    } else if hdr.format_ver == 0x200 { //format v2
        if hdr.enc_mode != 3 {
            return Err("unsupported encryption mode".into());
        }

        file.seek(std::io::SeekFrom::Start(hdr.payload_offset.into()))?;
        let inner: V2Inner = file.read_le()?;
        println!("Entry count: {}", inner.entry_count);

        let mut aes_key: Option<[u8;16]> = None;

        //stupid key finding ; find smallest encrypted entry 
        println!("\nTrying to find key...");
        let smallest = inner.entries.iter().filter(|entry| entry.is_encrypted()).min_by_key(|entry| entry.size);
        if let Some(entry) = smallest {
            //println!("smallest: {}, size={}", entry.name(), entry.size);
            let data = common::read_file(&mut file, (hdr.payload_offset + entry.offset).into(), entry.size as usize)?;

            for (name, keys) in app_ctx.keys.get_collection("PANA_DSC_ENC3")? {
                let key: [u8;16] = keys.first().unwrap().as_slice().try_into()?;
                let dec = decrypt_aes128_cbc_5rounds(&data, &key, &entry.iv);
                //check sha256 of the decrypted entry
                let calc_sum: [u8;32] = Sha256::digest(&dec).into();
                if calc_sum == entry.hash {
                    println!("Using AES key {}", name);
                    aes_key = Some(key);
                    break
                }
            }
        }
        //also, if not found smallest, then no entries are encrypted, so no key is needed.
        if aes_key.is_none() {
            println!("[!] No matching AES key found. Encrypted entries will not be extracted.");
        }

        for (i, entry) in inner.entries.iter().enumerate() {
            println!("\n({}/{}) - {}, Offset: {}, Size: {}, Flash offset: {} {}", 
				i+1, inner.entry_count, entry.name(), entry.offset, entry.size, entry.flash_offset, if entry.is_encrypted() {"[ENCRYPTED]"} else {""});

            let mut data = common::read_file(&mut file, (hdr.payload_offset + entry.offset).into(), entry.size as usize)?;
            if entry.is_encrypted() {
                if let Some(key) = aes_key {
                    println!("- Decrypting data...");
                    data = decrypt_aes128_cbc_5rounds(&data, &key, &entry.iv);
                } else {
                    println!("- [!] Cannot decrypt data since no matching key was found, skipping...");
                    continue;
                }
            }
            
            fs::create_dir_all(&app_ctx.output_dir)?;
			let output_path = Path::new(&app_ctx.output_dir).join(format!("{}.bin", entry.name()));
			let mut out_file = OpenOptions::new().write(true).create(true).open(output_path)?;
			out_file.write_all(&data)?;
			println!("-- Saved file!");
        }

    } else {
        return Err("unsupported format version".into())
    }

    Ok(())

}