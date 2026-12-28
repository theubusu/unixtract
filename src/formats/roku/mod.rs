use std::any::Any;
use crate::{AppContext, InputTarget};
pub mod aimage;

use std::fs::{self, File, OpenOptions};
use std::path::Path;
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use tar::Archive;

use crate::utils::common;
use crate::utils::aes::{decrypt_aes128_cbc_nopad, decrypt_aes128_cbc_pcks7};
use aimage::{is_aimage_file, extract_aimage};

pub fn is_roku_file(app_ctx: &AppContext) -> Result<Option<Box<dyn Any>>, Box<dyn std::error::Error>> {
    let file = match app_ctx.file() {Some(f) => f, None => return Ok(None)};

    let header = common::read_file(&file, 0, 32)?;
    let file_key= app_ctx.keys.get_key_as_arr::<16>("ROKU_FILE_KEY", 0)?;
    let try_decrypt_header = decrypt_aes128_cbc_nopad(&header, &file_key, &[0x00; 16])?;

    if try_decrypt_header.starts_with(b"manifest\x00\x00\x00\x00\x00\x00\x00\x00") {
        Ok(Some(Box::new(())))
    } else {
        Ok(None)
    }
}

pub fn extract_roku(app_ctx: &AppContext, _ctx: Box<dyn Any>) -> Result<(), Box<dyn std::error::Error>> {
    let mut file = app_ctx.file().ok_or("Extractor expected file")?;

    let mut encrypted_data = Vec::new();
    file.read_to_end(&mut encrypted_data)?;

    println!("\nDecrypting...\n");
    let file_key= app_ctx.keys.get_key_as_arr::<16>("ROKU_FILE_KEY", 0)?;
    let tar_data = decrypt_aes128_cbc_pcks7(&encrypted_data, &file_key, &[0x00; 16])?;
    let tar_reader = Cursor::new(tar_data);
    let mut tar_archive = Archive::new(tar_reader);

    for entry_result in tar_archive.entries()? {
        let mut entry = entry_result?;
        let path = entry.path()?.to_string_lossy().into_owned();
        
        let mut contents = Vec::new();
        entry.read_to_end(&mut contents)?;

        if path == "manifest" {
            let size = entry.header().size()? as usize;
            let text = String::from_utf8_lossy(&contents[..size - 256]); //dont display signature
            println!("Update manifest:\n{}", text);
        } else {
            println!("\nFile: {}", path);
            let output_path = Path::new(&app_ctx.output_dir).join(&path);

            fs::create_dir_all(&app_ctx.output_dir)?;
            let mut out_file = OpenOptions::new().write(true).create(true).open(&output_path)?;
            out_file.write_all(&contents)?;

            println!("- Saved file!");

            //check is aimage file
            let in_ctx: AppContext = AppContext { 
                input: InputTarget::File(File::open(&output_path)?), 
                output_dir: Path::new(&app_ctx.output_dir).join(format!("_{}", path)), 
                options: app_ctx.options,
                keys: app_ctx.keys,
            };
            if let Some(result) = is_aimage_file(&in_ctx)? {
                println!("- Extracting aimage...");
                //this hurts
                if let Some(mut file) = in_ctx.file() {
                    file.seek(SeekFrom::Start(0))?;
                }
                extract_aimage(&in_ctx, result)?;
            }
        }
    }

    Ok(())
}