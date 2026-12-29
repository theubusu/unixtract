mod include;
use std::any::Any;
use crate::AppContext;

use std::path::Path;
use std::fs::{self, OpenOptions};
use std::io::{Write, Seek, SeekFrom};
use binrw::BinReaderExt;

use crate::utils::common;
use include::*;

pub fn is_aimage_file(app_ctx: &AppContext) -> Result<Option<Box<dyn Any>>, Box<dyn std::error::Error>> {
    let file = match app_ctx.file() {Some(f) => f, None => return Ok(None)};

    let hdr_magic = common::read_file(&file, 8, 8)?;
    if hdr_magic == b"imgARMcC" {
        Ok(Some(Box::new(())))
    } else {
        Ok(None)
    }
}

pub fn extract_aimage(app_ctx: &AppContext, _ctx: Box<dyn Any>) -> Result<(), Box<dyn std::error::Error>> {
    let mut file = app_ctx.file().ok_or("Extractor expected file")?;
    let file_size = file.metadata()?.len();

    let mut i = 1;
    while file.stream_position()? < file_size {
        let image: AImageHeader = file.read_le()?;
        if image.image_type == 0x00 {   //invalid
            break
        }
        println!("\n#{} - Type: {} (0x{:x}), Lenght: {}, encmode: {}", 
               i, image.image_type_str(), image.image_type, image.lenght, image.encmode_str());
        //println!("{:#?}", image);
                    
        let data = 
        if image.data_start_offset == 0 { // "0 if header is part of data"
            file.seek(SeekFrom::Current(-256))?;    //rewind header
            common::read_exact(&mut file, image.lenght as usize)?

        } else {
            let _skip_data = common::read_exact(&mut file, image.data_start_offset as usize - 256)?;
            common::read_exact(&mut file, image.lenght as usize - image.data_start_offset as usize)?
        };

        let folder_path = Path::new(&app_ctx.output_dir);
        let output_path = Path::new(&folder_path).join(format!("{}_{}.bin", i, image.image_type_str()));

        fs::create_dir_all(&folder_path)?;
        let mut out_file = OpenOptions::new().write(true).create(true).open(output_path)?;
        out_file.write_all(&data)?;

        println!("- Saved file!");

        i += 1;
    }

    Ok(())
}