mod include;
use std::any::Any;
use crate::AppContext;

use std::fs::{self, OpenOptions};
use std::path::Path;
use std::io::Write;

use crate::utils::common;
use crate::utils::global::opt_dump_dec_hdr;
use crate::utils::compression::{decompress_lzma, decompress_lz4, decompress_lz4_frame};
use crate::utils::lzop::{unlzop_to_file};
use crate::utils::sparse::{unsparse_to_file};
use include::*;

pub fn is_mstar_file(app_ctx: &AppContext) -> Result<Option<Box<dyn Any>>, Box<dyn std::error::Error>> {
    let file = match app_ctx.file() {Some(f) => f, None => return Ok(None)};

    let header = common::read_file(&file, 0, 32768)?;
    let header_string = String::from_utf8_lossy(&header);
    if header_string.contains("filepartload"){
        Ok(Some(Box::new(())))
    } else {
        Ok(None)
    }
}

pub fn extract_mstar(app_ctx: &AppContext, _ctx: Box<dyn Any>) -> Result<(), Box<dyn std::error::Error>> {
    let file = app_ctx.file().ok_or("Extractor expected file")?;

    let mut script = common::read_file(&file, 0, 32768)?;
    if let Some(pos) = script.iter().position(|x| [0x00, 0xFF].contains(x)) {
        script.truncate(pos);
    }
    let mut script_string = String::from_utf8_lossy(&script);

    if script_string == "" {
        //try to get script at 0x1000 if not at start
        script = common::read_file(&file, 4096, 32768)?;
        if let Some(pos) = script.iter().position(|x| [0x00, 0xFF].contains(x)) {//this could cause an issue with the "random bytes above is for AES-CBC random IV"
            script.truncate(pos);
        }
        script_string = String::from_utf8_lossy(&script);

        if script_string == "" {
            return Err("Failed to get script".into());
        }
    }
    opt_dump_dec_hdr(app_ctx, &script, "script")?;

    let lines: Vec<&str> = script_string.lines().map(|l| l.trim()).collect();

    'parts: for (i, line) in lines.iter().enumerate() {
        //every "filepartload" command is one loading one segment of the file
        if !line.starts_with("filepartload") {
            continue;
        }

        let filepartload_parts: Vec<&str> = line.split_whitespace().collect();
        let mut offset = parse_number(filepartload_parts[3]).unwrap_or(0);
        let mut size = parse_number(filepartload_parts[4]).unwrap_or(0);
        if app_ctx.has_option("mstar:swap_filepartload") {
            (offset, size) = (size, offset);
        }
        
        let mut operations: Vec<Operation> = Vec::new();

        let mut j = i + 1;
        // get lines after this filepartload, before the next one
        while j < lines.len() && !lines[j].starts_with("filepartload") {
            let parts: Vec<&str> = lines[j].split_whitespace().collect();

            //  compression commands
            if lines[j].starts_with("mscompress7"){
                //mscompress7 d 0 <src addr> <size> <dest addr> 
                operations.push(Operation::DecompressLzma);
            }

            if lines[j].starts_with("lz4"){ //lz4 block
                //lz4 -d <src addr> <size> <dest addr> <out size>
                let lz4_expect_size = parse_number(parts[5]).unwrap_or(0);
                operations.push(Operation::DecompressLz4Block(lz4_expect_size));                    
            }

            if lines[j].starts_with("unlz4"){   //lz4 frame
                //unlz4 <src addr> <dest addr> <out size> 
                operations.push(Operation::DecompressLz4Frame);
            }

            //  write commands
            if lines[j].starts_with("mmc unlzo"){
                //mmc unlzo/unlzo.cont <src addr> <size> <name> 1
                operations.push(Operation::WriteLzo(parts[4].to_string()));
            }

            if lines[j].starts_with("sparse_write"){
                //sparse_write mmc <src addr> <name> <size>
                operations.push(Operation::WriteSparse(parts[3].to_string()));
            }

            //partition write/swrite mmc 0 <name> <src addr> <size>
            if lines[j].starts_with("partition write"){ 
                //write.boot (mmc boot)
                let name = if parts[1] == "write.boot" {
                    &format!("_mmc_boot_{}", parts[4])
                } else {
                    parts[4]
                };
                operations.push(Operation::Write(name.to_string()));
            }
            if lines[j].starts_with("partition swrite"){ 
                operations.push(Operation::WriteSparse(parts[4].to_string()));
            }

            //mmc boot write
            if lines[j].starts_with("mmc write.boot") {
                operations.push(Operation::Write("_mmc_boot".to_string()));
            }

            //common nand/mmc/ubi writes
            if lines[j].starts_with("mmc write") | lines[j].starts_with("nand write") | lines[j].starts_with("ubi write"){
                operations.push(Operation::Write(parts[3].to_string()));
            }

            //secure info write
            if lines[j].starts_with("store_secure_info") {
                //store_secure_info <name> <src addr>
                operations.push(Operation::Write(format!("_secure_{}", parts[1])));
            }
   
            j += 1;
        }

        println!("\nPart - Offset: {}, Size: {}", offset, size);
        let mut data = common::read_file(&file, offset as u64, size)?;

        //process operations 
        for ope in operations {
            match ope {
                //decompressions
                Operation::DecompressLzma => {
                    println!("- Decompressing LZMA...");
                    data = decompress_lzma(&data)?;
                },
                Operation::DecompressLz4Block(out_size) => {
                    println!("- Decompressing LZ4 (block, out size: {})...", out_size);
                    data = decompress_lz4(&data, out_size as i32)?;
                },
                Operation::DecompressLz4Frame => {
                    println!("- Decompressing LZ4 (frame)...");
                    data = decompress_lz4_frame(&data)?;
                },

                //writes (final operation)
                Operation::Write(name) => {
                    let output_path = Path::new(&app_ctx.output_dir).join(format!("{}.bin", name));
                    fs::create_dir_all(&app_ctx.output_dir)?;
                    let mut out_file = OpenOptions::new().append(true).create(true).open(output_path)?;
                    out_file.write_all(&data)?;
                    println!("--> {}", name);
                    continue 'parts;
                },
                Operation::WriteSparse(name) => {
                    println!("- Unsparsing...");
                    let output_path = Path::new(&app_ctx.output_dir).join(format!("{}.bin", name));
                    unsparse_to_file(&data, output_path)?;
                    println!("--> {}", name);
                    continue 'parts;
                },
                Operation::WriteLzo(name) => {
                    println!("- Decompressing LZO...");
                    let output_path = Path::new(&app_ctx.output_dir).join(format!("{}.bin", name));
                    unlzop_to_file(&data, output_path)?;
                    println!("--> {}", name);
                    continue 'parts;
                }
                
            }
        }

        //if we reached here, there was no write operation for this, so it is a unknown section.
        if app_ctx.has_option("mstar:keep_unknown") {
            let output_path = Path::new(&app_ctx.output_dir).join(format!("_unknown_{}.bin", offset));
            fs::create_dir_all(&app_ctx.output_dir)?;
            let mut out_file = OpenOptions::new().append(true).create(true).open(output_path)?;
            out_file.write_all(&data)?;
            println!("--> ? (_unknown_{})", offset);

        } else {
            println!("--> ? (unknown destination - skipping...)");
        } 
    }

    Ok(())
}
