//! Joins the detection rules and scrambles them. See `BUILTIN_RULES`.

use std::path::Path;
use std::{env, error::Error, fs};

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo::rerun-if-changed=signatures");
    let mut files: Vec<_> = fs::read_dir("signatures")?
        .map(|entry| Ok(entry?.path()))
        .collect::<Result<_, std::io::Error>>()?;
    files.sort();
    let mut rules = Vec::new();
    for file in files {
        rules.extend(fs::read(file)?);
        rules.push(b'\n');
    }
    rules.iter_mut().for_each(|byte| *byte ^= 0xa5);
    fs::write(Path::new(&env::var("OUT_DIR")?).join("rules.bin"), rules)?;
    Ok(())
}
