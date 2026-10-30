//! Explicit, non-authenticated reference diagnostic. Run only on an authorized token.
//! Emits aggregate counts only; never emits object attributes or certificate data.
use cryptoki::{
    context::{CInitializeArgs, CInitializeFlags, Pkcs11},
    object::{Attribute, AttributeType, ObjectClass},
};
use std::{error::Error, path::Path};
use x509_parser::prelude::*;

fn run() -> Result<(), Box<dyn Error>> {
    let path = std::env::args_os()
        .nth(1)
        .ok_or("expected absolute PKCS#11 module path")?;
    let path = Path::new(&path);
    if !path.is_absolute() || !path.is_file() {
        return Err("module must be an existing absolute path".into());
    }
    let module = Pkcs11::new(path)?;
    module.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))?;
    let slots = module.get_slots_with_token()?;
    let mut tokens = 0;
    let mut certificates = 0;
    let mut valid_der = 0;
    for slot in slots {
        module.get_token_info(slot)?;
        tokens += 1;
        let session = module.open_ro_session(slot)?;
        let objects = session.find_objects(&[Attribute::Class(ObjectClass::CERTIFICATE)])?;
        for object in objects {
            certificates += 1;
            for attr in session.get_attributes(object, &[AttributeType::Value])? {
                if let Attribute::Value(der) = attr
                    && X509Certificate::from_der(&der).is_ok_and(|(rest, _)| rest.is_empty())
                {
                    valid_der += 1;
                }
            }
        }
    }
    println!(
        "token_count={tokens} certificate_objects={certificates} complete_x509_der={valid_der}"
    );
    Ok(())
}
fn main() {
    if let Err(error) = run() {
        // Error codes only; no attribute or certificate data.
        eprintln!("reference diagnostic failed: {error}");
        std::process::exit(1);
    }
}
