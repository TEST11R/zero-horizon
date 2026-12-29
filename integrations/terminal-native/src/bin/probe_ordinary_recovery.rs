//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
//! Isolated native ordinary readback only. Never supply live mounts here.
//! Expected pins originate independently of the directory being recovered.
use std::{fs, io::Read, path::Path};
use zh_terminal_native::{
    owner_private_pinned,
    probe::{read_ordinary_mounts, OrdinaryMounts},
    Digest32, OrdinaryRecoveryWitness,
};

fn hash(value: &str) -> Result<Digest32, ()> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(());
    }
    let mut out = [0; 32];
    for (i, n) in out.iter_mut().enumerate() {
        *n = u8::from_str_radix(value.get(i * 2..i * 2 + 2).ok_or(())?, 16).map_err(|_| ())?;
    }
    Ok(out)
}
fn run() -> Result<(), ()> {
    let args: Vec<_> = std::env::args().collect();
    if args.len() != 5 || args[1] == args[3] {
        return Err(());
    }
    let mounts_raw =
        owner_private_pinned(Path::new(&args[1]), hash(&args[2])?, 1048576).map_err(|_| ())?;
    let witness_raw =
        owner_private_pinned(Path::new(&args[3]), hash(&args[4])?, 1048576).map_err(|_| ())?;
    let mounts: OrdinaryMounts = serde_json::from_slice(&mounts_raw).map_err(|_| ())?;
    let witness: OrdinaryRecoveryWitness = serde_json::from_slice(&witness_raw).map_err(|_| ())?;
    let mut random = fs::File::open("/dev/urandom").map_err(|_| ())?;
    let result = read_ordinary_mounts(&mounts, &witness, || {
        let mut nonce = [0; 16];
        if random.read_exact(&mut nonce).is_err() {
            return [0; 16];
        }
        nonce
    })
    .map_err(|_| ())?;
    // Independent inputs remain unchanged while reading the native sessions.
    if owner_private_pinned(Path::new(&args[1]), hash(&args[2])?, 1048576).map_err(|_| ())?
        != mounts_raw
        || owner_private_pinned(Path::new(&args[3]), hash(&args[4])?, 1048576).map_err(|_| ())?
            != witness_raw
    {
        return Err(());
    }
    println!("{}", serde_json::to_string(&result).map_err(|_| ())?);
    Ok(())
}
fn main() {
    if run().is_err() {
        eprintln!("ordinary native readback refused");
        std::process::exit(1);
    }
}
