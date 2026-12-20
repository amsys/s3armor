//! Format v1 compatibility: stored bytes must still open.
//!
//! The fixtures in `tests/data/compat-v1/` were written at commit 0f0d5ba
//! by `rsa` 0.9.10 and the digest 0.10 crates. Do not write them again.
//! A new format version gets a new directory.
//!
//! Each test reads stored bytes and compares the result with a stored
//! expected value. `write_fixtures` made the files. It is `#[ignore]` and
//! it refuses to overwrite a file that exists. The RSA key in the data
//! directory is a test key. It protects nothing.

use std::error::Error as StdError;
use std::fs;
use std::io::Write as _;
use std::path::PathBuf;

use s3armor_format::v1::{
    decrypt_all, encrypt_all, open_emd5, path_binding, seal_emd5, Alg, Footer, MasterKey, RsaKek,
};
use s3armor_format::Error;
use serde::{Deserialize, Serialize};

type TestResult = Result<(), Box<dyn StdError>>;

const CHUNK: usize = 1024;
const PLAINTEXT_LEN: usize = 2500;
const BUCKET: &[u8] = b"bucket";
const OBJECT_KEY: &[u8] = b"dir/object key.bin";

/// Values that no stored byte string carries by itself.
#[derive(Serialize, Deserialize)]
struct Expected {
    master_key_id: String,
    rsa_key_id: String,
    /// Footer fields as `[part number, plaintext size]`.
    footer_parts: Vec<(u32, u64)>,
    footer_total_pt: u64,
    footer_md5_hex: String,
    emd5_hex: String,
}

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/compat-v1")
}

fn read(name: &str) -> Result<Vec<u8>, Box<dyn StdError>> {
    Ok(fs::read(dir().join(name))?)
}

fn read_text(name: &str) -> Result<String, Box<dyn StdError>> {
    Ok(fs::read_to_string(dir().join(name))?)
}

fn read32(name: &str) -> Result<[u8; 32], Box<dyn StdError>> {
    // Keys are stored as hex text with a final newline. Raw key bytes can
    // look like text to the end-of-file hook, which then changes them.
    hex::decode(read_text(name)?.trim())?
        .try_into()
        .map_err(|_| format!("{name}: not 32 bytes").into())
}

fn expected() -> Result<Expected, Box<dyn StdError>> {
    Ok(serde_json::from_slice(&read("expected.json")?)?)
}

const fn alg_name(alg: Alg) -> &'static str {
    match alg {
        Alg::Aes256Gcm => "aes256gcm",
        Alg::XChaCha20Poly1305 => "xchacha20poly1305",
    }
}

const fn algs() -> [Alg; 2] {
    [Alg::Aes256Gcm, Alg::XChaCha20Poly1305]
}

fn path_bind() -> Vec<u8> {
    path_binding(BUCKET, OBJECT_KEY)
}

fn hex16(text: &str) -> Result<[u8; 16], Box<dyn StdError>> {
    hex::decode(text)?
        .try_into()
        .map_err(|_| "not 16 bytes".into())
}

// a: master key id.
#[test]
fn a_master_key_id() -> TestResult {
    let master = MasterKey::new(read32("master-key.hex")?);
    assert_eq!(master.key_id(), expected()?.master_key_id);
    Ok(())
}

// b: master-key wrap of a DEK.
#[test]
fn b_master_unwrap() -> TestResult {
    let master = MasterKey::new(read32("master-key.hex")?);
    let bind = path_bind();
    let cases = [
        ("master-wrap-empty.bin", "dek-empty.hex", Vec::new()),
        ("master-wrap-path.bin", "dek-path.hex", bind.clone()),
    ];
    for (wrapped_file, dek_file, binding) in cases {
        let wrapped = read(wrapped_file)?;
        let dek = read32(dek_file)?;
        assert_eq!(master.unwrap(&wrapped, &binding)?, dek, "{wrapped_file}");
        let wrong: &[u8] = if binding.is_empty() { &bind } else { b"" };
        assert!(
            master.unwrap(&wrapped, wrong).is_err(),
            "{wrapped_file}: wrong binding must fail"
        );
    }
    Ok(())
}

// c: RSA key id and public PEM.
#[test]
fn c_rsa_key_id_and_public_pem() -> TestResult {
    let want = expected()?;
    let public_pem = read_text("rsa-public.pem")?;
    let private = RsaKek::from_private_pem(&read_text("rsa-private.pem")?)?;
    let public = RsaKek::from_public_pem(&public_pem)?;
    assert_eq!(private.key_id()?, want.rsa_key_id);
    assert_eq!(public.key_id()?, want.rsa_key_id);
    assert_eq!(private.public_pem()?, public_pem);
    assert_eq!(public.public_pem()?, public_pem);
    Ok(())
}

// d: RSA-OAEP wrap of a DEK.
#[test]
fn d_rsa_unwrap() -> TestResult {
    let kek = RsaKek::from_private_pem(&read_text("rsa-private.pem")?)?;
    let bind = path_bind();
    let cases = [
        ("rsa-wrap-empty.bin", "dek-empty.hex", Vec::new()),
        ("rsa-wrap-path.bin", "dek-path.hex", bind.clone()),
    ];
    for (wrapped_file, dek_file, binding) in cases {
        let wrapped = read(wrapped_file)?;
        let dek = read32(dek_file)?;
        assert_eq!(kek.unwrap(&wrapped, &binding)?, dek, "{wrapped_file}");
        let wrong: &[u8] = if binding.is_empty() { &bind } else { b"" };
        assert_eq!(
            kek.unwrap(&wrapped, wrong),
            Err(Error::UnwrapFailed),
            "{wrapped_file}: wrong binding must fail"
        );
    }
    Ok(())
}

// e: chunked ciphertext, part 1 and part 7.
#[test]
fn e_decrypt_all() -> TestResult {
    let key = read32("data-key.hex")?;
    let plaintext = read("plaintext.bin")?;
    assert_eq!(plaintext.len(), PLAINTEXT_LEN);
    for alg in algs() {
        for part in [1u32, 7] {
            let name = format!("ct-{}-p{part}.bin", alg_name(alg));
            let ct = read(&name)?;
            let got = decrypt_all(alg, &key, part, CHUNK, &ct)?;
            assert_eq!(got, plaintext, "{name}");
        }
    }
    Ok(())
}

// f: sealed footer and sealed MD5.
#[test]
fn f_footer_and_emd5() -> TestResult {
    let key = read32("data-key.hex")?;
    let want = expected()?;
    let footer_md5 = hex16(&want.footer_md5_hex)?;
    let sealed_md5 = hex16(&want.emd5_hex)?;
    for alg in algs() {
        let name = format!("footer-{}.bin", alg_name(alg));
        let sealed = read(&name)?;
        let split = sealed
            .len()
            .checked_sub(s3armor_format::v1::TRAILER_LEN)
            .ok_or("footer shorter than its trailer")?;
        let (frame, trailer) = sealed.split_at(split);
        assert_eq!(
            Footer::parse_trailer(trailer)?,
            frame.len() as u64,
            "{name}"
        );
        let footer = Footer::open(alg, &key, frame)?;
        assert_eq!(footer.alg, alg, "{name}");
        assert_eq!(footer.parts, want.footer_parts, "{name}");
        assert_eq!(footer.total_pt, want.footer_total_pt, "{name}");
        assert_eq!(footer.md5, Some(footer_md5), "{name}");

        let name = format!("emd5-{}.bin", alg_name(alg));
        let sealed = read(&name)?;
        assert_eq!(open_emd5(alg, &key, &sealed)?, sealed_md5, "{name}");
    }
    Ok(())
}

/// Create a fixture file. Fails when the file exists.
fn create(name: &str, bytes: &[u8]) -> TestResult {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dir().join(name))
        .map_err(|e| format!("{name}: {e} (fixtures are never written again)"))?;
    file.write_all(bytes)?;
    Ok(())
}

/// Create a key file: hex text and a final newline.
fn create_hex(name: &str, key: &[u8; 32]) -> TestResult {
    create(name, format!("{}\n", hex::encode(key)).as_bytes())
}

/// `len` bytes from a fixed formula. Not random: the fixtures name their
/// inputs, so a reader can see what each one is.
fn pattern(len: usize, seed: usize) -> Result<Vec<u8>, Box<dyn StdError>> {
    (0..len)
        .map(|i| u8::try_from((i * 7 + seed * 31) % 256).map_err(Into::into))
        .collect()
}

/// Writes every fixture except the two PEM files, which come from `openssl`.
/// Run once with the stack named in the header comment:
/// `cargo test -p s3armor-format --test compat_v1 --locked -- --ignored write_fixtures`
#[test]
#[ignore = "writes the stored fixtures once"]
fn write_fixtures() -> TestResult {
    let master_bytes: [u8; 32] = pattern(32, 1)?
        .try_into()
        .map_err(|_| "master key length")?;
    let dek_empty: [u8; 32] = pattern(32, 2)?.try_into().map_err(|_| "dek length")?;
    let dek_path: [u8; 32] = pattern(32, 3)?.try_into().map_err(|_| "dek length")?;
    let data_key: [u8; 32] = pattern(32, 4)?.try_into().map_err(|_| "key length")?;
    let bind = path_bind();

    let master = MasterKey::new(master_bytes);
    create_hex("master-key.hex", &master_bytes)?;
    create_hex("dek-empty.hex", &dek_empty)?;
    create_hex("dek-path.hex", &dek_path)?;
    create_hex("data-key.hex", &data_key)?;
    create("master-wrap-empty.bin", &master.wrap(&dek_empty, b""))?;
    create("master-wrap-path.bin", &master.wrap(&dek_path, &bind))?;

    let kek = RsaKek::from_private_pem(&read_text("rsa-private.pem")?)?;
    create("rsa-wrap-empty.bin", &kek.wrap(&dek_empty, b"")?)?;
    create("rsa-wrap-path.bin", &kek.wrap(&dek_path, &bind)?)?;

    let plaintext = pattern(PLAINTEXT_LEN, 5)?;
    create("plaintext.bin", &plaintext)?;
    let footer_parts = vec![(1u32, 1000u64), (2, 1500)];
    let md5 = <[u8; 16]>::try_from(pattern(16, 6)?).map_err(|_| "md5 length")?;
    let emd5 = <[u8; 16]>::try_from(pattern(16, 7)?).map_err(|_| "md5 length")?;
    for alg in algs() {
        let name = alg_name(alg);
        for part in [1u32, 7] {
            let ct = encrypt_all(alg, &data_key, part, CHUNK, &plaintext);
            create(&format!("ct-{name}-p{part}.bin"), &ct)?;
        }
        let footer = Footer {
            alg,
            parts: footer_parts.clone(),
            total_pt: 2500,
            md5: Some(md5),
        };
        create(&format!("footer-{name}.bin"), &footer.seal(&data_key))?;
        create(
            &format!("emd5-{name}.bin"),
            &seal_emd5(alg, &data_key, &emd5),
        )?;
    }

    let expected = Expected {
        master_key_id: master.key_id(),
        rsa_key_id: kek.key_id()?,
        footer_parts,
        footer_total_pt: 2500,
        footer_md5_hex: hex::encode(md5),
        emd5_hex: hex::encode(emd5),
    };
    let mut json = serde_json::to_vec_pretty(&expected)?;
    json.push(b'\n');
    create("expected.json", &json)?;
    Ok(())
}
