// bellira-wallet new | restore | address | balance | send
use bellira_orchard::wallet_crypto::{ask_password, load_encrypted, save_encrypted};
use bellira_orchard::{chain, send};
use bip39::Mnemonic;
use orchard::keys::{FullViewingKey, Scope, SpendingKey};
use ripemd::Ripemd160;
use secp256k1::{Secp256k1, SecretKey};
use sha2::{Digest, Sha256};
use std::path::Path;

type Res<T> = Result<T, String>;

fn err<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

// (открытый адрес, скрытый адрес)
fn addresses(phrase: &Mnemonic) -> Res<(String, String)> {
    let seed = phrase.to_seed("");
    let path: bip32::DerivationPath = "m/44'/1'/0'/0/0".parse().map_err(err)?;
    let xprv = bip32::XPrv::derive_from_path(&seed, &path).map_err(err)?;
    let sk = SecretKey::from_slice(&xprv.to_bytes()).map_err(err)?;
    let pk = sk.public_key(&Secp256k1::new()).serialize();
    let mut raw = vec![0x1D, 0x25];
    raw.extend(Ripemd160::digest(Sha256::digest(pk)));
    let check = Sha256::digest(Sha256::digest(&raw));
    raw.extend(&check[..4]);
    let osk = SpendingKey::from_zip32_seed(&seed, 1, zip32::AccountId::ZERO)
        .map_err(|_| "ошибка ZIP-32")?;
    let fvk = FullViewingKey::from(&osk);
    let hidden = fvk.address_at(0u32, Scope::External).to_raw_address_bytes();
    Ok((bs58::encode(raw).into_string(), hex::encode(hidden)))
}

fn create(dir: &str, path: &str, restore: bool) -> Res<()> {
    for name in ["seed.enc", "wallet.gpg", "wallet.json", "orchard_wallet.json"] {
        if Path::new(&format!("{dir}/{name}")).exists() {
            return Err(format!("уже есть {dir}/{name}, затирать не буду"));
        }
    }
    let phrase = if restore {
        let words = rpassword::prompt_password("24 слова одной строкой (ввод скрыт): ").map_err(err)?;
        let words: Vec<&str> = words.split_whitespace().collect();
        if words.len() != 24 {
            return Err("нужно 24 слова".into());
        }
        Mnemonic::parse(words.join(" ")).map_err(err)?
    } else {
        let mut entropy = [0u8; 32];
        getrandom::fill(&mut entropy).map_err(err)?;
        Mnemonic::from_entropy(&entropy).map_err(err)?
    };
    let (open, hidden) = addresses(&phrase)?;

    eprintln!("Придумайте пароль (не короче 8 знаков) и введите дважды.");
    let password = ask_password()?;
    if password.chars().count() < 8 {
        return Err("пароль слишком короткий".into());
    }
    if ask_password()? != password {
        return Err("пароли не совпали".into());
    }

    std::fs::create_dir_all(dir).map_err(err)?;
    let tmp = format!("{path}.tmp");
    let text = phrase.to_string();
    save_encrypted(&tmp, &text, &password)?;
    std::fs::File::open(&tmp).and_then(|f| f.sync_all()).map_err(err)?;
    if load_encrypted(&tmp, &password)? != text {
        return Err("проверка записи не прошла".into());
    }
    // hard_link не затирает существующий файл
    std::fs::hard_link(&tmp, path).map_err(err)?;
    std::fs::remove_file(&tmp).map_err(err)?;

    println!("Открытый адрес: {open}\nСкрытый адрес: {hidden}");
    if !restore {
        println!("\nЗапишите 24 слова на бумагу:\n{text}");
    }
    Ok(())
}

fn run() -> Res<()> {
    let home = std::env::var("HOME").map_err(err)?;
    let dir = format!("{home}/bellira-wallet");
    let path = format!("{dir}/seed.enc");
    match std::env::args().nth(1).as_deref() {
        Some("new") => create(&dir, &path, false),
        Some("restore") => create(&dir, &path, true),
        Some("balance") => {
            let text = load_encrypted(&path, &ask_password()?)?;
            let phrase = Mnemonic::parse(&text).map_err(err)?;
            let (open, _) = addresses(&phrase)?;
            let osk = SpendingKey::from_zip32_seed(&phrase.to_seed(""), 1, zip32::AccountId::ZERO)
                .map_err(|_| "ошибка ZIP-32")?;
            let (ready, waiting) = chain::open_balance(&open)?;
            let hidden = chain::hidden_balance(&FullViewingKey::from(&osk))?;
            println!("Открытый:  {}", chain::show(ready));
            println!("Зреет:     {}", chain::show(waiting));
            println!("Скрытый:   {}", chain::show(hidden));
            Ok(())
        }
        Some("send") => {
            let args: Vec<String> = std::env::args().skip(2).collect();
            if args.len() != 2 {
                return Err("использование: send АДРЕС СУММА".into());
            }
            send::script_for(&args[0])?;
            let amount = send::parse_amount(&args[1])?;
            let text = load_encrypted(&path, &ask_password()?)?;
            let phrase = Mnemonic::parse(&text).map_err(err)?;
            let (open, _) = addresses(&phrase)?;
            let sk = send::open_key(&phrase.to_seed(""))?;
            send::send(&open, &sk, &args[0], amount)
        }
        Some("address") => {
            let text = load_encrypted(&path, &ask_password()?)?;
            let (open, hidden) = addresses(&Mnemonic::parse(&text).map_err(err)?)?;
            println!("Открытый адрес: {open}\nСкрытый адрес: {hidden}");
            Ok(())
        }
        _ => Err("команды: new | restore | address | balance | send".into()),
    }
}

fn main() {
    if let Err(e) = run() {
        eprintln!("Ошибка: {e}");
        std::process::exit(1);
    }
}
