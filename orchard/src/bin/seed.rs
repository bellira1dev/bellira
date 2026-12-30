// seed new      - новые кошельки из 24 слов
// seed restore  - восстановить кошельки по словам
use orchard::keys::{FullViewingKey, Scope, SpendingKey};
use ripemd::Ripemd160;
use secp256k1::{Secp256k1, SecretKey};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

fn save(path: &str, text: String) {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .expect("не удалось создать файл кошелька");
    f.write_all(text.as_bytes()).expect("запись");
}

fn main() {
    let cmd = std::env::args().nth(1).unwrap_or_default();
    let dir = format!("{}/bellira-wallet", std::env::var("HOME").unwrap());
    let open_path = format!("{dir}/wallet.json");
    let hidden_path = format!("{dir}/orchard_wallet.json");
    for p in [&open_path, &hidden_path, &format!("{dir}/wallet.gpg"), &format!("{dir}/seed.enc")] {
        if std::path::Path::new(p).exists() {
            eprintln!("Уже есть {p}. Переименуйте его, затирать не буду.");
            std::process::exit(1);
        }
    }

    let phrase = match cmd.as_str() {
        "new" => {
            let mut e = [0u8; 32];
            getrandom::fill(&mut e).expect("случайные числа");
            bip39::Mnemonic::from_entropy(&e).expect("фраза")
        }
        "restore" => {
            eprintln!("Введите 24 слова одной строкой и нажмите Enter:");
            let mut line = String::new();
            std::io::stdin().read_line(&mut line).expect("ввод");
            let words = line.split_whitespace().collect::<Vec<_>>();
            assert!(words.len() == 24, "нужно 24 слова");
            bip39::Mnemonic::parse(words.join(" ")).expect("ошибка в словах")
        }
        _ => {
            eprintln!("команды: seed new | seed restore");
            std::process::exit(1);
        }
    };
    let seed = phrase.to_seed("");

    // открытый ключ: m/44'/1'/0'/0/0
    let path: bip32::DerivationPath = "m/44'/1'/0'/0/0".parse().unwrap();
    let xprv = bip32::XPrv::derive_from_path(&seed, &path).expect("вывод ключа");
    let sk = SecretKey::from_slice(&xprv.to_bytes()).unwrap();
    let pk = sk.public_key(&Secp256k1::new()).serialize();
    let mut raw = vec![0x1D, 0x25];
    raw.extend(Ripemd160::digest(Sha256::digest(pk)));
    let check = Sha256::digest(Sha256::digest(&raw));
    raw.extend(&check[..4]);
    let address = bs58::encode(raw).into_string();

    // скрытый ключ по ZIP-32
    let osk = SpendingKey::from_zip32_seed(&seed, 1, zip32::AccountId::ZERO).expect("ZIP-32");
    let fvk = FullViewingKey::from(&osk);
    let oaddr = hex::encode(fvk.address_at(0u32, Scope::External).to_raw_address_bytes());

    std::fs::create_dir_all(&dir).expect("папка");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("права");
    save(
        &open_path,
        json!({"address": address, "public_key": hex::encode(pk),
               "secret_key": hex::encode(sk.secret_bytes())})
        .to_string(),
    );
    save(
        &hidden_path,
        json!({"spending_key": hex::encode(osk.to_bytes()),
               "full_viewing_key": hex::encode(fvk.to_bytes()), "address": oaddr})
        .to_string(),
    );

    eprintln!("Открытый адрес: {address}\nСкрытый адрес: {oaddr}");
    if cmd == "new" {
        eprintln!("\nЗапишите 24 слова на бумагу. Кто их знает, тот заберёт монеты:");
        println!("{phrase}");
    }
}
