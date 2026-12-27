// Новый скрытый кошелёк; существующий не затирает
use orchard::keys::{FullViewingKey, Scope, SpendingKey};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;

fn main() {
    let dir = format!("{}/bellira-wallet", std::env::var("HOME").unwrap());
    std::fs::create_dir_all(&dir).expect("папка");
    let (bytes, sk) = loop {
        let mut b = [0u8; 32];
        getrandom::fill(&mut b).expect("случайные числа");
        if let Some(sk) = Option::<SpendingKey>::from(SpendingKey::from_bytes(b)) {
            break (b, sk);
        }
    };
    let fvk = FullViewingKey::from(&sk);
    let address = hex::encode(fvk.address_at(0u32, Scope::External).to_raw_address_bytes());
    let text = serde_json::json!({
        "spending_key": hex::encode(bytes),
        "full_viewing_key": hex::encode(fvk.to_bytes()),
        "address": address,
    })
    .to_string();
    let path = format!("{dir}/orchard_wallet.json");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap_or_else(|e| panic!("не создан {path}: {e}"));
    file.write_all(text.as_bytes()).expect("запись");
    println!("Скрытый кошелёк: {path}\nАдрес: {address}");
}
