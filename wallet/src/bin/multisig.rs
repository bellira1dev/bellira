// Адрес мультисиг 2 из 3 (P2SH, t2...). Нужны только ПУБЛИЧНЫЕ ключи.
use ripemd::Ripemd160;
use secp256k1::PublicKey;
use sha2::{Digest, Sha256};

fn main() {
    let mut keys: Vec<[u8; 33]> = std::env::args()
        .skip(1)
        .map(|a| {
            let bytes = hex::decode(a).expect("ключ должен быть в hex");
            PublicKey::from_slice(&bytes)
                .expect("это не публичный ключ")
                .serialize()
        })
        .collect();
    keys.sort();
    keys.dedup();
    assert!(keys.len() == 3, "нужны ровно 3 разных публичных ключа");

    let mut redeem = vec![0x52]; // нужно 2 подписи
    for k in &keys {
        redeem.push(33);
        redeem.extend(k);
    }
    redeem.extend([0x53, 0xae]); // из 3, CHECKMULTISIG

    let mut raw = vec![0x1C, 0xBA]; // testnet P2SH
    raw.extend(Ripemd160::digest(Sha256::digest(&redeem)));
    let check = Sha256::digest(Sha256::digest(&raw));
    raw.extend(&check[..4]);

    println!("address={}", bs58::encode(raw).into_string());
    println!("redeem_script={}", hex::encode(redeem));
}
