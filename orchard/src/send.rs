// Открытый перевод
use crate::chain::{rpc, show};
use ripemd::Ripemd160;
use secp256k1::{Message, Secp256k1, SecretKey};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::io::Write;

type Res<T> = Result<T, String>;

fn err<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

pub fn open_key(seed: &[u8]) -> Res<SecretKey> {
    let path: bip32::DerivationPath = "m/44'/1'/0'/0/0".parse().map_err(err)?;
    let xprv = bip32::XPrv::derive_from_path(seed, &path).map_err(err)?;
    SecretKey::from_slice(&xprv.to_bytes()).map_err(err)
}

pub fn parse_amount(text: &str) -> Res<u64> {
    let text = text.replace(',', ".");
    let (whole, frac) = text.split_once('.').unwrap_or((&text, ""));
    let digits = |s: &str| s.chars().all(|c| c.is_ascii_digit());
    if whole.is_empty() || frac.len() > 8 || !digits(whole) || !digits(frac) {
        return Err("неверная сумма".into());
    }
    let w: u64 = whole.parse().map_err(|_| "неверная сумма")?;
    let f: u64 = format!("{frac:0<8}").parse().map_err(err)?;
    match w.checked_mul(100_000_000).and_then(|x| x.checked_add(f)) {
        Some(v) if v > 0 => Ok(v),
        _ => Err("неверная сумма".into()),
    }
}

pub fn script_for(address: &str) -> Res<Vec<u8>> {
    let raw = bs58::decode(address).into_vec().map_err(|_| "плохой адрес")?;
    if raw.len() != 26 || raw[22..] != Sha256::digest(Sha256::digest(&raw[..22]))[..4] {
        return Err("неверный адрес".into());
    }
    let hash = &raw[2..22];
    match [raw[0], raw[1]] {
        [0x1D, 0x25] => Ok([&[0x76, 0xa9, 0x14][..], hash, &[0x88, 0xac]].concat()),
        [0x1C, 0xBA] => Ok([&[0xa9, 0x14][..], hash, &[0x87]].concat()),
        _ => Err("нужен адрес tm... или t2...".into()),
    }
}

fn blake(person: &[u8], data: &[u8]) -> Vec<u8> {
    let mut p = blake2b_simd::Params::new();
    p.hash_length(32).personal(person);
    p.hash(data).as_bytes().to_vec()
}

// длины здесь не больше нескольких сотен байт, входов не больше 100
fn with_len(data: &[u8]) -> Vec<u8> {
    let n = data.len();
    let size = if n < 253 {
        vec![n as u8]
    } else {
        [&[253u8][..], &(n as u16).to_le_bytes()].concat()
    };
    [size, data.to_vec()].concat()
}

pub fn send(from: &str, sk: &SecretKey, to: &str, amount: u64) -> Res<()> {
    let to_script = script_for(to)?;
    let my_script = script_for(from)?;
    let info = rpc("getblockchaininfo", json!([]))?;
    let tip = info["blocks"].as_u64().ok_or("нет высоты")?;
    let next = info["consensus"]["nextblock"].as_str().ok_or("нет branch id")?;
    let branch = u32::from_str_radix(next, 16).map_err(err)?;

    let list = rpc("getaddressutxos", json!([{"addresses":[from]}]))?;
    let mut ready = Vec::new(); // (выход, сумма)
    for u in list.as_array().ok_or("неверный ответ узла")? {
        let value = u["satoshis"].as_u64().ok_or("нет суммы")?;
        let txid = u["txid"].as_str().ok_or("нет txid")?;
        if u["height"].as_u64().ok_or("нет высоты")? + 100 > tip {
            let tx = rpc("getrawtransaction", json!([txid, 1]))?;
            if !tx["vin"][0]["coinbase"].is_null() {
                continue;
            }
        }
        let mut prevout = hex::decode(txid).map_err(err)?;
        prevout.reverse();
        let index = u["outputIndex"].as_u64().ok_or("нет индекса")? as u32;
        prevout.extend(index.to_le_bytes());
        ready.push((prevout, value));
    }
    ready.sort_by(|a, b| b.1.cmp(&a.1));

    let (mut inputs, mut total, mut fee) = (Vec::new(), 0u64, 10_000u64);
    for coin in ready.into_iter().take(100) {
        total += coin.1;
        inputs.push(coin);
        fee = 5_000 * (inputs.len() as u64).max(2);
        if total >= amount.saturating_add(fee) {
            break;
        }
    }
    if total < amount.saturating_add(fee) {
        return Err(format!("не хватает: доступно {}, комиссия {}", show(total), show(fee)));
    }
    let mut change = total - amount - fee;
    if change < 1_000 {
        fee += change;
        change = 0;
    }

    print!("Отправить {} на {to}, комиссия {}? (да/нет): ", show(amount), show(fee));
    std::io::stdout().flush().map_err(err)?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer).map_err(err)?;
    if answer.trim() != "да" {
        return Err("отменено".into());
    }

    let mut outputs = [amount.to_le_bytes().to_vec(), with_len(&to_script)].concat();
    let mut count = 1u8;
    if change > 0 {
        outputs.extend(change.to_le_bytes());
        outputs.extend(with_len(&my_script));
        count = 2;
    }
    let mut header = Vec::new();
    for x in [0x8000_0005u32, 0x26A7_270A, branch, 0, tip as u32 + 40] {
        header.extend(x.to_le_bytes());
    }
    let sequence = 0xffff_ffffu32.to_le_bytes();
    let script = with_len(&my_script);
    let (mut prevouts, mut amounts, mut scripts, mut sequences) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for (prevout, value) in &inputs {
        prevouts.extend(prevout);
        amounts.extend(value.to_le_bytes());
        scripts.extend(&script);
        sequences.extend(sequence);
    }
    let common = [
        vec![1u8],
        blake(b"ZTxIdPrevoutHash", &prevouts),
        blake(b"ZTxTrAmountsHash", &amounts),
        blake(b"ZTxTrScriptsHash", &scripts),
        blake(b"ZTxIdSequencHash", &sequences),
        blake(b"ZTxIdOutputsHash", &outputs),
    ]
    .concat();
    let person = [&b"ZcashTxHash_"[..], &branch.to_le_bytes()].concat();
    let secp = Secp256k1::new();
    let pk = sk.public_key(&secp).serialize();
    // ключ должен подходить к адресу
    if my_script[3..23] != Ripemd160::digest(Sha256::digest(pk))[..] {
        return Err("ключ не подходит к адресу".into());
    }

    // header уже содержит 20 байт заголовка
    let mut tx = header.clone();
    tx.extend(&with_len(&vec![0; inputs.len()])[..1]);
    for (prevout, value) in &inputs {
        let txin = [&prevout[..], &value.to_le_bytes(), &script, &sequence].concat();
        let transparent = [common.clone(), blake(b"Zcash___TxInHash", &txin)].concat();
        let digest = [
            blake(b"ZTxIdHeadersHash", &header),
            blake(b"ZTxIdTranspaHash", &transparent),
            blake(b"ZTxIdSaplingHash", &[]),
            blake(b"ZTxIdOrchardHash", &[]),
        ]
        .concat();
        let hash: [u8; 32] = blake(&person, &digest).try_into().map_err(|_| "хеш")?;
        let mut sig = secp
            .sign_ecdsa(&Message::from_digest(hash), sk)
            .serialize_der()
            .to_vec();
        sig.push(1);
        tx.extend(prevout);
        tx.extend(with_len(&[with_len(&sig), with_len(&pk)].concat()));
        tx.extend(sequence);
    }
    tx.push(count);
    tx.extend(&outputs);
    tx.extend([0, 0, 0]);
    let txid = rpc("sendrawtransaction", json!([hex::encode(tx)]))?;
    println!("Отправлено! txid={}", txid.as_str().unwrap_or("?"));
    Ok(())
}
