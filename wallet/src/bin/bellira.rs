// Кошелёк Bellira: new, address, balance, send, msend (мультисиг 2 из 3)
use ripemd::Ripemd160;
use secp256k1::{rand::rngs::OsRng, Message, Secp256k1, SecretKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::process::Command;

const COIN: u64 = 100_000_000;
type Res<T> = Result<T, String>;

fn home() -> String {
    std::env::var("HOME").unwrap()
}

fn rpc(method: &str, params: Value) -> Res<Value> {
    let cookie = std::fs::read_to_string(format!("{}/.cache/zebra/.cookie", home()))
        .map_err(|_| "нет cookie: запущена ли нода?")?;
    let body = json!({"jsonrpc":"1.0","id":"w","method":method,"params":params}).to_string();
    let out = Command::new("curl")
        .args(["-s", "--user", cookie.trim(), "-H", "content-type: application/json"])
        .args(["--data-binary", &body, "http://127.0.0.1:18232/"])
        .output()
        .map_err(|e| e.to_string())?;
    let v: Value = serde_json::from_slice(&out.stdout).map_err(|_| "нода не отвечает")?;
    if !v["error"].is_null() {
        return Err(format!("{}: {}", method, v["error"]));
    }
    Ok(v["result"].clone())
}

fn blake(person: &[u8], data: &[u8]) -> Vec<u8> {
    let mut p = blake2b_simd::Params::new();
    p.hash_length(32).personal(person);
    p.hash(data).as_bytes().to_vec()
}

fn hash160(data: &[u8]) -> Vec<u8> {
    Ripemd160::digest(Sha256::digest(data)).to_vec()
}

fn checksum(data: &[u8]) -> Vec<u8> {
    Sha256::digest(Sha256::digest(data))[..4].to_vec()
}

fn p2pkh(hash: &[u8]) -> Vec<u8> {
    [&[0x76, 0xa9, 0x14][..], hash, &[0x88, 0xac]].concat()
}

fn script_for(address: &str) -> Res<Vec<u8>> {
    let raw = bs58::decode(address).into_vec().map_err(|_| "плохой адрес")?;
    if raw.len() != 26 || raw[22..] != checksum(&raw[..22])[..] {
        return Err("неверный адрес".into());
    }
    match [raw[0], raw[1]] {
        [0x1D, 0x25] => Ok(p2pkh(&raw[2..22])),
        [0x1C, 0xBA] => Ok(p2sh(&raw[2..22])),
        _ => Err("неверный адрес (нужен tm... или t2...)".into()),
    }
}

fn p2sh(hash: &[u8]) -> Vec<u8> {
    [&[0xa9, 0x14][..], hash, &[0x87]].concat()
}

// кто подписывает: обычный ключ или два ключа мультисига
enum Signer {
    Single(SecretKey),
    Multi(Vec<SecretKey>, Vec<u8>),
}

fn size(n: usize) -> Vec<u8> {
    if n < 253 {
        vec![n as u8]
    } else {
        [&[253u8][..], &(n as u16).to_le_bytes()].concat()
    }
}

fn with_len(data: &[u8]) -> Vec<u8> {
    [size(data.len()), data.to_vec()].concat()
}

fn parse_amount(text: &str) -> Res<u64> {
    let text = text.replace(',', ".");
    let (whole, frac) = text.split_once('.').unwrap_or((&text, ""));
    let digits = |s: &str| s.chars().all(|c| c.is_ascii_digit());
    if whole.is_empty() || frac.len() > 8 || !digits(whole) || !digits(frac) {
        return Err("неверная сумма".into());
    }
    let w: u64 = whole.parse().map_err(|_| "неверная сумма")?;
    let f: u64 = format!("{:0<8}", frac).parse().unwrap();
    match w.checked_mul(COIN).and_then(|x| x.checked_add(f)) {
        Some(v) if v > 0 => Ok(v),
        _ => Err("неверная сумма".into()),
    }
}

fn show(v: u64) -> String {
    format!("{}.{:08}", v / COIN, v % COIN)
}

fn wallet_path() -> String {
    std::env::var("WALLET")
        .unwrap_or_else(|_| format!("{}/bellira-wallet/wallet.json", home()))
}

fn load() -> Res<(String, SecretKey)> {
    let text = std::fs::read_to_string(wallet_path()).map_err(|_| "файл кошелька не найден")?;
    let w: Value = serde_json::from_str(&text).map_err(|_| "кошелёк повреждён")?;
    let address = w["address"].as_str().ok_or("нет адреса")?.to_string();
    let key = hex::decode(w["secret_key"].as_str().ok_or("нет ключа")?).map_err(|e| e.to_string())?;
    let sk = SecretKey::from_slice(&key).map_err(|e| e.to_string())?;
    let pk = sk.public_key(&Secp256k1::new()).serialize();
    if p2pkh(&hash160(&pk)) != script_for(&address)? {
        return Err("ключ не подходит к адресу".into());
    }
    Ok((address, sk))
}

fn create(path: &str) -> Res<()> {
    let (sk, pk) = Secp256k1::new().generate_keypair(&mut OsRng);
    let mut raw = [&[0x1D, 0x25][..], &hash160(&pk.serialize())].concat();
    raw.extend(checksum(&raw));
    let address = bs58::encode(raw).into_string();
    let w = json!({
        "address": address,
        "public_key": hex::encode(pk.serialize()),
        "secret_key": hex::encode(sk.secret_bytes()),
    });
    // create_new не даёт затереть существующий кошелёк
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("не создан {}: {}", path, e))?;
    file.write_all(w.to_string().as_bytes()).map_err(|e| e.to_string())?;
    println!("Кошелёк: {}\nАдрес: {}", path, address);
    Ok(())
}

struct Coin {
    prevout: Vec<u8>,
    value: u64,
}

// возвращает (доступные монеты, ещё не созревшие)
fn coins(address: &str, tip: u64) -> Res<(Vec<Coin>, u64)> {
    let list = rpc("getaddressutxos", json!([{"addresses":[address]}]))?;
    let (mut ready, mut waiting) = (Vec::new(), 0);
    for u in list.as_array().ok_or("неверный ответ ноды")? {
        let txid = u["txid"].as_str().ok_or("нет txid")?;
        let value = u["satoshis"].as_u64().ok_or("нет суммы")?;
        // награду за блок можно тратить только через 100 блоков
        if u["height"].as_u64().ok_or("нет высоты")? + 100 > tip {
            let tx = rpc("getrawtransaction", json!([txid, 1]))?;
            if !tx["vin"][0]["coinbase"].is_null() {
                waiting += value;
                continue;
            }
        }
        let mut prevout = hex::decode(txid).map_err(|e| e.to_string())?;
        prevout.reverse();
        let index = u["outputIndex"].as_u64().ok_or("нет индекса")? as u32;
        prevout.extend(index.to_le_bytes());
        ready.push(Coin { prevout, value });
    }
    ready.sort_by(|a, b| b.value.cmp(&a.value));
    Ok((ready, waiting))
}

fn send(from: &str, signer: Signer, to: &str, amount: u64) -> Res<()> {
    let to_script = script_for(to)?;
    let my_script = script_for(from)?;
    let secp = Secp256k1::new();
    // вход мультисига вдвое больше обычного
    let weight = match signer {
        Signer::Single(_) => 1,
        Signer::Multi(..) => 2,
    };

    let info = rpc("getblockchaininfo", json!([]))?;
    let tip = info["blocks"].as_u64().ok_or("нет высоты")?;
    let next = info["consensus"]["nextblock"].as_str().ok_or("нет branch id")?;
    let branch = u32::from_str_radix(next, 16).map_err(|e| e.to_string())?;

    let (mut inputs, mut total, mut fee) = (Vec::new(), 0u64, 10_000u64);
    for c in coins(from, tip)?.0.into_iter().take(100) {
        total += c.value;
        inputs.push(c);
        fee = 5_000 * (inputs.len() as u64 * weight).max(2);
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
    let mut outputs = [amount.to_le_bytes().to_vec(), with_len(&to_script)].concat();
    let mut count = 1;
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
    for c in &inputs {
        prevouts.extend(&c.prevout);
        amounts.extend(c.value.to_le_bytes());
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

    let mut tx = header.clone();
    tx.extend(size(inputs.len()));
    for c in &inputs {
        let txin = [&c.prevout[..], &c.value.to_le_bytes(), &script, &sequence].concat();
        let transparent = [common.clone(), blake(b"Zcash___TxInHash", &txin)].concat();
        let digest = [
            blake(b"ZTxIdHeadersHash", &header),
            blake(b"ZTxIdTranspaHash", &transparent),
            blake(b"ZTxIdSaplingHash", &[]),
            blake(b"ZTxIdOrchardHash", &[]),
        ]
        .concat();
        let hash: [u8; 32] = blake(&person, &digest).try_into().unwrap();
        let sign = |sk: &SecretKey| {
            let mut sig = secp
                .sign_ecdsa(&Message::from_digest(hash), sk)
                .serialize_der()
                .to_vec();
            sig.push(1);
            sig
        };
        let script_sig = match &signer {
            Signer::Single(sk) => {
                let pk = sk.public_key(&secp).serialize();
                [with_len(&sign(sk)), with_len(&pk)].concat()
            }
            Signer::Multi(keys, redeem) => {
                let mut out = vec![0u8]; // OP_0
                for sk in keys {
                    out.extend(with_len(&sign(sk)));
                }
                out.extend([0x4c, redeem.len() as u8]); // OP_PUSHDATA1
                out.extend(redeem);
                out
            }
        };
        tx.extend(&c.prevout);
        tx.extend(with_len(&script_sig));
        tx.extend(sequence);
    }
    tx.push(count);
    tx.extend(&outputs);
    tx.extend([0, 0, 0]);

    let txid = rpc("sendrawtransaction", json!([hex::encode(tx)]))?;
    println!("Отправлено {} (комиссия {})", show(amount), show(fee));
    println!("txid={}", txid.as_str().unwrap_or("?"));
    println!("Перевод подтвердится в следующем блоке.");
    Ok(())
}

fn msend(fund: &str, key1: &str, key2: &str, to: &str, amount: u64) -> Res<()> {
    let text = std::fs::read_to_string(fund).map_err(|_| "нет файла фонда")?;
    let field = |name: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(name))
            .map(str::trim)
            .ok_or(format!("в файле фонда нет {}", name))
    };
    let address = field("address=")?;
    let redeem = hex::decode(field("redeem_script=")?).map_err(|e| e.to_string())?;
    if redeem.len() != 105 || p2sh(&hash160(&redeem)) != script_for(address)? {
        return Err("redeem_script не подходит к адресу".into());
    }

    // подписи должны идти в том же порядке, что и ключи в скрипте
    let secp = Secp256k1::new();
    let mut keys = Vec::new();
    for path in [key1, key2] {
        let text = std::fs::read_to_string(path).map_err(|_| format!("нет файла {}", path))?;
        let w: Value = serde_json::from_str(&text).map_err(|_| "ключ повреждён")?;
        let bytes = hex::decode(w["secret_key"].as_str().ok_or("нет ключа")?)
            .map_err(|e| e.to_string())?;
        let sk = SecretKey::from_slice(&bytes).map_err(|e| e.to_string())?;
        let pk = sk.public_key(&secp).serialize();
        let place = redeem
            .windows(33)
            .position(|x| x == &pk[..])
            .ok_or(format!("ключ {} не из этого фонда", path))?;
        keys.push((place, sk));
    }
    keys.sort_by_key(|k| k.0);
    if keys[0].0 == keys[1].0 {
        return Err("нужны два разных ключа".into());
    }
    let keys = keys.into_iter().map(|k| k.1).collect();
    send(address, Signer::Multi(keys, redeem), to, amount)
}

fn run(args: &[&str]) -> Res<()> {
    match args {
        ["new", path] => create(path),
        ["address"] => {
            println!("{}", load()?.0);
            Ok(())
        }
        ["balance", rest @ ..] if rest.len() < 2 => {
            let address = match rest.first() {
                Some(a) => a.to_string(),
                None => load()?.0,
            };
            script_for(&address)?;
            let tip = rpc("getblockcount", json!([]))?.as_u64().ok_or("нет высоты")?;
            let (ready, waiting) = coins(&address, tip)?;
            println!("Адрес:    {}", address);
            println!("Доступно: {}", show(ready.iter().map(|c| c.value).sum()));
            println!("Зреет:    {}", show(waiting));
            Ok(())
        }
        ["send", to, amount] => {
            let (from, sk) = load()?;
            send(&from, Signer::Single(sk), to, parse_amount(amount)?)
        }
        ["msend", fund, key1, key2, to, amount] => {
            msend(fund, key1, key2, to, parse_amount(amount)?)
        }
        _ => Err("команды: new ФАЙЛ | address | balance [АДРЕС] | send АДРЕС СУММА | msend ФОНД КЛЮЧ1 КЛЮЧ2 АДРЕС СУММА".into()),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    if let Err(e) = run(&args) {
        eprintln!("Ошибка: {}", e);
        std::process::exit(1);
    }
}
