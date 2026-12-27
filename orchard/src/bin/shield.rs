// shield СУММА: монеты с wallet.json -> скрытый адрес из orchard_wallet.json
use incrementalmerkletree::Hashable;
use orchard::{
    builder::{Builder, BundleType},
    bundle::{BundleVersion, Flags, TxVersion},
    circuit::{OrchardCircuitVersion, ProvingKey},
    tree::MerkleHashOrchard,
    value::NoteValue,
    Address,
};
use ripemd::Ripemd160;
use secp256k1::{Message, Secp256k1, SecretKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::process::Command;

const COIN: u64 = 100_000_000;

fn home() -> String {
    std::env::var("HOME").unwrap()
}

fn read_json(path: &str) -> Value {
    let text = std::fs::read_to_string(path).unwrap_or_else(|_| panic!("нет файла {path}"));
    serde_json::from_str(&text).expect("файл повреждён")
}

fn rpc(method: &str, params: Value) -> Value {
    let cookie = std::fs::read_to_string(format!("{}/.cache/zebra/.cookie", home()))
        .expect("нет cookie: запущена ли нода?");
    let body = json!({"jsonrpc":"1.0","id":"s","method":method,"params":params}).to_string();
    let out = Command::new("curl")
        .args(["-s", "--user", cookie.trim(), "-H", "content-type: application/json"])
        .args(["--data-binary", &body, "http://127.0.0.1:18232/"])
        .output()
        .expect("curl");
    let v: Value = serde_json::from_slice(&out.stdout).expect("нода не отвечает");
    assert!(v["error"].is_null(), "ошибка {}: {}", method, v["error"]);
    v["result"].clone()
}

fn blake(person: &[u8], data: &[u8]) -> Vec<u8> {
    let mut p = blake2b_simd::Params::new();
    p.hash_length(32).personal(person);
    p.hash(data).as_bytes().to_vec()
}

fn size(n: usize) -> Vec<u8> {
    if n < 253 {
        vec![n as u8]
    } else {
        [&[253u8][..], &(n as u16).to_le_bytes()].concat()
    }
}

fn with_len(d: &[u8]) -> Vec<u8> {
    [size(d.len()), d.to_vec()].concat()
}

fn main() {
    let text = std::env::args().nth(1).unwrap_or_else(|| "1".into());
    let amount = (text.parse::<f64>().expect("сумма") * COIN as f64).round() as u64;
    assert!(amount > 0, "сумма должна быть больше нуля");

    let w = read_json(&format!("{}/bellira-wallet/wallet.json", home()));
    let from = w["address"].as_str().unwrap();
    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(&hex::decode(w["secret_key"].as_str().unwrap()).unwrap())
        .unwrap();
    let pk = sk.public_key(&secp).serialize();
    let hash = Ripemd160::digest(Sha256::digest(pk));
    let my_script = [&[0x76, 0xa9, 0x14][..], &hash, &[0x88, 0xac]].concat();

    let o = read_json(&format!("{}/bellira-wallet/orchard_wallet.json", home()));
    let raw: [u8; 43] = hex::decode(o["address"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let to = Option::<Address>::from(Address::from_raw_address_bytes(&raw))
        .expect("плохой скрытый адрес");

    let info = rpc("getblockchaininfo", json!([]));
    let tip = info["blocks"].as_u64().unwrap();
    let next = info["consensus"]["nextblock"].as_str().unwrap();
    let branch = u32::from_str_radix(next, 16).unwrap();

    // зрелые монеты
    let list = rpc("getaddressutxos", json!([{"addresses":[from]}]));
    let (mut inputs, mut total, mut fee) = (Vec::new(), 0u64, 15_000u64);
    for u in list.as_array().unwrap() {
        if u["height"].as_u64().unwrap() + 100 > tip {
            continue;
        }
        let mut prevout = hex::decode(u["txid"].as_str().unwrap()).unwrap();
        prevout.reverse();
        prevout.extend((u["outputIndex"].as_u64().unwrap() as u32).to_le_bytes());
        let value = u["satoshis"].as_u64().unwrap();
        total += value;
        inputs.push((prevout, value));
        fee = 5_000 * (inputs.len() as u64 + 2);
        if total >= amount + fee {
            break;
        }
    }
    assert!(total >= amount + fee, "не хватает зрелых монет");
    let change = total - amount - fee;

    // скрытая часть; до NU6.2 узел ждёт старую схему доказательства
    let old = [0xc2d6_d0b4u32, 0xc8e7_1055, 0x4dec_4df0].contains(&branch);
    let (version, circuit) = if old {
        eprintln!("ВНИМАНИЕ: сеть использует старую уязвимую схему Orchard");
        (BundleVersion::orchard_insecure_v1(), OrchardCircuitVersion::InsecurePreNu6_2)
    } else {
        (BundleVersion::orchard_v2(), OrchardCircuitVersion::FixedPostNu6_2)
    };
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    let anchor = MerkleHashOrchard::empty_root(32.into()).into();
    let mut builder = Builder::new(BundleType::DEFAULT, version, Flags::SPENDS_DISABLED, anchor)
        .expect("builder");
    builder
        .add_output(None, to, NoteValue::from_raw(amount), [0u8; 512])
        .expect("output");
    let (unauth, _) = builder.build::<i64>(&mut rng).expect("build").expect("пусто");
    let orchard_digest: [u8; 32] = unauth.commitment(TxVersion::V5).expect("digest").into();

    // подписи по ZIP-244
    let mut header = Vec::new();
    for x in [0x8000_0005u32, 0x26A7_270A, branch, 0, tip as u32 + 40] {
        header.extend(x.to_le_bytes());
    }
    let mut outputs = Vec::new();
    let mut n_out = 0u8;
    if change > 0 {
        outputs.extend(change.to_le_bytes());
        outputs.extend(with_len(&my_script));
        n_out = 1;
    }
    let script = with_len(&my_script);
    let sequence = 0xffff_ffffu32.to_le_bytes();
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
    let sighash = |txin: &[u8]| -> [u8; 32] {
        let transparent = [common.clone(), blake(b"Zcash___TxInHash", txin)].concat();
        let all = [
            blake(b"ZTxIdHeadersHash", &header),
            blake(b"ZTxIdTranspaHash", &transparent),
            blake(b"ZTxIdSaplingHash", &[]),
            orchard_digest.to_vec(),
        ]
        .concat();
        blake(&person, &all).try_into().unwrap()
    };

    eprintln!("строю доказательство, это может занять несколько минут...");
    let pkey = ProvingKey::build(circuit);
    let proven = unauth.create_proof(&pkey, &mut rng).expect("proof");
    let bundle = proven
        .apply_signatures(rng, sighash(&[]), &[])
        .expect("подпись Orchard");

    // сборка транзакции v5
    let mut tx = header.clone();
    tx.extend(size(inputs.len()));
    for (prevout, value) in &inputs {
        let txin = [&prevout[..], &value.to_le_bytes(), &script, &sequence].concat();
        let msg = Message::from_digest(sighash(&txin));
        let mut sig = secp.sign_ecdsa(&msg, &sk).serialize_der().to_vec();
        sig.push(1);
        tx.extend(prevout);
        tx.extend(with_len(&[with_len(&sig), with_len(&pk)].concat()));
        tx.extend(sequence);
    }
    tx.push(n_out);
    tx.extend(&outputs);
    tx.extend([0, 0]); // Sapling пуст
    tx.extend(size(bundle.actions().len()));
    for a in bundle.actions() {
        tx.extend(a.cv_net().to_bytes());
        tx.extend(a.nullifier().to_bytes());
        tx.extend(<[u8; 32]>::from(a.rk()));
        tx.extend(a.cmx().to_bytes());
        let note = a.encrypted_note();
        tx.extend_from_slice(note.epk_bytes.as_ref());
        tx.extend_from_slice(note.enc_ciphertext.as_ref());
        tx.extend_from_slice(note.out_ciphertext.as_ref());
    }
    tx.push(bundle.flags().to_byte(version).expect("flags"));
    tx.extend(bundle.value_balance().to_le_bytes());
    tx.extend(bundle.anchor().to_bytes());
    let proof: &[u8] = bundle.authorization().proof().as_ref();
    tx.extend(with_len(proof));
    for a in bundle.actions() {
        tx.extend(<[u8; 64]>::from(a.authorization()));
    }
    tx.extend(<[u8; 64]>::from(bundle.authorization().binding_signature()));

    let txid = rpc("sendrawtransaction", json!([hex::encode(tx)]));
    println!("Скрытый перевод отправлен! txid={}", txid.as_str().unwrap_or("?"));
}
