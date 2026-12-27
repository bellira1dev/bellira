// ospend СУММА АДРЕС   (АДРЕС: tm..., t2... или скрытый из 86 hex-символов)
use incrementalmerkletree::{Position, Retention};
use orchard::{
    builder::{Builder, BundleType},
    bundle::{BundleVersion, TxVersion},
    circuit::{OrchardCircuitVersion, ProvingKey},
    keys::{FullViewingKey, Scope, SpendAuthorizingKey, SpendingKey},
    tree::MerkleHashOrchard,
    value::NoteValue,
    Address,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use shardtree::{store::memory::MemoryShardStore, ShardTree};
use std::process::Command;
use zcash_primitives::transaction::Transaction;
use zcash_protocol::consensus::BranchId;

fn rpc(method: &str, params: Value) -> Value {
    let home = std::env::var("HOME").unwrap();
    let cookie = std::fs::read_to_string(format!("{home}/.cache/zebra/.cookie"))
        .expect("нет cookie: запущена ли нода?");
    let body = json!({"jsonrpc":"1.0","id":"o","method":method,"params":params}).to_string();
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

enum Dest {
    Open(Vec<u8>),
    Hidden(Address),
}

fn parse_dest(text: &str) -> Dest {
    if text.len() == 86 {
        let raw: [u8; 43] = hex::decode(text).expect("не hex").try_into().unwrap();
        let a = Option::<Address>::from(Address::from_raw_address_bytes(&raw));
        return Dest::Hidden(a.expect("плохой скрытый адрес"));
    }
    let raw = bs58::decode(text).into_vec().expect("плохой адрес");
    let check = Sha256::digest(Sha256::digest(&raw[..22.min(raw.len())]));
    assert!(raw.len() == 26 && raw[22..] == check[..4], "ошибка в адресе");
    let script = match [raw[0], raw[1]] {
        [0x1D, 0x25] => [&[0x76, 0xa9, 0x14][..], &raw[2..22], &[0x88, 0xac]].concat(),
        [0x1C, 0xBA] => [&[0xa9, 0x14][..], &raw[2..22], &[0x87]].concat(),
        _ => panic!("нужен адрес tm..., t2... или скрытый"),
    };
    Dest::Open(script)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    assert!(args.len() == 2, "использование: ospend СУММА АДРЕС");
    let amount = (args[0].parse::<f64>().expect("сумма") * 100_000_000.0).round() as u64;
    assert!(amount > 0, "сумма должна быть больше нуля");
    let dest = parse_dest(&args[1]);

    let text = std::fs::read_to_string(format!("{}/bellira-wallet/orchard_wallet.json", std::env::var("HOME").unwrap())).expect("нет orchard_wallet.json");
    let w: Value = serde_json::from_str(&text).expect("файл повреждён");
    let bytes: [u8; 32] = hex::decode(w["spending_key"].as_str().expect("нет spending_key"))
        .expect("ключ не hex")
        .try_into()
        .expect("неверная длина ключа");
    let sk = Option::<SpendingKey>::from(SpendingKey::from_bytes(bytes)).expect("плохой ключ");
    let fvk = FullViewingKey::from(&sk);
    let ivks = [fvk.to_ivk(Scope::External), fvk.to_ivk(Scope::Internal)];

    // проходим всю цепь: дерево всех скрытых монет и наши среди них
    let tip = rpc("getblockcount", json!([])).as_u64().unwrap();
    let mut tree: ShardTree<MemoryShardStore<MerkleHashOrchard, u32>, 32, 16> =
        ShardTree::new(MemoryShardStore::empty(), 100);
    let mut position = 0u64;
    let mut notes = Vec::new(); // (заметка, позиция)
    let mut spent = Vec::new();
    for height in 1..=tip {
        let block = rpc("getblock", json!([height.to_string(), 1]));
        for id in block["tx"].as_array().expect("нет транзакций") {
            let raw = rpc("getrawtransaction", json!([id, 0]));
            let data = hex::decode(raw.as_str().expect("не hex")).unwrap();
            let tx = Transaction::read(&data[..], BranchId::Nu5).expect("разбор транзакции");
            let Some(bundle) = tx.orchard_bundle() else {
                continue;
            };
            let found = bundle.decrypt_outputs_with_keys(&ivks);
            for (i, action) in bundle.actions().iter().enumerate() {
                spent.push(action.nullifier().to_bytes());
                let mine = found
                    .iter()
                    .find(|f| f.0 == i && f.2.value().inner() > 0);
                let retention = match mine {
                    Some(f) => {
                        notes.push((f.2, position));
                        Retention::Marked
                    }
                    None => Retention::Ephemeral,
                };
                tree.append(MerkleHashOrchard::from_cmx(action.cmx()), retention)
                    .expect("дерево");
                position += 1;
            }
        }
    }
    notes.retain(|(n, _)| !spent.contains(&n.nullifier(&fvk).to_bytes()));
    assert!(!notes.is_empty(), "нет непотраченных скрытых монет");
    tree.checkpoint(0).expect("checkpoint");
    let root = tree.root_at_checkpoint_id(&0).unwrap().expect("корень");

    // выбираем монеты и считаем комиссию
    let open = matches!(dest, Dest::Open(_)) as u64;
    let (mut chosen, mut total, mut fee) = (Vec::new(), 0u64, 0u64);
    for (note, pos) in notes {
        total += note.value().inner();
        chosen.push((note, pos));
        let outs = if open == 1 { 1 } else { 2 };
        fee = 5_000 * ((chosen.len() as u64).max(outs).max(2) + open);
        if total >= amount + fee {
            break;
        }
    }
    assert!(total >= amount + fee, "не хватает скрытых монет");
    let change = total - amount - fee;

    let info = rpc("getblockchaininfo", json!([]));
    let next = info["consensus"]["nextblock"].as_str().unwrap();
    let branch = u32::from_str_radix(next, 16).unwrap();
    let old = [0xc2d6_d0b4u32, 0xc8e7_1055, 0x4dec_4df0].contains(&branch);
    let (version, circuit) = if old {
        eprintln!("ВНИМАНИЕ: сеть использует старую уязвимую схему Orchard");
        (BundleVersion::orchard_insecure_v1(), OrchardCircuitVersion::InsecurePreNu6_2)
    } else {
        (BundleVersion::orchard_v2(), OrchardCircuitVersion::FixedPostNu6_2)
    };

    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    let mut builder = Builder::new(
        BundleType::DEFAULT,
        version,
        version.default_flags(),
        root.into(),
    )
    .expect("builder");
    for (note, pos) in &chosen {
        let path = tree
            .witness_at_checkpoint_id(Position::from(*pos), &0)
            .unwrap()
            .expect("путь в дереве");
        builder
            .add_spend(fvk.clone(), *note, path.into())
            .expect("трата");
    }
    if let Dest::Hidden(to) = &dest {
        builder
            .add_output(None, *to, NoteValue::from_raw(amount), [0u8; 512])
            .expect("получатель");
    }
    if change > 0 {
        let back = fvk.address_at(0u32, Scope::Internal);
        builder
            .add_output(None, back, NoteValue::from_raw(change), [0u8; 512])
            .expect("сдача");
    }
    let (unauth, _) = builder.build::<i64>(&mut rng).expect("build").expect("пусто");
    let orchard_digest: [u8; 32] = unauth.commitment(TxVersion::V5).expect("digest").into();

    let mut header = Vec::new();
    for x in [0x8000_0005u32, 0x26A7_270A, branch, 0, tip as u32 + 40] {
        header.extend(x.to_le_bytes());
    }
    let mut outputs = Vec::new();
    let transparent = if let Dest::Open(script) = &dest {
        outputs.extend(amount.to_le_bytes());
        outputs.extend(size(script.len()));
        outputs.extend(script);
        let parts = [
            blake(b"ZTxIdPrevoutHash", &[]),
            blake(b"ZTxIdSequencHash", &[]),
            blake(b"ZTxIdOutputsHash", &outputs),
        ]
        .concat();
        blake(b"ZTxIdTranspaHash", &parts)
    } else {
        blake(b"ZTxIdTranspaHash", &[])
    };
    let all = [
        blake(b"ZTxIdHeadersHash", &header),
        transparent,
        blake(b"ZTxIdSaplingHash", &[]),
        orchard_digest.to_vec(),
    ]
    .concat();
    let person = [&b"ZcashTxHash_"[..], &branch.to_le_bytes()].concat();
    let sighash: [u8; 32] = blake(&person, &all).try_into().unwrap();

    eprintln!("строю доказательство, это может занять несколько минут...");
    let pkey = ProvingKey::build(circuit);
    let proven = unauth.create_proof(&pkey, &mut rng).expect("proof");
    let bundle = proven
        .apply_signatures(rng, sighash, &[SpendAuthorizingKey::from(&sk)])
        .expect("подпись");

    let mut tx = header;
    tx.push(0); // открытых входов нет
    tx.push(open as u8);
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
    tx.extend(size(proof.len()));
    tx.extend_from_slice(proof);
    for a in bundle.actions() {
        tx.extend(<[u8; 64]>::from(a.authorization()));
    }
    tx.extend(<[u8; 64]>::from(bundle.authorization().binding_signature()));

    let txid = rpc("sendrawtransaction", json!([hex::encode(tx)]));
    println!("Отправлено из скрытого пула! txid={}", txid.as_str().unwrap_or("?"));
}
