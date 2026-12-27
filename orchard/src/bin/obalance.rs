use orchard::keys::{FullViewingKey, Scope, SpendingKey};
use serde_json::{json, Value};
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

fn main() {
    let text = std::fs::read_to_string(format!("{}/bellira-wallet/orchard_wallet.json", std::env::var("HOME").unwrap())).expect("нет orchard_wallet.json");
    let w: Value = serde_json::from_str(&text).expect("файл повреждён");
    let bytes: [u8; 32] = hex::decode(w["spending_key"].as_str().expect("нет spending_key"))
        .expect("ключ не hex")
        .try_into()
        .expect("неверная длина ключа");
    let sk = Option::<SpendingKey>::from(SpendingKey::from_bytes(bytes)).expect("плохой ключ");
    let fvk = FullViewingKey::from(&sk);
    let ivks = [fvk.to_ivk(Scope::External), fvk.to_ivk(Scope::Internal)];

    let tip = rpc("getblockcount", json!([])).as_u64().unwrap();
    let mut notes = Vec::new(); // (nullifier, сумма, высота)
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
            for action in bundle.actions() {
                spent.push(action.nullifier().to_bytes());
            }
            for found in bundle.decrypt_outputs_with_keys(&ivks) {
                let note = found.2;
                let value = note.value().inner();
                if value > 0 {
                    notes.push((note.nullifier(&fvk).to_bytes(), value, height));
                }
            }
        }
    }

    let mut total = 0u64;
    for (nullifier, value, height) in &notes {
        if spent.contains(nullifier) {
            continue;
        }
        total += value;
        println!("блок {height}: {}.{:08}", value / 100_000_000, value % 100_000_000);
    }
    println!("Скрытый баланс: {}.{:08}", total / 100_000_000, total % 100_000_000);
}
