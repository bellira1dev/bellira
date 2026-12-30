// Чтение баланса через RPC узла
use orchard::keys::{FullViewingKey, Scope};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::process::Command;
use zcash_primitives::transaction::Transaction;
use zcash_protocol::consensus::BranchId;

type Res<T> = Result<T, String>;

pub fn rpc(method: &str, params: Value) -> Res<Value> {
    let home = std::env::var("HOME").map_err(|e| e.to_string())?;
    let cookie = std::fs::read_to_string(format!("{home}/.cache/zebra/.cookie"))
        .map_err(|_| "нет cookie: запущен ли узел?")?;
    let body = json!({"jsonrpc":"1.0","id":"w","method":method,"params":params}).to_string();
    let out = Command::new("curl")
        .args(["-s", "--user", cookie.trim(), "-H", "content-type: application/json"])
        .args(["--data-binary", &body, "http://127.0.0.1:18232/"])
        .output()
        .map_err(|e| e.to_string())?;
    let v: Value = serde_json::from_slice(&out.stdout).map_err(|_| "узел не отвечает")?;
    if !v["error"].is_null() {
        return Err(format!("{method}: {}", v["error"]));
    }
    Ok(v["result"].clone())
}

pub fn show(v: u64) -> String {
    format!("{}.{:08}", v / 100_000_000, v % 100_000_000)
}

fn tip() -> Res<u64> {
    rpc("getblockcount", json!([]))?.as_u64().ok_or("нет высоты".into())
}

// (доступно, зреет)
pub fn open_balance(address: &str) -> Res<(u64, u64)> {
    let tip = tip()?;
    let list = rpc("getaddressutxos", json!([{"addresses":[address]}]))?;
    let (mut ready, mut waiting) = (0, 0);
    for u in list.as_array().ok_or("неверный ответ узла")? {
        let value = u["satoshis"].as_u64().ok_or("нет суммы")?;
        if u["height"].as_u64().ok_or("нет высоты")? + 100 > tip {
            let tx = rpc("getrawtransaction", json!([u["txid"], 1]))?;
            if !tx["vin"][0]["coinbase"].is_null() {
                waiting += value;
                continue;
            }
        }
        ready += value;
    }
    Ok((ready, waiting))
}

pub fn hidden_balance(fvk: &FullViewingKey) -> Res<u64> {
    let ivks = [fvk.to_ivk(Scope::External), fvk.to_ivk(Scope::Internal)];
    let mut notes = Vec::new();
    let mut spent = HashSet::new();
    for height in 1..=tip()? {
        let block = rpc("getblock", json!([height.to_string(), 1]))?;
        for id in block["tx"].as_array().ok_or("нет транзакций")? {
            let raw = rpc("getrawtransaction", json!([id, 0]))?;
            let data = hex::decode(raw.as_str().ok_or("не hex")?).map_err(|e| e.to_string())?;
            let tx = Transaction::read(&data[..], BranchId::Nu5).map_err(|e| e.to_string())?;
            let Some(bundle) = tx.orchard_bundle() else {
                continue;
            };
            for action in bundle.actions() {
                spent.insert(action.nullifier().to_bytes());
            }
            for found in bundle.decrypt_outputs_with_keys(&ivks) {
                let note = found.2;
                notes.push((note.nullifier(fvk).to_bytes(), note.value().inner()));
            }
        }
    }
    Ok(notes.iter().filter(|n| !spent.contains(&n.0)).map(|n| n.1).sum())
}
