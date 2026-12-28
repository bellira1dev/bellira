#!/bin/bash
# Запуск узла Bellira:  ./start.sh IP_УЗЛА:18233
# Без майнинга:         MINE=false ./start.sh IP_УЗЛА:18233
set -e
DIR=$(cd "$(dirname "$0")" && pwd)
PEER=$1
[[ "$PEER" =~ ^[A-Za-z0-9.-]+:[0-9]+$ ]] || { echo "Укажите адрес узла сети: ./start.sh IP:18233"; exit 1; }
command -v curl >/dev/null || { echo "Установите curl"; exit 1; }
MINE=${MINE:-true}
W=$HOME/bellira-wallet
mkdir -p "$W" && chmod 700 "$W"
if [ -f "$W/wallet.gpg" ]; then
  ADDR=$(cat "$W/address.txt")
else
  [ -f "$W/wallet.json" ] || "$DIR/bellira" new "$W/wallet.json"
  ADDR=$("$DIR/bellira" address)
fi
sed -e "s/^miner_address *=.*/miner_address = \"$ADDR\"/" \
    -e "s/^internal_miner *=.*/internal_miner = $MINE/" \
    -e "s/^initial_testnet_peers *=.*/initial_testnet_peers = [\"$PEER\"]/" \
    "$DIR/bellira.toml" > "$W/node.toml"
echo "Ваш адрес: $ADDR"
echo "Сделайте копию файла $W/wallet.json и никому его не отправляйте."
exec "$DIR/zebrad" -c "$W/node.toml" start
