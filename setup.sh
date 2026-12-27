#!/bin/bash
# Bellira одной командой: ставит Yggdrasil, подключает и запускает узел
set -e
DIR=$(cd "$(dirname "$0")" && pwd)
[ "$(id -u)" != 0 ] || { echo "Запускайте без sudo: ./setup.sh"; exit 1; }
echo "Будет установлен Yggdrasil (сеть поверх интернета) и правило"
echo "файрвола, которое закрывает ваш компьютер от других её участников."
read -rp "Продолжить? [y/N] " ok
[[ "$ok" =~ ^[yY]$ ]] || exit 0

if command -v dnf >/dev/null; then
  command -v yggdrasil >/dev/null || {
    sudo dnf -y copr enable neilalexander/yggdrasil-go
    sudo dnf -y install yggdrasil; }
  sudo dnf -y install nftables curl python3
elif command -v apt-get >/dev/null; then
  sudo apt-get update
  sudo apt-get install -y nftables curl python3 gnupg
  command -v yggdrasil >/dev/null || {
    export GNUPGHOME=$(mktemp -d)
    gpg --fetch-keys https://neilalexander.s3.dualstack.eu-west-2.amazonaws.com/deb/key.txt
    sudo mkdir -p /usr/local/apt-keys
    gpg --export 1C5162E133015D81A811239D1840CDAC6011C5EA |
      sudo tee /usr/local/apt-keys/yggdrasil-keyring.gpg >/dev/null
    echo 'deb [signed-by=/usr/local/apt-keys/yggdrasil-keyring.gpg] http://neilalexander.s3.dualstack.eu-west-2.amazonaws.com/deb/ debian yggdrasil' |
      sudo tee /etc/apt/sources.list.d/yggdrasil.list >/dev/null
    sudo apt-get update
    sudo apt-get install -y yggdrasil; }
else
  echo "Поддерживаются Fedora, Ubuntu и Debian"; exit 1
fi

# закрываем всё входящее из Yggdrasil, кроме порта Bellira
sudo tee /etc/yggdrasil-bellira.nft >/dev/null <<'NFT'
table inet bellira_ygg
delete table inet bellira_ygg
table inet bellira_ygg {
  chain input {
    type filter hook input priority -10; policy accept;
    iifname "ygg0" ct state established,related accept
    iifname "ygg0" meta l4proto ipv6-icmp accept
    iifname "ygg0" tcp dport 18233 accept
    iifname "ygg0" drop
  }
}
NFT
sudo mkdir -p /etc/systemd/system/yggdrasil.service.d
printf '[Service]\nExecStartPre=+/usr/bin/env nft -f /etc/yggdrasil-bellira.nft\n' |
  sudo tee /etc/systemd/system/yggdrasil.service.d/bellira.conf >/dev/null

CONF=$(systemctl cat yggdrasil | grep -oE '/etc/[A-Za-z/]*yggdrasil\.conf' | head -1)
CONF=${CONF:-/etc/yggdrasil.conf}
OLD=$(mktemp); NEW=$(mktemp)
if sudo test -s "$CONF"; then
  sudo cp "$CONF" "$CONF.before-bellira"
  sudo yggdrasil -useconffile "$CONF" -normaliseconf -json > "$OLD"
else
  yggdrasil -genconf -json > "$OLD"
fi
curl -fsSL https://raw.githubusercontent.com/yggdrasil-network/public-peers/master/europe/russia.md > "$NEW"
python3 - "$OLD" "$NEW" <<'PY'
import json, re, sys
conf = json.load(open(sys.argv[1]))
peers = list(dict.fromkeys(re.findall(r'(?:tls|tcp)://[^\s`<>)]+', open(sys.argv[2]).read())))[:6]
if not conf.get('Peers'):
    assert peers, 'не нашёл публичные узлы'
    conf['Peers'] = peers
conf['IfName'] = 'ygg0'
json.dump(conf, open(sys.argv[1], 'w'), indent=2)
PY
sudo tee "$CONF" < "$OLD" >/dev/null
rm -f "$OLD" "$NEW"
sudo systemctl daemon-reload
sudo systemctl enable yggdrasil
sudo systemctl restart yggdrasil
echo "Подключаюсь..."; sleep 10
exec "$DIR/start.sh" "$(cat "$DIR/seed.txt")"
