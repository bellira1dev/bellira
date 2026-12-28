#!/bin/bash
# Один кошелёк: address | balance | send АДРЕС СУММА | shield СУММА | spend СУММА АДРЕС | lock
set -e
set -o pipefail
DIR=$(cd "$(dirname "$0")" && pwd)
W=$HOME/bellira-wallet
GPG="gpg --quiet --no-symkey-cache $GPG_EXTRA"
usage() { sed -n '2p' "$0" | cut -c3-; exit 1; }

lock() {
  [ -f "$W/wallet.gpg" ] && { echo "Кошелёк уже зашифрован."; exit 0; }
  [ -f "$W/wallet.json" ] && [ -f "$W/orchard_wallet.json" ] ||
    { echo "Нужны оба файла кошелька (seed new или seed restore)."; exit 1; }
  umask 077
  echo "Придумайте пароль. Затем введите его ещё раз для проверки."
  tar -C "$W" -cf - wallet.json orchard_wallet.json |
    $GPG --symmetric --cipher-algo AES256 --s2k-count 65011712 -o "$W/wallet.gpg.new"
  SUM=$($GPG --decrypt "$W/wallet.gpg.new" | tar -xOf - wallet.json orchard_wallet.json | sha256sum)
  [ "$SUM" = "$(cat "$W/wallet.json" "$W/orchard_wallet.json" | sha256sum)" ] ||
    { rm -f "$W/wallet.gpg.new"; echo "Проверка не прошла, ничего не удалено."; exit 1; }
  grep -o '"address":"tm[^"]*"' "$W/wallet.json" | cut -d'"' -f4 > "$W/address.txt"
  mv "$W/wallet.gpg.new" "$W/wallet.gpg"
  rm -f "$W/wallet.json" "$W/orchard_wallet.json"
  echo "Зашифровано: $W/wallet.gpg. Без пароля восстановить можно только по 24 словам."
}

[ $# -ge 1 ] || usage
CMD=$1; shift
case $CMD in
  lock) lock; exit 0 ;;
  address|balance|send|shield|spend) ;;
  *) usage ;;
esac

RUN=$HOME
if [ -f "$W/wallet.gpg" ]; then
  # расшифровка только в память, после команды всё стирается
  RUN=$(mktemp -d -p /dev/shm)
  trap 'rm -rf "$RUN"' EXIT
  mkdir -m 700 "$RUN/bellira-wallet"
  $GPG --decrypt "$W/wallet.gpg" | tar -C "$RUN/bellira-wallet" -xf -
  ln -s "$HOME/.cache" "$RUN/.cache"
fi

case $CMD in
  address) HOME=$RUN "$DIR/bellira" address ;;
  balance) HOME=$RUN "$DIR/bellira" balance; HOME=$RUN "$DIR/obalance" ;;
  send)    HOME=$RUN "$DIR/bellira" send "$@" ;;
  shield)  HOME=$RUN "$DIR/shield" "$@" ;;
  spend)   HOME=$RUN "$DIR/ospend" "$@" ;;
esac
