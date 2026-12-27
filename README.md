# Bellira

Экспериментальная криптовалюта на базе Zcash (узел Zebra).

**Статус: тестовая сеть.** Монеты ничего не стоят, сеть может быть
перезапущена с нуля. Это не инвестиционное предложение.

## Правила
- Блок: цель 75 секунд, Equihash 200,9
- Награда: 6,25 (майнеру 5,4375, в Dev Fund 0,8125)
- Уменьшение вдвое каждые 1 680 000 блоков, всего около 21 млн
- Dev Fund: 13% в первые 1 680 000 блоков
- Фонд: мультисиг 2 из 3, все три ключа у основателя
- Награду за блок можно тратить после 100 блоков
- Переводы по умолчанию открытые. Скрытые поддерживает протокол,
  но в кошельке их пока нет

## Отличия от Zebra
Разрешена трата награды майнинга на прозрачный адрес.

## Сборка узла
    git clone -b bellira https://github.com/bellira1dev/bellira-node
    cd bellira-node
    cargo build --release --features internal-miner --bin zebrad

## Кошелёк
    cd wallet && cargo build --release
    ./target/release/bellira new ~/bellira-wallet.json

Файл кошелька никому не отправляйте.

## Запуск узла
1. В bellira.toml впишите свой адрес (для майнинга включите
   internal_miner) и адрес узла сети в initial_testnet_peers.
2. ./target/release/zebrad -c bellira.toml start

## Скачать и запустить (Linux x86_64, Ubuntu 22.04 и новее)
1. Скачайте архив из раздела Releases и распакуйте:
   `tar xzf bellira-*.tar.gz && cd bellira-*/`
2. Запустите с адресом узла сети: `./start.sh IP:18233`
3. Баланс (в другом окне): `./bellira balance`

Кошелёк создаётся сам в `~/bellira-wallet/wallet.json`.

## Подключение через Yggdrasil
1. Установите Yggdrasil: https://yggdrasil-network.github.io/installation.html
2. Добавьте публичные узлы в Peers и запустите службу.
3. Запустите узел (кавычки обязательны):
   `./start.sh '[200:b848:b65d:ec33:be0:9ad7:8f4a:c5ad]:18233'`

Первый узел пока работает на ноутбуке основателя и бывает выключен.

## Одна команда (Fedora, Ubuntu, Debian)
Распакуйте архив из Releases и в его папке выполните `./setup.sh`.
В следующий раз: `./start.sh "$(cat seed.txt)"`
