# Bebes на своём Linux-сервере

Примеры на этой странице используют одиночный профиль. Для выдачи разных ключей нескольким пользователям используйте [инструкцию по персональным доступам](user-access.md). Она передаёт IPv4-пакеты между интерфейсами TUN по TLS 1.3/TCP. Для двух компьютеров нужны Linux с доступным `/dev/net/tun`, `iproute2` и право на настройку сети. Поддерживаемые цели сборки — Linux amd64 и arm64. В примерах MTU равен 1400, адрес сервера в туннеле равен `10.77.0.1/30`, клиента — `10.77.0.2/30`. Если этот диапазон уже занят, используйте изолированный стенд.

## Сборка

В корне исходного проекта запустите `CGO_ENABLED=0 go build -o bebes ./cmd/bebes`. Для сборки на другой ОС добавьте `GOOS=linux GOARCH=amd64` или `GOOS=linux GOARCH=arm64` перед командой. Функция `provision` может создать ссылку на компьютере разработчика.

## Первый запуск на одном тестовом Linux

Этот пример создаёт две временные сетевые среды с отдельными TCP/IP-стеками. Внешний канал проходит через пару виртуальных Ethernet-интерфейсов. ICMP внутри туннеля проходит через оба TUN. Выполняйте в root-оболочке Bash, из каталога с бинарником `./bebes`, на тестовой машине. Понадобятся также OpenSSL, ping и ss.

```bash
set -eu
BEBES_BIN="$(realpath ./bebes)"
BEBES_LAB="$(mktemp -d)"
cd "$BEBES_LAB"
umask 077
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -keyout key.pem -out cert.pem -subj /CN=bebes-lab \
  -addext 'subjectAltName=IP:192.0.2.1'
"$BEBES_BIN" provision -endpoint 192.0.2.1:8443 -profile client.link

ip netns add bebes-lab-s
ip netns add bebes-lab-c
ip link add bbl-s type veth peer name bbl-c
ip link set bbl-s netns bebes-lab-s
ip link set bbl-c netns bebes-lab-c
for ns in bebes-lab-s bebes-lab-c; do
  ip -n "$ns" link set lo up
  ip netns exec "$ns" ip tuntap add dev bb0 mode tun
  ip -n "$ns" link set bb0 mtu 1400 up
done
ip -n bebes-lab-s addr add 192.0.2.1/30 dev bbl-s
ip -n bebes-lab-s link set bbl-s up
ip -n bebes-lab-c addr add 192.0.2.2/30 dev bbl-c
ip -n bebes-lab-c link set bbl-c up
ip -n bebes-lab-s addr add 10.77.0.1/30 dev bb0
ip -n bebes-lab-c addr add 10.77.0.2/30 dev bb0

ip netns exec bebes-lab-s "$BEBES_BIN" server -listen 192.0.2.1:8443 \
  -cert cert.pem -key key.pem -profile client.link -tun bb0 &
BEBES_SERVER_PID=$!
for attempt in $(seq 1 30); do
  if ip netns exec bebes-lab-s ss -Hltn 'sport = :8443' | grep -q .; then break; fi
  sleep 0.1
done
ip netns exec bebes-lab-c "$BEBES_BIN" client -ca cert.pem -profile client.link -tun bb0 &
BEBES_CLIENT_PID=$!
for attempt in $(seq 1 10); do
  if ip netns exec bebes-lab-c ping -c 1 -W 1 10.77.0.1; then break; fi
done
ip netns exec bebes-lab-c ping -c 3 -W 2 10.77.0.1
```

Успешные ответы должны приходить с `10.77.0.1`. На этом шаге тестируется передача сетевых пакетов и проверка сертификата. Чтобы завершить стенд, остановите оба процесса и удалите только что созданные пространства имён.

```bash
kill "$BEBES_CLIENT_PID" "$BEBES_SERVER_PID"
wait "$BEBES_CLIENT_PID" || true
wait "$BEBES_SERVER_PID" || true
ip netns del bebes-lab-c
ip netns del bebes-lab-s
```

Временный каталог `$BEBES_LAB` содержит закрытый ключ и профиль этого однодневного стенда. Для использования на телефоне нужен сертификат, которому доверяет устройство.

## Свой сервер и ссылка для Bebes Client

На выделенной тестовой VM укажите настоящее DNS-имя своего узла. У этого имени должен быть действительный TLS-сертификат с полной цепочкой. Откройте входящий TCP-порт 8443 в настройках своей среды. Команды предполагают, что бинарник лежит в текущем каталоге, а сетевые команды выполняются с правами root. Постоянный TUN можно создать с владельцем `ip tuntap add dev bb0 mode tun user ИМЯ` и запустить сервис от этого пользователя с доступом к ключу.

```bash
umask 077
./bebes provision -endpoint vpn.example.org:8443 -profile node.link
ip tuntap add dev bb0 mode tun
ip addr add 10.77.0.1/30 dev bb0
ip link set bb0 mtu 1400 up
./bebes server -listen :8443 -cert /path/fullchain.pem -key /path/privkey.pem \
  -profile node.link -tun bb0
```

Передайте содержимое `node.link` владельцу клиентского устройства по защищённому каналу. Ссылка даёт доступ к узлу как пароль. Закрытый ключ сертификата остаётся на сервере. Команда `provision` создаёт только новый файл с режимом 0600. Для отзыва доступа создайте новый файл и перезапустите сервер с ним. Одновременный импорт одной ссылки на несколько устройств возможен, но шлюз обслужит только одно подключение. Сервер завершает сессию после 15 минут без входящих кадров. Текущий CLI подключается однократно.

### Выход в интернет с выделенной VM

Сначала проверьте работу внутри туннеля. Для полноценного выхода подключите IPv4-forwarding и NAT на хосте с публичной связностью. Следующий пример использует nftables на отдельной тестовой VM без конфликтующих правил. Поменяйте `ens3` на фактический WAN-интерфейс. На шлюзе с действующим firewall интегрируйте разрешение обратного established-трафика и ограничение назначения в существующие цепочки. Таблица ниже ограничивает доступ клиента к самому хосту и локальным сетям и разрешает ответный трафик только для открытых клиентом соединений. Дополните набор запрещённых сетей адресами управления своего провайдера и собственными внутренними префиксами.

```bash
sysctl -w net.ipv4.ip_forward=1
nft -f - <<'NFT'
table ip bebes_demo {
  set local_only {
    type ipv4_addr
    flags interval
    elements = { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8,
                 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16,
                 224.0.0.0/4, 240.0.0.0/4 }
  }
  chain input {
    type filter hook input priority filter; policy accept;
    iifname "bb0" ip daddr 10.77.0.1 ip protocol icmp icmp type echo-request accept
    iifname "bb0" drop
  }
  chain forward {
    type filter hook forward priority filter; policy accept;
    iifname "bb0" ip daddr @local_only drop
    iifname "bb0" oifname "ens3" ip saddr 10.77.0.2 accept
    iifname "bb0" drop
    oifname "bb0" ip daddr 10.77.0.2 ct state established,related accept
    oifname "bb0" drop
  }
  chain nat {
    type nat hook postrouting priority srcnat; policy accept;
    oifname "ens3" ip saddr 10.77.0.2 masquerade
  }
}
NFT
```

Эти примеры изменяют настройки выделенной VM до перезагрузки. Через шлюз должен проходить также DNS-трафик клиента. Мобильный клиент задаёт свой DNS в системном VPN. При ручном тесте на Linux настройте DNS выбранным сетевым менеджером.

### Linux-клиент для своего сервера

Создайте клиентский TUN теми же командами, что на сервере, с адресом `10.77.0.2/30` вместо `10.77.0.1/30`. Сохраните приватный профиль в `client.link` с правами 0600. Запустите `./bebes client -profile client.link -tun bb0`. Публичный сертификат проверяется через системное хранилище доверия.

Для первого теста оставьте текущий маршрут по умолчанию и выполните `ping 10.77.0.1`. Для теста интернет-выхода достаточно пустить в TUN один адрес вашего тестового веб-сервера командой `ip route add АДРЕС_ТЕСТА/32 dev bb0` и скачать оттуда известный файл.

Для полного туннеля в отдельной клиентской VM с IPv4 и одним шлюзом заранее закрепите публичный адрес VPN обычным маршрутом `ip route add АДРЕС_VPN/32 via ПРЕЖНИЙ_ШЛЮЗ dev WAN`. Получить фактические значения можно через `ip -4 route get АДРЕС_VPN`. Для имени с несколькими A-записями понадобится маршрут для каждого возможного адреса. В этой версии используйте IPv4-среду без внешнего IPv6 либо заблокируйте внешний IPv6 средствами клиентской ОС. Когда узел подключен, добавьте `ip route add 0.0.0.0/1 dev bb0` и `ip route add 128.0.0.0/1 dev bb0`, выберите DNS, доступный через туннель, и проверьте наблюдаемый IP выхода. Для завершения удалите эти два более специфичных маршрута, затем маршрут до VPN и восстановите прежний DNS. Linux CLI не устанавливает блокировку утечек, не меняет DNS и не управляет маршрутами.
