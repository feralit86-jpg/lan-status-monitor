# LAN Status Monitor

Консольная утилита для мониторинга доступности устройств в локальной сети.
Python 3.x, **только стандартная библиотека** — сторонние пакеты не требуются.

## Возможности

- Скан /24 — ping + ARP + TCP + reverse-DNS + OUI-справочник производителей
- Проверка списка из `devices.json`
- История проверок в `history.csv`
- Статистика доступности по каждому устройству
- Уведомления при смене статуса `ONLINE → OFFLINE`
- Периодический запуск с настраиваемым интервалом
- Два интерфейса: интерактивное меню и CLI на `argparse`

## Требования

- Python 3.8+
- Windows 10/11 (полная поддержка) или Linux (`--check`, `--stats`, `--interval`)

## Установка

```powershell
git clone https://github.com/feralit86-jpg/lan-status-monitor.git
cd lan-status-monitor
```

Сторонние пакеты не нужны — запускайте сразу.

## Быстрый старт

1. Скопируйте пример конфига и поправьте под свою сеть:

```powershell
copy devices.example.json devices.json
```

Внутри — список устройств:

```json
[
  {"name": "router",  "ip": "192.168.1.1"},
  {"name": "nas",     "ip": "192.168.1.10"},
  {"name": "printer", "hostname": "hp-laserjet.local"}
]
```

2. Проверьте список:

```powershell
python main.py --check
```

Ожидаемый вывод:

```text
Имя                    Адрес            Статус      мс
---------------------------------------------------------
router                 192.168.1.1      ONLINE       1
nas                    192.168.1.10     OFFLINE
printer                hp-laserjet.local ONLINE      12
```

## Использование

### CLI (argparse)

```powershell
python main.py                        # интерактивное меню
python main.py --scan                 # однократный скан /24
python main.py --check                # проверить список из devices.json
python main.py --check --interval 60  # периодически раз в минуту
python main.py --stats                # статистика за всю историю
python main.py --version              # версия
python main.py --help                 # справка
```

Свои пути к файлам:

```powershell
python main.py --check --config my_devices.json --history my_history.csv
```

### Интерактивное меню

```text
  1. Сканировать сеть /24
  2. Проверить список из конфига
  3. Показать историю
  4. Показать статистику
  0. Выход
```

## Форматы файлов

### devices.json — входной список (F-01)

Массив объектов. У каждого — `name` и хотя бы одно из `ip` / `hostname`.

| Поле       | Обязательно | Описание                        |
|------------|-------------|---------------------------------|
| `name`     | да          | Отображаемое имя                |
| `ip`       | *           | IPv4-адрес                      |
| `hostname` | *           | Имя хоста (если нет IP)         |

`*` — нужно указать хотя бы одно из двух.

### history.csv — история проверок (F-06)

Создаётся автоматически при первом `--check`. Колонки:

```csv
timestamp,name,ip,status,ms
2026-12-25 13:08:15,router,192.168.1.1,ONLINE,1
2026-12-25 13:08:15,nas,192.168.1.10,OFFLINE,
```

## Структура проекта

```text
lan-status-monitor/
  main.py                  # весь код
  devices.example.json     # пример конфига
  README.md
  .gitignore
  docs/                    # документация
    BUGS.md
    PRODUCT_DESCRIPTION.md
    USER_GUIDE.md
  screenshots/             # скриншоты работы
```

## Документация

- [docs/PRODUCT_DESCRIPTION.md](docs/PRODUCT_DESCRIPTION.md) — описание продукта
- [docs/USER_GUIDE.md](docs/USER_GUIDE.md) — руководство пользователя
- [docs/BUGS.md](docs/BUGS.md) — известные ограничения

## Известные ограничения

- OUI-справочник производителей неполный (~30 записей). Устройства без совпадения отображаются MAC-адресом.
- Скан /24 доступен только на Windows (`ipconfig`, `route`, `arp`).
- Reverse-DNS ограничен таймаутом 1 с.
- Свой ПК в скане определяется принудительно.
