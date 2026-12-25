"""
LAN Status Monitor  v0.4
Сканер локальной сети /24 и монитор списка устройств.

Возможности:
  - Скан /24: ping + ARP + TCP + reverse DNS + OUI-справочник.
  - Проверка списка из devices.json (F-01, F-02, F-03, F-04, F-05).
  - История в history.csv (F-06).
  - Статистика доступности (F-07).
  - Уведомления при смене статуса (F-08).
  - Периодический запуск (F-09).
  - Интерактивное меню и CLI (argparse).

Только стандартная библиотека Python 3.x.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import datetime
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from typing import NamedTuple, Optional


# ═══════════════════════════════ Конфигурация ════════════════════════════════

VERSION = 'v0.4'

DEFAULT_CONFIG  = 'devices.json'
DEFAULT_HISTORY = 'history.csv'

PING_TIMEOUT_MS = 500        # таймаут одного ping-пакета
PING_WORKERS    = 60         # потоков для ping-скана
TCP_WORKERS     = 30         # потоков для tcp-скана
TCP_TIMEOUT     = 0.4        # таймаут подключения к одному порту
DNS_TIMEOUT     = 1.0        # таймаут reverse-DNS
TCP_PORTS       = (80, 443, 445, 22, 8080, 3389, 135, 139, 53, 8443)

CREATE_NO_WINDOW = 0x08000000 if sys.platform == 'win32' else 0
TIME_RE = re.compile(r'([=<])\s*(\d+)\s*(?:мс|ms)', re.IGNORECASE)
IPV4_RE = re.compile(r'^(?:\d{1,3}\.){3}\d{1,3}$')

# Адаптеры, которые НЕ являются реальным подключением к LAN
VIRTUAL_ADAPTER_KEYWORDS = (
    'radmin', 'vpn', 'virtual', 'vmware', 'virtualbox', 'hyper-v',
    'vethernet', 'tap-windows', 'tap adapter', 'tailscale', 'zerotier',
    'wireguard', 'openvpn', 'hamachi', 'loopback', 'bluetooth',
    'isatap', 'teredo', 'pseudo-interface',
)
VIRTUAL_IP_PREFIXES = ('26.', '25.', '100.64.', '100.65.', '10.8.0.')

# OUI → производитель (первые 3 байта MAC). Небольшой справочник —
# для полного покрытия нужна база IEEE.
OUI_VENDORS = {
    'e4-aa-ea': 'Xiaomi',    'f0-a7-31': 'TP-Link',
    '38-d5-47': 'Intel',     'e0-d5-5e': 'Intel',
    '30-9c-23': 'Intel',     '00-e0-4c': 'Realtek',
    'b4-2e-99': 'GIGA-BYTE', '2c-4d-54': 'ASUS',
    '00-1d-7d': 'Intel',     '70-4d-7b': 'ASUS',
    'e4-9b-4f': 'Apple',     'a4-9b-4f': 'Apple',
    '98-59-7a': 'Apple',     '08-31-8b': 'Apple',
    'b0-95-75': 'TP-Link',   'dc-2c-6e': 'Xiaomi',
    'ac-15-a2': 'Xiaomi',    '0c-38-3e': 'Xiaomi',
    '0c-80-63': 'Xiaomi',    '00-66-be': 'Xiaomi',
    'a0-29-42': 'Intel',     'f8-fe-5e': 'Intel',
    '00-0b-0e': 'Xiaomi',    '4c-cc-6a': 'Xiaomi',
    '2c-7b-a0': 'Xiaomi',    '38-ea-3e': 'Huawei',
    'a4-f9-33': 'Xiaomi',    'b4-22-00': 'Xiaomi',
    '10-7b-44': 'Xiaomi',    'ec-8e-77': 'Xiaomi',
    'e8-5f-02': 'Huawei',
}


# ═══════════════════════════════ Модели данных ═══════════════════════════════

@dataclass
class Device:
    """Устройство, найденное в сети или заданное в конфиге."""
    name:     str = ''
    ip:       Optional[str] = None
    hostname: Optional[str] = None
    mac:      Optional[str] = None
    method:   str = 'ping'           # ping | self | tcp:<port> | arp
    ms:       Optional[str] = None


@dataclass
class CheckResult:
    """Результат одной проверки устройства (для таблицы и истории)."""
    timestamp: str
    name:      str
    address:   str                    # IP или hostname — как задано в конфиге
    status:    str                    # ONLINE | OFFLINE
    ms:        str = ''


class PingResult(NamedTuple):
    """Результат ping_host — можно распаковывать как кортеж."""
    address:  str
    ok:       bool
    ms:       Optional[str]
    hostname: Optional[str]


# ═══════════════════════════ Кодировка консоли ═══════════════════════════════

def setup_console() -> None:
    """UTF-8 для консоли — иначе Unicode-рамка развалится."""
    if sys.platform == 'win32':
        try:
            os.system('chcp 65001 >nul 2>&1')
        except Exception:
            pass
    try:
        sys.stdout.reconfigure(encoding='utf-8')
    except Exception:
        pass


# ═══════════════════════════ Системные команды ══════════════════════════════

def run_cmd(args: list[str], timeout: int = 10) -> str:
    """Запускает команду и возвращает stdout.

    Windows: OEM-кодировка cp866 (русская консоль).
    Linux/macOS: utf-8 (локаль).
    """
    try:
        r = subprocess.run(
            args, capture_output=True, timeout=timeout,
            creationflags=CREATE_NO_WINDOW,
        )
        if not r.stdout:
            return ''
        enc = 'cp866' if sys.platform == 'win32' else 'utf-8'
        return r.stdout.decode(enc, errors='replace')
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return ''


# ═══════════════════════ Определение основного адаптера ══════════════════════

def is_virtual_adapter(name: str) -> bool:
    return any(k in name.lower() for k in VIRTUAL_ADAPTER_KEYWORDS)


def is_virtual_ip(ip: str) -> bool:
    return any(ip.startswith(p) for p in VIRTUAL_IP_PREFIXES)


def _route_default_metrics() -> dict[str, int]:
    """{IP-интерфейса: метрика} из таблицы маршрутов по умолчанию."""
    metrics: dict[str, int] = {}
    for line in run_cmd(['route', 'print', '0.0.0.0']).splitlines():
        parts = line.split()
        if (len(parts) >= 5
                and parts[0] == '0.0.0.0'
                and parts[1] == '0.0.0.0'
                and IPV4_RE.match(parts[3])):
            try:
                metrics[parts[3]] = int(parts[4])
            except ValueError:
                pass
    return metrics


def _get_local_ip_linux() -> tuple[Optional[str], Optional[str]]:
    """Linux: IP берём из `ip route get 1.1.1.1` (строка «src X.X.X.X»)."""
    try:
        out = subprocess.run(
            ['ip', 'route', 'get', '1.1.1.1'],
            capture_output=True, text=True, timeout=3,
        ).stdout
        m = re.search(r'\bsrc\s+(\d{1,3}(?:\.\d{1,3}){3})', out)
        if m:
            return m.group(1), 'default'
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass
    # fallback: адрес хоста
    try:
        ip = socket.gethostbyname(socket.gethostname())
        if not ip.startswith(('127.', '169.254.')):
            return ip, 'hostname'
    except socket.gaierror:
        pass
    return None, None


def get_local_ip() -> tuple[Optional[str], Optional[str]]:
    if sys.platform != 'win32':
        return _get_local_ip_linux()
    
    out = run_cmd(['ipconfig', '/all'])
    candidates: list[tuple[str, str]] = []

    for block in re.split(r'(?m)^(?=\S)', out):
        lines = block.splitlines()
        if not lines:
            continue
        header = lines[0].rstrip()
        if not header.endswith(':') or not re.search(r'adapter|адаптер', header, re.I):
            continue

        name = header.rstrip(':').strip()
        text = '\n'.join(lines[1:])

        if re.search(r'Среда.*отключ[её]н|Media disconnected', text, re.I):
            continue

        ip_m = re.search(r'IPv4[^\d]*(\d{1,3}(?:\.\d{1,3}){3})', text)
        if not ip_m:
            continue
        ip = ip_m.group(1)
        if ip.startswith(('127.', '169.254.')):
            continue
        if is_virtual_adapter(name) or is_virtual_ip(ip):
            continue

        gw_ok = bool(re.search(
            r'(?:Основной шлюз|Default Gateway)[^\n]*\d+\.\d+\.\d+\.\d+'
            r'|(?:Основной шлюз|Default Gateway)\s*\n\s+\d+\.\d+\.\d+\.\d+',
            text,
        ))
        if not gw_ok:
            continue

        candidates.append((ip, name))

    if not candidates:
        return None, None

    if len(candidates) > 1:
        metrics = _route_default_metrics()
        candidates.sort(key=lambda c: metrics.get(c[0], 9999))

    return candidates[0]


# ═══════════════════════════ Проверка одного хоста ═══════════════════════════

def reverse_dns(ip: str, timeout: float = DNS_TIMEOUT) -> Optional[str]:
    """IP → hostname с жёстким таймаутом (в отдельном daemon-потоке)."""
    result: list[Optional[str]] = [None]

    def worker() -> None:
        try:
            result[0] = socket.gethostbyaddr(ip)[0]
        except (socket.herror, socket.gaierror, OSError):
            pass

    t = threading.Thread(target=worker, daemon=True)
    t.start()
    t.join(timeout)
    return result[0]


def ping_host(address: str) -> PingResult:
    """Пинг адреса (IP или hostname).

    Windows: ping -n 1 -w <ms>
    Linux/macOS: ping -c 1 -W <sec>
    Без флага -a / -n: reverse-DNS делаем сами с коротким таймаутом.
    Reverse-DNS вызывается только если адрес — IP.
    """
    if sys.platform == 'win32':
        cmd = ['ping', '-n', '1', '-w', str(PING_TIMEOUT_MS), address]
        timeout = PING_TIMEOUT_MS // 1000 + 2
    else:
        # В Linux -W в секундах; округляем вверх, чтобы 500 мс → 1 с
        sec = max(1, (PING_TIMEOUT_MS + 999) // 1000)
        cmd = ['ping', '-c', '1', '-W', str(sec), address]
        timeout = sec + 2

    out = run_cmd(cmd, timeout=timeout)
    if 'TTL=' not in out.upper() and 'ttl=' not in out:
        return PingResult(address, False, None, None)

    m = TIME_RE.search(out)
    if m:
        ms = f'<{m.group(2)}' if m.group(1) == '<' else m.group(2)
    else:
        ms = '—'

    hostname = reverse_dns(address) if IPV4_RE.match(address) else address
    return PingResult(address, True, ms, hostname)


def tcp_check(ip: str) -> Optional[int]:
    """Первый открытый TCP-порт из TCP_PORTS или None."""
    for port in TCP_PORTS:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(TCP_TIMEOUT)
                if s.connect_ex((ip, port)) == 0:
                    return port
        except OSError:
            continue
    return None


def get_arp_table() -> dict[str, str]:
    """{ip: mac} из arp -a."""
    table: dict[str, str] = {}
    pat = r'(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})'
    for line in run_cmd(['arp', '-a']).splitlines():
        m = re.search(pat, line)
        if m:
            ip = m.group(1)
            mac = m.group(2).replace(':', '-').lower()
            if mac != 'ff-ff-ff-ff-ff-ff':
                table[ip] = mac
    return table


# ════════════════════════════ Сбор устройств (скан /24) ══════════════════════

def collect_devices(prefix: str, local_ip: Optional[str]) -> dict[str, Device]:
    """Возвращает {ip: Device} для всех найденных устройств в подсети prefix."""
    ips = [f'{prefix}.{i}' for i in range(1, 255)]
    devices: dict[str, Device] = {}

    # 1. Ping-скан
    with concurrent.futures.ThreadPoolExecutor(max_workers=PING_WORKERS) as ex:
        futures = [ex.submit(ping_host, ip) for ip in ips]
        for f in concurrent.futures.as_completed(futures):
            try:
                res = f.result()
            except Exception:
                continue
            if res.ok:
                devices[res.address] = Device(
                    name=res.hostname or '',
                    method='ping',
                    ms=res.ms,
                )

    # 2. ARP-таблица — после ping-скана она уже наполнена
    arp = {ip: mac for ip, mac in get_arp_table().items()
           if ip.startswith(prefix + '.')}

    # 3. TCP-скан тех, кто есть в ARP, но не ответил на ping
    candidates = [ip for ip in arp if ip not in devices]
    with concurrent.futures.ThreadPoolExecutor(max_workers=TCP_WORKERS) as ex:
        futures = {ex.submit(tcp_check, ip): ip for ip in candidates}
        for f in concurrent.futures.as_completed(futures):
            ip = futures[f]
            try:
                port = f.result()
            except Exception:
                port = None
            method = f'tcp:{port}' if port else 'arp'
            devices[ip] = Device(mac=arp[ip], method=method)

    # Подставим MAC тем, кому он ещё не назначен
    for ip, d in devices.items():
        if d.mac is None and ip in arp:
            d.mac = arp[ip]

    # Свой ПК — принудительно: в своей ARP-таблице он не появляется
    if local_ip and local_ip.startswith(prefix + '.'):
        hostname = socket.gethostname()
        if local_ip in devices:
            devices[local_ip].name = hostname
        else:
            devices[local_ip] = Device(name=hostname, method='self', ms='<1')

    return devices


# ════════════════════════════ Идентификация ══════════════════════════════════

def is_randomized_mac(mac: Optional[str]) -> bool:
    """Locally administered MAC (второй hex-символ 2/6/A/E) — обычно телефон."""
    if not mac or '-' not in mac:
        return False
    return mac.split('-')[0][1].lower() in '26ae'


def device_label(d: Device) -> str:
    """читаемое имя для колонки «Устройство»."""
    if d.name:
        return d.name
    if not d.mac:
        return '—'
    if is_randomized_mac(d.mac):
        return '— (random MAC)'
    return OUI_VENDORS.get(d.mac[:8], d.mac)


def ip_key(ip: str) -> tuple[int, ...]:
    return tuple(int(p) for p in ip.split('.'))


def sort_key_ip_or_name(s: str) -> tuple[int, object]:
    """Сортировка по IP, если это IP; иначе — по строке."""
    if IPV4_RE.match(s):
        return 0, ip_key(s)
    return 1, s


# ══════════════════════════════ Отрисовка таблицы ════════════════════════════

INNER = 80
COLS_BASE = [(3, 'right'), (18, 'left'), (16, 'left'), (8, 'center'), (5, 'right')]
WEIGHTS   = [0, 2, 1, 0, 0]      # № Устройство Адрес Стат мс — «жадность» колонок


def _distribute(inner: int, cols: list[tuple[int, str]]) -> list[tuple[int, str]]:
    """Распределяет ширину с весами: маленькие колонки не раздуваются."""
    target = inner - 2 - (len(cols) - 1) - 2
    base = [w for w, _ in cols]
    total_weight = sum(WEIGHTS)

    diff = target - sum(base)
    if diff == 0:
        return list(cols)
    if diff < 0:
        raise ValueError(f'INNER={inner} слишком мал: минимум {sum(base) + 8}')

    out: list[tuple[int, str]] = []
    leftover = diff
    for i, ((w, a), wt) in enumerate(zip(cols, WEIGHTS)):
        if wt == 0:
            out.append((w, a))
        else:
            add = diff * wt // total_weight
            out.append((w + add, a))
            leftover -= add
    for i, wt in enumerate(WEIGHTS):
        if wt != 0:
            w, a = out[i]
            out[i] = (w + leftover, a)
            break
    return out


COLS  = _distribute(INNER, COLS_BASE)
B_TOP = '╔' + '═' * INNER + '╗'
B_SEP = '╠' + '═' * INNER + '╣'
B_BOT = '╚' + '═' * INNER + '╝'


def text_row(text: str) -> str:
    return '║' + str(text).center(INNER)[:INNER] + '║'


def cells_row(values: list[object]) -> str:
    parts = []
    for (w, align), v in zip(COLS, values):
        v = str(v)
        if len(v) > w:
            v = v[:w]
        parts.append(v.rjust(w) if align == 'right'
                     else v.center(w) if align == 'center'
                     else v.ljust(w))
    body = '  ' + ' '.join(parts) + '  '
    assert len(body) == INNER, f'row length {len(body)} != {INNER}'
    return '║' + body + '║'


def _status_of(d: Device) -> tuple[str, str, str]:
    """(status_str, ms_str, category) для строки таблицы."""
    if d.method == 'ping':
        return 'ONLINE', d.ms or '—', 'online'
    if d.method == 'self':
        return 'ONLINE', d.ms or '<1', 'online'
    if d.method.startswith('tcp:'):
        return 'TCP:' + d.method.split(':', 1)[1], '—', 'tcp'
    return 'ARP', '—', 'arp'


def render(devices: dict[str, Device]) -> None:
    print(B_TOP)
    print(text_row(f'LAN Status Monitor  {VERSION}'))
    print(text_row('Проверка: ' + datetime.datetime.now().strftime('%d-%m-%Y %H:%M:%S')))
    print(B_SEP)
    print(cells_row(['#', 'Устройство', 'Адрес', 'Статус', 'мс']))
    print(B_SEP)

    if not devices:
        print(text_row('(устройства не найдены)'))
        print(B_SEP)
        print(text_row('Итого: 0 устройств'))
        print(B_BOT)
        return

    counters = {'online': 0, 'tcp': 0, 'arp': 0}
    for i, ip in enumerate(sorted(devices, key=ip_key), 1):
        d = devices[ip]
        status, ms, cat = _status_of(d)
        counters[cat] += 1
        print(cells_row([i, device_label(d), ip, status, ms]))

    print(B_SEP)
    summary = (f"Итого: {counters['online']} пинг, "
               f"{counters['tcp']} tcp, {counters['arp']} только ARP")
    print(text_row(summary))
    print(B_BOT)


# ═══════════════════ Конфиг, история, статистика (F-01, F-06, F-07) ══════════

def load_devices(path: str = DEFAULT_CONFIG) -> list[Device]:
    """F-01: читает список устройств из JSON."""
    if not os.path.exists(path):
        return []
    with open(path, encoding='utf-8') as f:
        data = json.load(f)
    items = data.get('devices', data) if isinstance(data, dict) else data
    return [
        Device(
            name=item.get('name') or item.get('ip') or item.get('hostname') or '',
            ip=item.get('ip'),
            hostname=item.get('hostname'),
        )
        for item in items
    ]


def append_history(path: str, results: list[CheckResult]) -> None:
    """F-06: дописывает строки в CSV."""
    new_file = not os.path.exists(path)
    fields = ['timestamp', 'name', 'ip', 'status', 'ms']
    with open(path, 'a', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=fields)
        if new_file:
            w.writeheader()
        for r in results:
            w.writerow({
                'timestamp': r.timestamp,
                'name':      r.name,
                'ip':        r.address,
                'status':    r.status,
                'ms':        r.ms,
            })


def load_last_status(path: str) -> dict[str, str]:
    """{адрес: последний_статус} из history.csv — для F-08 между запусками."""
    if not os.path.exists(path):
        return {}
    last: dict[str, str] = {}
    with open(path, encoding='utf-8') as f:
        for row in csv.DictReader(f):
            last[row['ip']] = row['status']
    return last


def show_stats(path: str = DEFAULT_HISTORY) -> None:
    """F-07: % доступности по каждому устройству."""
    if not os.path.exists(path):
        print('Истории пока нет:', path)
        return
    agg: dict[str, list[int]] = {}
    with open(path, encoding='utf-8') as f:
        for row in csv.DictReader(f):
            key = f"{row.get('name', '')} | {row.get('ip', '')}"
            s = agg.setdefault(key, [0, 0])
            s[0] += 1
            if row.get('status') == 'ONLINE':
                s[1] += 1
    print(f'{"Устройство":<40} {"Проверок":>8} {"Онлайн":>7} {"%":>6}')
    print('-' * 66)
    for key, (tot, on) in sorted(agg.items()):
        pct = 100 * on / tot if tot else 0
        print(f'{key:<40} {tot:>8} {on:>7} {pct:>5.1f}%')


def show_history(path: str = DEFAULT_HISTORY) -> None:
    if not os.path.exists(path):
        print('Истории пока нет.')
        return
    with open(path, encoding='utf-8') as f:
        print(f.read())


# ═══════════════════════ Проверка списка устройств (F-02..F-08) ══════════════

def check_devices(devices: list[Device]) -> list[CheckResult]:
    """F-02/F-04: проверка списка из конфига. Возвращает список результатов."""
    ts = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    results: list[CheckResult] = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=PING_WORKERS) as ex:
        futures: dict[concurrent.futures.Future, Device] = {}
        for d in devices:
            target = d.ip or d.hostname
            if target:
                futures[ex.submit(ping_host, target)] = d

        for f in concurrent.futures.as_completed(futures):
            d = futures[f]
            res = f.result()
            results.append(CheckResult(
                timestamp=ts,
                name=d.name or res.hostname or '',
                address=res.address,
                status='ONLINE' if res.ok else 'OFFLINE',
                ms=res.ms or '',
            ))

    return results


def render_results(results: list[CheckResult]) -> None:
    """F-03: таблица по результатам проверки списка."""
    print(f'\n{"Имя":<22} {"Адрес":<16} {"Статус":<8} {"мс":>5}')
    print('-' * 57)
    for r in sorted(results, key=lambda x: sort_key_ip_or_name(x.address)):
        print(f'{r.name:<22} {r.address:<16} {r.status:<8} {r.ms:>5}')


def report_changes(results: list[CheckResult],
                   prev_status: dict[str, str]) -> dict[str, str]:
    """F-08: печатает уведомления при смене статуса. Возвращает новый снимок."""
    for r in results:
        p = prev_status.get(r.address)
        if p and p != r.status:
            print(f'[!] {r.name} ({r.address}): {p} -> {r.status}')
    return {r.address: r.status for r in results}


def run_checks(devices: list[Device], history_path: str,
               interval: Optional[int] = None) -> list[CheckResult]:
    """Однократная (или периодическая) проверка списка.

    Объединяет F-02/F-04/F-06/F-08. Возвращает результаты последнего прогона.
    Прерывается по Ctrl+C.
    """
    prev = load_last_status(history_path)
    while True:
        results = check_devices(devices)
        render_results(results)
        prev = report_changes(results, prev)
        append_history(history_path, results)

        if not interval:
            return results
        print(f'  ... следующая проверка через {interval} с (Ctrl+C — стоп)')
        time.sleep(interval)


# ═══════════════════════════════ Скан /24 ════════════════════════════════════

def do_scan(local_ip: str, adapter_name: str, prefix: str) -> None:
    """Однократный скан /24 с шапкой и таблицей."""
    print(f'Основной адаптер: {adapter_name}')
    print(f'Локальный IP:    {local_ip}')
    print(f'Сканирую:        {prefix}.0/24 ... (несколько секунд)\n')
    render(collect_devices(prefix, local_ip))


# ═══════════════════════════ Интерфейс: меню ═════════════════════════════════

MENU_LINES = (
    '  1. Сканировать сеть /24',
    '  2. Проверить список из конфига',
    '  3. Показать историю',
    '  4. Показать статистику',
    '  0. Выход',
)


def print_menu() -> None:
    width = 38
    top = '╔' + '═' * width + '╗'
    sep = '╠' + '═' * width + '╣'
    bot = '╚' + '═' * width + '╝'
    title = f'LAN Status Monitor  {VERSION}'
    print('\n' + top)
    print('║' + title.center(width) + '║')
    print(sep)
    for line in MENU_LINES:
        print('║' + line.ljust(width) + '║')
    print(bot)


def print_empty_config_hint() -> None:
    print(f'Список пуст. Создайте {DEFAULT_CONFIG} в папке проекта:')
    print('  [')
    print('    {"name": "router",  "ip": "192.168.1.1"},')
    print('    {"name": "nas",     "ip": "192.168.1.10"},')
    print('    {"name": "printer", "hostname": "hp-laserjet.local"}')
    print('  ]')


def interactive_menu(local_ip: str, adapter_name: str, prefix: str) -> None:
    while True:
        print_menu()
        try:
            c = input('Выбор: ').strip()
        except (EOFError, KeyboardInterrupt):
            print('\nВыход.')
            return

        if c == '':
            continue
        if c == '0':
            return
        if c == '1':
            try:
                do_scan(local_ip, adapter_name, prefix)
            except KeyboardInterrupt:
                print('\nСкан прерван.')
        elif c == '2':
            devs = load_devices()
            if not devs:
                print_empty_config_hint()
                continue
            try:
                run_checks(devs, DEFAULT_HISTORY)
            except KeyboardInterrupt:
                print('\nПроверка прервана.')
        elif c == '3':
            show_history()
        elif c == '4':
            show_stats()
        else:
            print('Не понял выбор.')


# ═══════════════════════════ Интерфейс: argparse ═════════════════════════════

def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog='main.py',
        description='LAN Status Monitor — сканер /24 и монитор списка устройств',
        epilog='Примеры:\n'
               '  python main.py                        # меню\n'
               '  python main.py --scan                 # скан /24\n'
               '  python main.py --check                # проверка из devices.json\n'
               '  python main.py --check --interval 60  # периодически\n'
               '  python main.py --stats                # статистика',
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument('--version', action='version', version=f'%(prog)s {VERSION}')
    p.add_argument('--scan',     action='store_true', help='однократный скан /24')
    p.add_argument('--check',    action='store_true', help='проверить список из --config')
    p.add_argument('--config',   default=DEFAULT_CONFIG,  metavar='FILE')
    p.add_argument('--history',  default=DEFAULT_HISTORY, metavar='FILE')
    p.add_argument('--stats',    action='store_true', help='показать статистику')
    p.add_argument('--interval', type=int, metavar='SEC', help='периодический режим, сек')
    return p.parse_args()


# ══════════════════════════════ Точка входа ══════════════════════════════════

def main() -> None:
    setup_console()
    args = parse_args()

    local_ip, adapter_name = get_local_ip()
    if not local_ip:
        print('Не удалось найти активное сетевое подключение (Wi-Fi/Ethernet).')
        print('Проверьте, что адаптер подключён и у него есть IP и шлюз.')
        return
    prefix = '.'.join(local_ip.split('.')[:3])

    try:
        if args.stats:
            show_stats(args.history)
            return

        if args.scan:
            do_scan(local_ip, adapter_name, prefix)
            return

        if args.check or args.interval:
            devs = load_devices(args.config)
            if not devs:
                print('Список устройств пуст:', args.config)
                print_empty_config_hint()
                return
            run_checks(devs, args.history, args.interval)
            return

        # без аргументов — интерактивное меню
        interactive_menu(local_ip, adapter_name, prefix)
    except KeyboardInterrupt:
        print('\nОстановлено пользователем.')


if __name__ == '__main__':
    main()
