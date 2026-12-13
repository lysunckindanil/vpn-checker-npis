"""Observe only our own test questions on physical Windows interfaces."""
import ctypes
from dataclasses import dataclass
import secrets
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor

from ..model import Result, State
from ..capture import Adapter, PacketMonitor, physical_adapters


@dataclass(frozen=True)
class DNSReading:
    total: int
    adapters: tuple[Adapter, ...] = ()
    hits: int = 0
    replies: int = 0
    error: str = ""


def resolve(name):
    # Query only the Windows DNS client, using its configured resolver and transport.
    dns = ctypes.WinDLL("dnsapi.dll")
    query = dns.DnsQuery_W
    query.argtypes = [ctypes.c_wchar_p, ctypes.c_ushort, ctypes.c_uint32,
                      ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p]
    query.restype = ctypes.c_long
    records = ctypes.c_void_p()
    status = query(name + ".", 1, 0x1000, None, ctypes.byref(records), None)
    if records.value:
        free = dns.DnsFree
        free.argtypes = [ctypes.c_void_p, ctypes.c_int]
        free.restype = None
        free(records, 1)
    # Random subdomains normally return NXDOMAIN, which is a valid DNS reply.
    return status in (0, 9003, 9501)


def wire_name(name):
    return b"".join(bytes([len(label)]) + label.encode("ascii")
                    for label in name.split(".")) + b"\0"


def probe_in_packet(packet, ipv6, markers):
    """Match a complete outgoing DNS question over UDP or single-segment TCP/53."""
    if not ipv6:
        if len(packet) < 20 or packet[0] >> 4 != 4 or packet[6] & 31 or packet[7]:
            return None
        header = (packet[0] & 15) * 4
        if header < 20:
            return None
        proto, segment = packet[9], packet[header:]
    else:
        # Windows IPv6 raw sockets normally strip the IP header.
        proto, segment = None, packet
        if len(packet) >= 48 and packet[0] >> 4 == 6 and packet[6] in (6, 17):
            if packet[42:44] == b"\x00\x35":
                proto, segment = packet[6], packet[40:]
    if len(segment) < 20 or segment[2:4] != b"\x00\x35":
        return None
    offsets = []
    if proto in (None, 17):
        offsets.append(8)
    if proto in (None, 6):
        tcp_size = (segment[12] >> 4) * 4
        if tcp_size >= 20:
            offsets.append(tcp_size + 2)
    for offset in offsets:
        dns = segment[offset:]
        if len(dns) < 17 or dns[2] & 0x80 or dns[4:6] != b"\x00\x01":
            continue
        question = dns[12:].lower()
        for marker in markers:
            if question.startswith(marker + b"\x00\x01\x00\x01"):
                return marker
    return None


class Monitor(PacketMonitor):
    def __init__(self, adapters, markers):
        self.hits = set()
        def observe(packet, ipv6):
            marker = probe_in_packet(packet, ipv6, markers)
            if marker:
                self.hits.add(marker)
        super().__init__(adapters, observe)


def random_name():
    return "npis-" + secrets.token_hex(8) + ".example.com"


class DNSCheck:
    key = "dns"
    title = "Открытые DNS-запросы"
    service = "Системный DNS"
    help_sections = (
        ("Зачем нужен DNS",
         "Чтобы открыть сайт, компьютер узнаёт его IP по имени, например example.com. Если запрос идёт открытым текстом, в сети могут увидеть имя сайта. Содержимого страниц в таком запросе нет."),
        ("Что проверяем",
         "Windows запрашивает случайные имена в example.com. Смотрим, видны ли они открытым текстом на Wi-Fi или Ethernet. Учитываем только имена текущего замера."),
        ("Как читать результат",
         "Открытое имя при включённом VPN — признак утечки. Если без VPN имена уже скрыты, например из-за защищённого DNS, сравнить результаты нельзя. Путь зашифрованных запросов DoH и DoT этот тест не определяет."),
    )

    def __init__(self, admin):
        self.admin = admin
        self.description = ("Видны ли имена сайтов за пределами туннеля?" if admin else
                            "Для наблюдения нужны права администратора.")

    def health(self):
        if not self.admin:
            if not resolve(random_name()):
                return Result(State.ERROR, "Windows не получила ответ на тестовый DNS-запрос.")
            return Result(State.LIMITED, "DNS отвечает. Для наблюдения за запросами нужны права администратора.")
        probe = self.measure(1)
        if probe.error or not probe.replies:
            return Result(State.ERROR, probe.error or "Нет ответа на тестовый DNS-запрос.")
        adapters = ", ".join(dict.fromkeys(a.alias for a in probe.adapters))
        return Result(State.READY, f"DNS отвечает. Доступ к адаптерам есть ({adapters}).")

    def measure(self, count):
        if not self.admin:
            return DNSReading(count, error=self.description)
        adapters = ()
        try:
            adapters = physical_adapters()
            if not adapters:
                return DNSReading(count, error="Нет активного физического адаптера.")
            names = [random_name() for _ in range(count)]
            with Monitor(adapters, [wire_name(n) for n in names]) as monitor:
                with ThreadPoolExecutor(max_workers=count) as pool:
                    replies = sum(pool.map(resolve, names))
                time.sleep(0.45)
            error = monitor.error
            if not monitor.received and not error:
                error = "На адаптере нет пакетов. Проверьте подключение."
            return DNSReading(count, adapters, len(monitor.hits), replies, error)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            code = getattr(exc, "winerror", None) or getattr(exc, "returncode", None)
            msg = "Нет доступа к адаптеру"
            if isinstance(exc, subprocess.SubprocessError):
                msg = "Нет списка адаптеров Windows"
            return DNSReading(count, adapters, error=f"{msg} (код {code or type(exc).__name__}).")

    def evaluate(self, baseline, current):
        if baseline is not None and current.hits:
            return Result(State.LEAK, f"Вне туннеля видно {current.hits} из {current.total} тестовых имён.")
        if current.error:
            return Result(State.UNKNOWN, current.error)
        control = baseline or current
        if control.error:
            return Result(State.UNKNOWN, control.error)
        if control.hits != control.total:
            return Result(State.UNKNOWN, f"Без VPN видно {control.hits} из {control.total} имён. Возможно, DNS уже зашифрован.")
        if current.replies != current.total or control.replies != control.total:
            return Result(State.UNKNOWN, "Получены не все ответы DNS. Повторите замер.")
        if baseline is None:
            return Result(State.READY, "Тестовые имена видны. Можно сравнить с VPN.")
        if baseline.adapters != current.adapters:
            return Result(State.UNKNOWN, "Сеть изменилась. Начните заново в одной сети.")
        return Result(State.OK, "Тестовые имена не видны в открытом виде.")
