"""Local attribution of visible TLS server names to established Windows TCP sockets."""
import ctypes as ct
from ctypes import wintypes as wt
from dataclasses import dataclass
import socket
import struct
import time

from ..capture import PacketMonitor, ipv4_adapters
from ..model import Result, State
from ..processes import ProcessSelection, process_name


# A small, auditable catalogue of dedicated domains, not a list of CDN IPs.
CATALOGUE = {
    "google-analytics.com": "Google Analytics · аналитика",
    "doubleclick.net": "DoubleClick · реклама",
    "googlesyndication.com": "Google Ads · реклама",
    "googleadservices.com": "Google Ads · реклама",
    "mc.yandex.ru": "Яндекс Метрика · аналитика",
    "mc.yandex.com": "Яндекс Метрика · аналитика",
    "api2.amplitude.com": "Amplitude · аналитика",
    "api.eu.amplitude.com": "Amplitude · аналитика",
    "api.mixpanel.com": "Mixpanel · аналитика",
    "api-eu.mixpanel.com": "Mixpanel · аналитика",
    "appmetrica.yandex.net": "AppMetrica · аналитика",
    "appmetrica.yandex.ru": "AppMetrica · аналитика",
}


def classify(host):
    host = host.lower().rstrip(".")
    for domain, category in CATALOGUE.items():
        if host == domain or host.endswith("." + domain):
            return category
    return None


def server_name(data):
    """Read the visible host_name extension only. No decryption, no packet log."""
    if len(data) < 44 or data[:2] != b"\x16\x03" or data[5] != 1:
        return None
    def number(i):
        return struct.unpack_from(">H", data, i)[0]
    try:
        pos = 44 + data[43]  # ClientHello legacy session id
        pos += 2 + number(pos)
        pos += 1 + data[pos]
        end = min(len(data), 5 + number(3), pos + 2 + number(pos))
        pos += 2
        while pos + 4 <= end:
            kind, length = struct.unpack_from(">HH", data, pos)
            pos += 4
            if pos + length > end:
                return None
            if kind == 0 and length >= 6 and data[pos+2] == 0:
                size = number(pos+3)
                if size + 5 != length or number(pos) != size + 3 or size > 253:
                    return None
                return data[pos+5:pos+5+size].decode("ascii").lower().rstrip(".")
            pos += length
    except (struct.error, IndexError, UnicodeError):
        return None
    return None


def connection_owner(flow):
    # IP Helper returns network-order address/port pairs and little-endian DWORDs.
    table = ct.windll.iphlpapi.GetExtendedTcpTable
    size = wt.DWORD(16384)
    for _ in range(4):
        buf = ct.create_string_buffer(size.value)
        code = table(buf, ct.byref(size), False, socket.AF_INET, 4, 0)  # OWNER_PID_CONNECTIONS
        if code == 122:  # ERROR_INSUFFICIENT_BUFFER
            continue
        if code:
            raise OSError(code, "Не удалось прочитать таблицу TCP")
        count = struct.unpack_from("<I", buf)[0]
        for pos in range(4, 4 + count * 24, 24):
            if struct.unpack_from("!4sH2x4sH", buf, pos + 4) != flow:
                continue
            if struct.unpack_from("<I", buf, pos)[0] == 5:  # ESTABLISHED
                return struct.unpack_from("<I", buf, pos + 20)[0]
        return None
    raise OSError("Таблица TCP недоступна")


@dataclass(frozen=True)
class Contact:
    process: str
    host: str
    category: str


class Observation:
    def __init__(self, process: ProcessSelection):
        self.names = {g.name.casefold(): g.name for g in process.groups}
        self.seen = set()
        self.visible = 0
        self.hidden = 0
        self.contacts = set()

    def observe(self, packet, ipv6):
        if ipv6 or len(packet) < 46 or packet[9] != 6 or packet[6] & 31 or packet[7]:
            return
        tcp = (packet[0] & 15) * 4
        if tcp < 20 or len(packet) < tcp+20 or packet[tcp+2:tcp+4] != b"\x01\xbb":
            return
        payload = tcp + (packet[tcp+12] >> 4) * 4
        if payload < tcp+20 or packet[payload:payload+2] != b"\x16\x03" or packet[payload+5:payload+6] != b"\x01":
            return
        flow = (packet[12:16], int.from_bytes(packet[tcp:tcp+2], "big"), packet[16:20], 443)
        # Look up the current owner once, even when several names are selected.
        pid = connection_owner(flow)
        actual = process_name(pid) if pid else None
        owner = self.names.get(actual.casefold()) if actual else None
        if not owner:
            return
        host = server_name(packet[payload:])
        if not host:
            self.hidden += 1
            return
        self.seen.add(owner)
        self.visible += 1
        category = classify(host)
        if category:
            self.contacts.add(Contact(owner, host, category))

    def result(self):
        if self.contacts:
            summary = "\n".join(f"{c.process} → {c.host} · {c.category}"
                                for c in sorted(self.contacts, key=lambda c: (c.process, c.host)))
            return Result(State.CONTACT, "Найдены обращения к известным доменам.\n"
                          + summary + "\nСодержимое и источник пересылаемых запросов неизвестны.")
        if self.hidden:
            return Result(State.UNKNOWN, "Часть имён клиента не удалось прочитать. Подтверждённых контактов нет.")
        if not self.visible:
            return Result(State.UNKNOWN, "Не замечено новых TLS-соединений выбранного клиента с видимым именем. "
                          "Возможно, соединения уже были открыты или их создаёт другой процесс.")
        missing = sorted(set(self.names.values()) - self.seen)
        if missing:
            return Result(State.LIMITED, "Среди видимых соединений совпадений нет. Нет данных для " + ", ".join(missing) + ".")
        return Result(State.OK, f"Видимых обращений клиента — {self.visible}. Совпадений в локальном списке нет. "
                      "Это не исключает другую телеметрию.")


class TrackerCheck:
    key = "trackers"
    title = "Реклама и аналитика"
    description = "На втором шаге выберите один или несколько процессов VPN. Наблюдение за новыми соединениями займёт 60 секунд."
    help_sections = (
        ("Что проверяем", "В течение 60 секунд ищем новые HTTPS-соединения по IPv4 у всех процессов с выбранными именами, "
         "включая запущенные во время проверки. "
         "Сопоставляем видимое имя сервера с локальным списком, а соединение — с процессом Windows."),
        ("Как читать результат", "Контакт с сервисом аналитики не доказывает передачу личных данных. "
         "Служба VPN может пересылать запросы других приложений. У каждого совпадения указано имя процесса."),
        ("Границы проверки", "Нужны права администратора. Проверяются TCP/443 и видимый SNI. "
         "Учитываем одинаковые имена файлов даже из разных папок. Обращения до нажатия «ОК», процессы с другими именами, "
         "QUIC, IPv6 и скрытые имена могут остаться незамеченными."),
        ("Список доменов · версия 1", ", ".join(CATALOGUE)),
    )

    def __init__(self, admin=True):
        self.admin = admin

    def run(self, process, stop, progress):
        if not self.admin:
            return Result(State.LIMITED, "Для наблюдения нужны права администратора. Нажмите «Дать права».")
        if process is None:
            return Result(State.UNKNOWN, "Процесс VPN не выбран.")
        result = self._observe(process, stop, progress)
        return Result(result.state, f"{process}\n{result.note}")

    def _observe(self, process, stop, progress):
        gone = Result(State.UNKNOWN, "Выбранные процессы недоступны. Обновите список и повторите проверку.")
        if not process.running():
            return gone
        observation = Observation(process)
        adapters = ipv4_adapters(include_virtual=True)
        with PacketMonitor(adapters, observation.observe) as monitor:
            start = time.monotonic()
            while not stop.is_set() and not monitor.error:
                left = 60 - int(time.monotonic()-start)
                if left <= 0:
                    break
                progress(left)
                stop.wait(1)
        if monitor.error:
            return Result(State.ERROR, monitor.error)
        if stop.is_set() and not observation.contacts:
            return Result(State.UNKNOWN, "Наблюдение остановлено до завершения.")
        if not observation.contacts and not process.running():
            return gone
        return observation.result()
