"""Compare independent HTTPS requests over IPv4."""
from dataclasses import dataclass
import ipaddress
import subprocess
import time

from ..model import Result, State
from ..windows import SYSTEM, run


@dataclass(frozen=True)
class IPReading:
    ips: tuple[str, ...]
    total: int
    error: str = ""

    @property
    def stable(self):
        return len(self.ips) == self.total and len(set(self.ips)) == 1


def public_ip():
    value = run([SYSTEM / "curl.exe", "-q", "-4", "--noproxy", "*",
                 "--fail", "--silent", "--show-error", "--max-time", "6",
                 "https://api.ipify.org"], 9)
    addr = ipaddress.IPv4Address(value.decode("ascii").strip())
    if not addr.is_global or addr.is_multicast:
        raise ValueError("Unexpected IPv4")
    return str(addr)


class IPv4Check:
    key = "ipv4"
    title = "Публичный IPv4"
    service = "api.ipify.org"
    description = "Какой адрес видят сайты при подключении через VPN?"
    help_sections = (
        ("Что такое публичный IPv4",
         "Это адрес, с которого ваш запрос приходит на сайт. Его могут использовать сразу несколько устройств. По нему часто можно определить провайдера и примерный регион."),
        ("Что делает VPN Check",
         "Сервис ipify возвращает адрес, с которого получил запрос. Мы обращаемся к нему дважды без VPN и пять раз после подключения. Адреса показаны в главном окне."),
        ("Как читать результат",
         "Если хотя бы один раз виден исходный IP, проверьте, включён ли полный туннель и нет ли исключений. Новый IP относится только к этим запросам. Для IPv6 и других приложений нужны отдельные проверки."),
    )

    def measure(self, count):
        ips, error = [], ""
        for n in range(count):
            if n:
                time.sleep(0.55)
            try:
                ips.append(public_ip())
            except subprocess.CalledProcessError as exc:
                error = f"ipify недоступен (curl {exc.returncode})."
            except (OSError, ValueError, subprocess.TimeoutExpired):
                error = "Не удалось получить публичный IPv4 от ipify."
        return IPReading(tuple(ips), count, error)

    def health(self):
        ip = self.measure(1)
        if not ip.stable:
            return Result(State.ERROR, ip.error)
        return Result(State.READY, f"Сервис ответил. Текущий IPv4 — {ip.ips[0]}.")

    def evaluate(self, baseline, current):
        values = tuple(dict.fromkeys(current.ips))
        if baseline is None:
            if current.stable:
                return Result(State.READY, "Исходный адрес получен.", values)
            return Result(State.UNKNOWN, current.error or "Адрес меняется. Повторите замер без VPN.", values)
        if not baseline.stable:
            return Result(State.UNKNOWN, "Нет стабильного исходного IP. Начните заново.", values)
        count = current.ips.count(baseline.ips[0])
        if count:
            return Result(State.LEAK, f"Исходный адрес виден в {count} из {len(current.ips)} ответов.", values)
        if len(current.ips) != current.total:
            return Result(State.UNKNOWN, current.error or "Получены не все ответы от ipify.", values)
        return Result(State.OK, "Сайт не увидел исходный адрес ни в одном ответе.", values)
