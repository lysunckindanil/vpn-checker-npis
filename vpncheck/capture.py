"""Short-lived observation of the local Windows network adapters."""
import ipaddress
import json
import select
import socket
import threading
from dataclasses import dataclass

from .windows import SYSTEM, run


@dataclass(frozen=True)
class Adapter:
    index: int
    alias: str
    address: str


def physical_adapters(*, include_virtual=False):
    # DNS uses physical interfaces only. TLS attribution
    # can also observe the selected client's own connections on a TUN interface.
    script = r"""
    $ErrorActionPreference = 'Stop'
    [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
    $rows = foreach ($nic in Get-NetAdapter -Physical:$physical) {
        if ($nic.Status -ne 'Up') { continue }
        $addresses = @(Get-NetIPAddress -InterfaceIndex $nic.ifIndex |
            Where-Object { $_.AddressState -eq 'Preferred' })
        $dns6 = Get-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv6
        foreach ($family in 'IPv4','IPv6') {
            $a = $addresses | Where-Object { $_.AddressFamily -eq $family } |
                Sort-Object { $_.IPAddress -like 'fe80:*' }, IPAddress | Select-Object -First 1
            if (!$a) { continue }
            if ($family -eq 'IPv6' -and $a.IPAddress -like 'fe80:*' -and
                !($dns6.ServerAddresses | Where-Object { $_ -notlike 'fec0:0:0:ffff:*' })) { continue }
            [pscustomobject]@{index=[int]$nic.ifIndex;alias=$nic.Name;address=$a.IPAddress}
        }
    }
    ConvertTo-Json -Compress -InputObject @($rows)
    """
    path = SYSTEM / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    script = ("$physical = $false\n" if include_virtual else "$physical = $true\n") + script
    data = run([path, "-NoProfile", "-NonInteractive", "-Command", script], 20)
    rows = json.loads(data.decode("utf-8-sig"))
    return tuple(sorted((Adapter(**r) for r in rows), key=lambda a: (a.index, a.address)))


class PacketMonitor:
    """Short-lived, non-promiscuous Winsock monitor. No packet logs or files."""
    def __init__(self, adapters, on_packet):
        self.adapters = adapters
        self.on_packet = on_packet
        self.stop = threading.Event()
        self.sockets = {}
        self.received = set()
        self.error = ""
        self.thread = threading.Thread(target=self.listen, daemon=True)

    def __enter__(self):
        try:
            for adapter in self.adapters:
                addr = ipaddress.ip_address(adapter.address.split("%")[0])
                v6 = addr.version == 6
                sock = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET,
                                     socket.SOCK_RAW, socket.IPPROTO_IPV6 if v6 else socket.IPPROTO_IP)
                self.sockets[sock] = v6
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024 * 1024)
                if v6:
                    sock.bind((str(addr), 0, 0, adapter.index if addr.is_link_local else 0))
                else:
                    sock.bind((str(addr), 0))
                sock.ioctl(socket.SIO_RCVALL, 3)  # RCVALL_IPLEVEL, no promiscuous mode
                sock.setblocking(False)
            self.thread.start()
            return self
        except Exception:
            self.close()
            raise

    def listen(self):
        try:
            while not self.stop.is_set():
                for sock in select.select(list(self.sockets), [], [], 0.08)[0]:
                    try:
                        packet = sock.recv(65535)
                    except BlockingIOError:
                        continue
                    self.received.add(sock)
                    self.on_packet(packet, self.sockets[sock])
        except Exception as exc:
            self.error = f"Наблюдение прервалось ({getattr(exc, 'winerror', None) or exc})."

    def close(self):
        self.stop.set()
        if self.thread.is_alive():
            self.thread.join()
        for sock in self.sockets:
            sock.close()

    def __exit__(self, *_):
        self.close()


def ipv4_adapters(include_virtual=False):
    adapters = tuple(a for a in physical_adapters(include_virtual=include_virtual) if ":" not in a.address)
    if not adapters:
        raise OSError("Нет активного адаптера с IPv4.")
    return adapters
