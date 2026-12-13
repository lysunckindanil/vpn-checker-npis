"""Read local Windows process names and IDs without launching a shell."""
import ctypes as ct
from ctypes import wintypes as wt
from dataclasses import dataclass
import ntpath
import os


@dataclass(frozen=True)
class Process:
    pid: int
    name: str

    def running(self):
        actual = process_name(self.pid)
        return bool(actual and actual.casefold() == self.name.casefold())


def process_name(pid):
    if not pid or pid == os.getpid():
        return None
    kernel = ct.windll.kernel32
    kernel.OpenProcess.restype = wt.HANDLE
    handle = kernel.OpenProcess(0x1000, False, pid)  # QUERY_LIMITED_INFORMATION
    if not handle:
        return None
    try:
        path = ct.create_unicode_buffer(32768)
        length = wt.DWORD(len(path))
        if kernel.QueryFullProcessImageNameW(wt.HANDLE(handle), 0, path, ct.byref(length)):
            return ntpath.basename(path.value)
        return None
    finally:
        kernel.CloseHandle(wt.HANDLE(handle))


@dataclass(frozen=True)
class ProcessGroup:
    name: str
    pids: frozenset[int]

    def __str__(self):
        return self.name

    def matches(self, term):
        return term in self.name.casefold() or any(term in str(pid) for pid in self.pids)

    def running(self):
        if any(Process(pid, self.name).running() for pid in self.pids):
            return True
        try:
            return any(p.name.casefold() == self.name.casefold() and p.running()
                       for p in running_processes() if p.pid not in self.pids)
        except OSError:
            return False


@dataclass(frozen=True)
class ProcessSelection:
    groups: tuple[ProcessGroup, ...]

    def __str__(self):
        return ", ".join(group.name for group in self.groups)

    def running(self):
        return any(group.running() for group in self.groups)


def group_processes(processes):
    names = {}
    members = {}
    for process in processes:
        key = process.name.casefold()
        names.setdefault(key, process.name)
        members.setdefault(key, set()).add(process.pid)
    return [ProcessGroup(names[key], frozenset(members[key])) for key in sorted(names)]


class _Entry(ct.Structure):
    _fields_ = [
        ("size", wt.DWORD), ("usage", wt.DWORD), ("pid", wt.DWORD),
        ("heap", ct.c_size_t), ("module", wt.DWORD), ("threads", wt.DWORD),
        ("parent", wt.DWORD), ("priority", wt.LONG), ("flags", wt.DWORD),
        ("name", wt.WCHAR * 260),
    ]


def running_processes():
    kernel = ct.windll.kernel32
    kernel.CreateToolhelp32Snapshot.restype = wt.HANDLE
    snapshot = kernel.CreateToolhelp32Snapshot(2, 0)  # TH32CS_SNAPPROCESS
    if snapshot == wt.HANDLE(-1).value:
        raise ct.WinError()
    processes = []
    try:
        entry = _Entry(size=ct.sizeof(_Entry))
        read = kernel.Process32FirstW
        while read(wt.HANDLE(snapshot), ct.byref(entry)):
            if entry.pid and entry.pid != os.getpid() and entry.name:
                processes.append(Process(entry.pid, entry.name))
            read = kernel.Process32NextW
        if kernel.GetLastError() != 18:  # ERROR_NO_MORE_FILES
            raise ct.WinError()
    finally:
        kernel.CloseHandle(wt.HANDLE(snapshot))
    return sorted(processes, key=lambda p: (p.name.casefold(), p.pid))
