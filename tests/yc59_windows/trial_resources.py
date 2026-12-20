"""Учёт временной службы и последующих потомков в задании Windows на машине сборки."""
from contextlib import contextmanager, ExitStack
import ctypes as C
from ctypes import wintypes as W
import time


class Times(C.Structure):
    _fields_ = [("user", C.c_int64), ("kernel", C.c_int64), ("period", C.c_int64 * 2),
                ("faults", W.DWORD), ("total", W.DWORD), ("active", W.DWORD), ("terminated", W.DWORD)]

    def cpu(self):
        return self.user + self.kernel


class Limits(C.Structure):
    _fields_ = [("times", C.c_int64 * 2), ("flags", W.DWORD), ("working_set", C.c_size_t * 2),
                ("count", W.DWORD), ("affinity", C.c_size_t), ("priority", W.DWORD), ("schedule", W.DWORD)]


class Extended(C.Structure):
    _fields_ = [("limits", Limits), ("io", C.c_uint64 * 6), ("memory", C.c_size_t * 2),
                ("peak_process", C.c_size_t), ("peak_job", C.c_size_t)]


class Memory(C.Structure):
    _fields_ = [("size", W.DWORD), ("faults", W.DWORD), ("counters", C.c_size_t * 8),
                ("private", C.c_size_t), ("resident", C.c_size_t), ("shared", C.c_uint64)]


def resident_pages(entries, page_size):
    """Флаг Shared занимает бит 8 в PSAPI_WORKING_SET_BLOCK."""
    if not 0 < entries[0] < len(entries) or page_size <= 0:
        return None
    private = sum(not (entries[i] & 0x100) for i in range(1, entries[0] + 1))
    return private * page_size if private else None


def private_resident(p, process, mem):
    if mem.size == C.sizeof(mem) and mem.resident:
        return mem.resident, "counters_ex2"
    # На старых сборках Windows считаем только неразделяемые страницы службы.
    # Фиксированный буфер не расширяется. Адреса страниц не выводятся.
    import mmap
    query = p.api(p.K, "K32QueryWorkingSet", W.BOOL, W.HANDLE, C.c_void_p, W.DWORD)
    entries = (C.c_size_t * 131073)()
    if query(process, C.byref(entries), C.sizeof(entries)):
        value = resident_pages(entries, mmap.PAGESIZE)
        if value is not None:
            return value, "working_set"
    return None, "unverified"


@contextmanager
def observe(image, state, report):
    """Только уже запущенная служба стенда. У задания нет лимитов или завершения при закрытии."""
    from isolation_trial import hosted
    hosted()
    import pipe_transport as p
    if C.sizeof(C.c_void_p) != 8 or C.sizeof(Extended) != 144 or C.sizeof(Memory) != 96:
        raise RuntimeError("Неизвестный формат счётчиков Windows")
    create = p.api(p.K, "CreateJobObjectW", W.HANDLE, C.c_void_p, W.LPCWSTR)
    assign = p.api(p.K, "AssignProcessToJobObject", W.BOOL, W.HANDLE, W.HANDLE)
    query = p.api(p.K, "QueryInformationJobObject", W.BOOL, W.HANDLE, C.c_int,
                  C.c_void_p, W.DWORD, C.POINTER(W.DWORD))
    open_process = p.api(p.K, "OpenProcess", W.HANDLE, W.DWORD, W.BOOL, W.DWORD)
    name = p.api(p.K, "QueryFullProcessImageNameW", W.BOOL, W.HANDLE, W.DWORD,
                 W.LPWSTR, C.POINTER(W.DWORD))
    memory = p.api(p.K, "K32GetProcessMemoryInfo", W.BOOL, W.HANDLE, C.c_void_p, W.DWORD)
    with ExitStack() as stack:
        pid = state(4)
        # Права для AssignProcessToJobObject и чтения счётчиков. Завершение не вызывается.
        process = open_process(0x0400 | 0x0100 | 0x0001 | 0x0010, False, pid)
        p.checked(process)
        stack.callback(p.close, process)
        path = C.create_unicode_buffer(32768)
        p.checked(name(process, 0, path, C.byref(W.DWORD(len(path)))))
        if not image.samefile(path.value) or state(4, immediate=True) != pid:
            raise RuntimeError("Сменился процесс стенда")
        job = create(None, None)
        p.checked(job)
        stack.callback(p.close, job)
        p.checked(assign(job, process))

        def read(kind=1, cls=Times):
            obj, size = cls(), W.DWORD()
            p.checked(query(job, kind, C.byref(obj), C.sizeof(obj), C.byref(size)))
            if size.value != C.sizeof(obj):
                raise RuntimeError("Неполные счётчики задания")
            return obj

        first = read()
        if first.active != 1 or first.total != 1:
            raise RuntimeError("Не подтверждён состав задания перед опытом")
        start = time.monotonic()
        time.sleep(5)
        idle = read()
        elapsed = time.monotonic() - start
        if idle.active != 1 or idle.total != 1 or idle.cpu() < first.cpu():
            raise RuntimeError("Состав задания изменился при замере простоя")
        mem = Memory()
        mem.size = C.sizeof(mem)
        # Старые сборки могут вернуть только сокращённую структуру.
        if not memory(process, C.byref(mem), mem.size):
            mem.size = Memory.resident.offset
            p.checked(memory(process, C.byref(mem), mem.size))
        if not mem.private:
            raise RuntimeError("Не подтверждён объём частной памяти службы")
        resident, source = private_resident(p, process, mem)
        report.update(idle_ms=round(elapsed * 1000), idle_cpu_100ns=idle.cpu() - first.cpu(),
                      service_commit_bytes=mem.private,
                      service_private_resident_bytes=resident, resident_source=source)
        yield
        # Вызывающая сторона уже остановила испытательную службу штатной командой.
        deadline = time.monotonic() + 60
        final = read()
        while final.active and time.monotonic() < deadline:
            time.sleep(0.1)
            final = read()
        peak = read(9, Extended).peak_job
        if final.active or final.total < 2 or not peak or final.cpu() < idle.cpu():
            raise RuntimeError("Не подтверждены учёт потомков и завершение группы")
        report.update(processes=final.total, active_after_stop=final.active,
                      trial_cpu_100ns=final.cpu() - idle.cpu(), peak_job_commit_bytes=peak)
