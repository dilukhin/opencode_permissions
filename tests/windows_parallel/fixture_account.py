"""Fresh unprivileged user on a disposable GitHub runner. No existing account is configured."""
from contextlib import contextmanager, ExitStack
import ctypes as C
from ctypes import wintypes as W
import os
import re
import secrets


class User(C.Structure):
    _fields_ = [("name", W.LPWSTR), ("secret", W.LPWSTR), ("age", W.DWORD),
                ("role", W.DWORD), ("home", W.LPWSTR), ("comment", W.LPWSTR),
                ("flags", W.DWORD), ("script", W.LPWSTR)]


class UserInfo(C.Structure):
    _fields_ = [("name", W.LPWSTR), ("full", W.LPWSTR), ("comment", W.LPWSTR),
                ("flags", W.DWORD), ("sid", C.c_void_p)]


class Right(C.Structure):
    _fields_ = [("length", W.USHORT), ("capacity", W.USHORT), ("name", W.LPWSTR)]


def check(status):
    if status:
        raise RuntimeError("fixture status", status)


def remove_user(net, name):
    check(net.NetUserDel(None, name))
    info = C.c_void_p()
    status = net.NetUserGetInfo(None, name, 23, C.byref(info))
    if info:
        net.NetApiBufferFree(info)
    if status != 2221:  # NERR_UserNotFound
        raise RuntimeError("fixture cleanup")
    print("account_removed", flush=True)


@contextmanager
def temporary(name):
    if (os.name != "nt" or os.getenv("GITHUB_ACTIONS") != "true" or C.sizeof(C.c_void_p) != 8
            or os.getenv("RUNNER_ENVIRONMENT") != "github-hosted"
            or not re.fullmatch("PairTest[0-9a-f]{24}", name)):
        raise RuntimeError("runner")
    net = C.WinDLL("netapi32")
    adv = C.WinDLL("advapi32", use_last_error=True)
    # Pass the transient secret only to Windows APIs in this process.
    account = "OP" + secrets.token_hex(8)
    secret = C.create_unicode_buffer(secrets.token_hex(24) + "Q9!z")
    user = User(account, C.cast(secret, W.LPWSTR), 0, 1, None, None, 0x201, None)
    with ExitStack() as stack:
        stack.callback(C.memset, C.addressof(secret), 0, C.sizeof(secret))
        check(net.NetUserAdd(None, 1, C.byref(user), None))
        stack.callback(remove_user, net, account)
        info = C.c_void_p()
        check(net.NetUserGetInfo(None, account, 23, C.byref(info)))
        stack.callback(net.NetApiBufferFree, info)
        sid = C.c_void_p(C.cast(info, C.POINTER(UserInfo)).contents.sid)
        if not sid or not adv.IsValidSid(sid):
            raise RuntimeError("fixture SID")
        # Zeroed LSA_OBJECT_ATTRIBUTES on Windows x64, per LsaOpenPolicy.
        attrs = C.create_string_buffer(48)
        policy = W.HANDLE()
        check(adv.LsaOpenPolicy(None, C.byref(attrs), 0x810, C.byref(policy)))
        stack.callback(adv.LsaClose, policy)
        privilege = "SeServiceLogonRight"
        right = Right(2 * len(privilege), 2 * len(privilege) + 2, privilege)
        check(adv.LsaAddAccountRights(policy, sid, C.byref(right), 1))
        stack.callback(lambda: check(adv.LsaRemoveAccountRights(policy, sid, False, C.byref(right), 1)))
        yield account, secret


def register(name, image, account, secret):
    # No command line, log or environment variable contains the service credential.
    adv = C.WinDLL("advapi32", use_last_error=True)
    adv.OpenSCManagerW.restype = adv.CreateServiceW.restype = W.HANDLE
    manager = W.HANDLE(adv.OpenSCManagerW(None, None, 3))
    if not manager:
        raise C.WinError(C.get_last_error())
    try:
        # Own process, demand start, normal error control.
        handle = adv.CreateServiceW(manager, name, None, 4, 16, 3, 1, '"' + str(image) + '"',
                                    None, None, None, ".\\" + account, secret)
        if not handle:
            raise C.WinError(C.get_last_error())
        adv.CloseServiceHandle(W.HANDLE(handle))
    finally:
        adv.CloseServiceHandle(manager)


def verify_marker(path, user, group):
    """Read the actual client file once, without changing its owner or permissions."""
    import msvcrt
    adv = C.WinDLL("advapi32", use_last_error=True)
    free = C.WinDLL("kernel32").LocalFree

    def sid_text(sid):
        text = W.LPWSTR()
        if not adv.ConvertSidToStringSidW(sid, C.byref(text)):
            raise C.WinError(C.get_last_error())
        try:
            return text.value
        finally:
            free(C.cast(text, C.c_void_p))

    # The runner reads the file only after the client exits and the Job is empty.
    for entry in (path.parent.parent, path.parent, path):
        if entry.lstat().st_file_attributes & 0x400:
            raise RuntimeError("marker reparse point")
    with path.open("rb") as stream:
        info = os.fstat(stream.fileno())
        if info.st_nlink != 1 or info.st_size != 0:
            raise RuntimeError("unexpected marker")
        handle = W.HANDLE(msvcrt.get_osfhandle(stream.fileno()))
        owner, acl, descriptor = C.c_void_p(), C.c_void_p(), C.c_void_p()
        # SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION.
        check(adv.GetSecurityInfo(handle, 1, 5, C.byref(owner), None, C.byref(acl), None,
                                  C.byref(descriptor)))
        try:
            if not owner or sid_text(owner) != group or not acl or not adv.IsValidAcl(acl):
                raise RuntimeError("marker owner or DACL")
            count = C.c_ushort.from_address(acl.value + 4).value
            grants = set()
            for i in range(count):
                ace = C.c_void_p()
                if not adv.GetAce(acl, i, C.byref(ace)):
                    raise C.WinError(C.get_last_error())
                # Only active ACCESS_ALLOWED_ACE records in this inherited DACL.
                if (C.c_ubyte.from_address(ace.value).value != 0
                        or C.c_ubyte.from_address(ace.value + 1).value & 8
                        or not W.DWORD.from_address(ace.value + 4).value):
                    raise RuntimeError("marker ACE")
                grants.add(sid_text(C.c_void_p(ace.value + 8)))
            if user in grants or grants != {group, "S-1-5-18", "S-1-5-32-544"}:
                raise RuntimeError("marker principals")
        finally:
            free(descriptor)
    print("client_marker_owner_and_dacl_verified", flush=True)
