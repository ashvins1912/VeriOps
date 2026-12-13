"""Conservative cross-platform process-owner inspection for crash recovery.

An unavailable probe never implies a dead owner. Do not send signals on Windows.
"""
import os
import sys
import subprocess
from pathlib import Path

def inspect_owner(pid):
    if type(pid) is not int or pid<=0:return "unknown",None
    if os.name=="nt":
        import ctypes as c
        from ctypes import wintypes as w
        k=c.WinDLL("kernel32",use_last_error=True)
        k.OpenProcess.argtypes=[w.DWORD,w.BOOL,w.DWORD];k.OpenProcess.restype=w.HANDLE
        k.WaitForSingleObject.argtypes=[w.HANDLE,w.DWORD];k.WaitForSingleObject.restype=w.DWORD
        k.GetProcessTimes.argtypes=[w.HANDLE,*([c.POINTER(w.FILETIME)]*4)];k.GetProcessTimes.restype=w.BOOL
        k.CloseHandle.argtypes=[w.HANDLE];k.CloseHandle.restype=w.BOOL
        handle=k.OpenProcess(0x100000|0x1000,False,pid)
        if not handle:
            return ("dead",None) if c.get_last_error()==87 else ("unknown",None)
        try:
            state=k.WaitForSingleObject(handle,0)
            if state==0:return "dead",None
            if state!=258:return "unknown",None
            created,ended,kernel,user=(w.FILETIME() for _ in range(4))
            if k.GetProcessTimes(handle,c.byref(created),c.byref(ended),c.byref(kernel),c.byref(user)):
                return "live",f"win:{created.dwHighDateTime:08x}{created.dwLowDateTime:08x}"
            return "live",None
        finally:k.CloseHandle(handle)
    try:os.kill(pid,0)
    except ProcessLookupError:return "dead",None
    except (PermissionError,OSError):return "unknown",None
    if sys.platform.startswith("linux"):
        try:
            stat=Path(f"/proc/{pid}/stat").read_text().rsplit(")",1)[1].split()
            boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            if stat[0]=="Z":return "dead",None
            return "live",f"linux:{boot}:{stat[19]}"
        except (OSError,IndexError,ValueError):return "live",None
    if sys.platform=="darwin":
        try:
            birth=subprocess.run(["ps","-p",str(pid),"-o","lstart="],capture_output=True,text=True,timeout=3,check=True,env={**os.environ,"LC_ALL":"C"}).stdout.strip()
            return "live","mac:"+birth if birth else None
        except (OSError,subprocess.SubprocessError):return "live",None
    return "live",None

def owner_gone(pid,identity=None):
    state,current=inspect_owner(pid)
    return state=="dead" or (state=="live" and bool(identity and current and identity!=current))
