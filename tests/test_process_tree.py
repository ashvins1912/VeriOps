import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
from veriops.process_tree import spawn_process,terminate_process_tree

def alive(pid):
    if os.name=="nt":
        import ctypes as c
        from ctypes import wintypes as w
        k=c.WinDLL("kernel32",use_last_error=True)
        k.OpenProcess.argtypes=[w.DWORD,w.BOOL,w.DWORD];k.OpenProcess.restype=w.HANDLE
        k.WaitForSingleObject.argtypes=[w.HANDLE,w.DWORD];k.WaitForSingleObject.restype=w.DWORD
        k.CloseHandle.argtypes=[w.HANDLE]
        h=k.OpenProcess(0x100000,False,pid)
        if not h:
            return False
        try:return k.WaitForSingleObject(h,0)==258
        finally:k.CloseHandle(h)
    try:
        os.kill(pid,0)
    except ProcessLookupError:
        return False
    # Orphan zombies have exited; container PID 1 may not reap promptly.
    result=subprocess.run(["ps","-o","stat=","-p",str(pid)],capture_output=True,text=True)
    return result.returncode==0 and not result.stdout.strip().startswith("Z")

def test_grandchild_tree_releases_port(tmp_path):
    script=tmp_path/"tree.py"
    script.write_text("""import json,os,socket,subprocess,sys,time
from pathlib import Path
depth=int(sys.argv[1]);root=Path(sys.argv[2])
(root/('pid'+str(depth))).write_text(str(os.getpid()))
if depth:
    subprocess.Popen([sys.executable,__file__,str(depth-1),str(root)])
    time.sleep(90)
else:
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0));sock.listen()
        (root/'port').write_text(str(sock.getsockname()[1]))
        time.sleep(90)
""")
    proc=spawn_process([sys.executable,str(script),"2",str(tmp_path)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        end=time.monotonic()+20
        while not (tmp_path/"port").exists() and time.monotonic()<end:
            time.sleep(.05)
        assert (tmp_path/"port").exists()
        port=int((tmp_path/"port").read_text())
        pids=[int((tmp_path/("pid"+str(i))).read_text()) for i in range(3)]
        assert all(alive(pid) for pid in pids)
        with socket.create_connection(("127.0.0.1",port),timeout=2):pass
    finally:
        terminate_process_tree(proc)
    end=time.monotonic()+15
    while any(alive(pid) for pid in pids) and time.monotonic()<end:
        time.sleep(.1)
    assert not any(alive(pid) for pid in pids)
    with socket.socket() as sock:
        sock.settimeout(1)
        assert sock.connect_ex(("127.0.0.1",port))!=0

def test_normal_exit_still_cleans_owned_tree():
    proc=spawn_process([sys.executable,"-c","print('ok')"],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
    try:
        out,_=proc.communicate(timeout=15)
        assert proc.returncode==0 and out.strip()==b"ok"
    finally:
        terminate_process_tree(proc)

def test_owned_runner_timeout_and_cleanup(tmp_path):
    from veriops.process_tree import run_owned
    import pytest
    script=tmp_path/"owned.py"
    script.write_text("import time\ntime.sleep(60)\n")
    with pytest.raises(subprocess.TimeoutExpired):
        run_owned([sys.executable,str(script)],timeout=.5,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    result=run_owned([sys.executable,"-c","print('done')"],timeout=10,stdout=subprocess.PIPE)
    assert result.returncode==0 and result.stdout.strip()==b"done"
