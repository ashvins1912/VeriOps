"""Cross-platform owned subprocess trees. Not an untrusted-code sandbox."""
import os
import signal
import subprocess
import sys
import time

# A Windows launcher waits for a byte before spawning anything, so assignment to
# the Job Object happens before the command can create descendants.
_BOOTSTRAP="import subprocess,sys; sys.exit(subprocess.call(sys.argv[1:],stdin=subprocess.DEVNULL) if sys.stdin.buffer.read(1)==b'G' else 125)"

def _job_for(proc):
    import ctypes as c
    from ctypes import wintypes as w
    class Basic(c.Structure):
        _fields_=[("PerProcessUserTimeLimit",c.c_longlong),("PerJobUserTimeLimit",c.c_longlong),("LimitFlags",w.DWORD),("MinimumWorkingSetSize",c.c_size_t),("MaximumWorkingSetSize",c.c_size_t),("ActiveProcessLimit",w.DWORD),("Affinity",c.c_size_t),("PriorityClass",w.DWORD),("SchedulingClass",w.DWORD)]
    class IO(c.Structure):
        _fields_=[(n,c.c_ulonglong) for n in ("ReadOperationCount","WriteOperationCount","OtherOperationCount","ReadTransferCount","WriteTransferCount","OtherTransferCount")]
    class Extended(c.Structure):
        _fields_=[("BasicLimitInformation",Basic),("IoInfo",IO),("ProcessMemoryLimit",c.c_size_t),("JobMemoryLimit",c.c_size_t),("PeakProcessMemoryUsed",c.c_size_t),("PeakJobMemoryUsed",c.c_size_t)]
    k=c.WinDLL("kernel32",use_last_error=True)
    k.CreateJobObjectW.argtypes=[c.c_void_p,w.LPCWSTR];k.CreateJobObjectW.restype=w.HANDLE
    k.SetInformationJobObject.argtypes=[w.HANDLE,c.c_int,c.c_void_p,w.DWORD];k.SetInformationJobObject.restype=w.BOOL
    k.AssignProcessToJobObject.argtypes=[w.HANDLE,w.HANDLE];k.AssignProcessToJobObject.restype=w.BOOL
    k.CloseHandle.argtypes=[w.HANDLE];k.CloseHandle.restype=w.BOOL
    k.TerminateJobObject.argtypes=[w.HANDLE,w.UINT];k.TerminateJobObject.restype=w.BOOL
    job=k.CreateJobObjectW(None,None)
    if not job:
        raise c.WinError(c.get_last_error())
    info=Extended();info.BasicLimitInformation.LimitFlags=0x2000 # KILL_ON_JOB_CLOSE
    if not k.SetInformationJobObject(job,9,c.byref(info),c.sizeof(info)) or not k.AssignProcessToJobObject(job,int(proc._handle)):
        error=c.get_last_error();k.CloseHandle(job);raise c.WinError(error)
    return k,job

def spawn_process(args,**kwargs):
    if kwargs.get("shell") or not isinstance(args,(list,tuple)) or not args:
        raise ValueError("Process command must be an argv sequence.")
    if os.name!="nt":
        return subprocess.Popen(args,start_new_session=True,**kwargs)
    stdin=kwargs.pop("stdin",None)
    if stdin not in (None,subprocess.DEVNULL):
        raise ValueError("Managed Windows process supports closed stdin only.")
    # Windows batch files may invoke a shell implicitly. Require real executables
    # (node.exe plus JS entrypoint instead of npm.cmd/npx.cmd).
    if str(args[0]).lower().endswith((".bat",".cmd")):
        raise ValueError("Use the underlying executable rather than a batch wrapper.")
    proc=subprocess.Popen([sys.executable,"-I","-c",_BOOTSTRAP,*map(str,args)],stdin=subprocess.PIPE,creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,**kwargs)
    try:
        proc._veriops_job=_job_for(proc)
        proc.stdin.write(b"G");proc.stdin.flush();proc.stdin.close();proc.stdin=None
        return proc
    except BaseException:
        terminate_process_tree(proc)
        raise

def group_has_live_processes(pgid):
    """Check POSIX group state when a kernel rejects a signal to exited members."""
    result=subprocess.run(["ps","-axo","pgid=,stat="],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,timeout=5)
    if result.returncode:
        raise RuntimeError("Could not verify process-group cleanup.")
    for line in result.stdout.splitlines():
        fields=line.split()
        if len(fields)>=2 and fields[0]==str(pgid) and not fields[1].startswith("Z"):
            return True
    return False

def terminate_process_tree(proc,timeout=2):
    if proc is None:
        return
    if os.name=="nt":
        job=getattr(proc,"_veriops_job",None)
        if job is None and proc.poll() is not None:
            return
        try:
            if proc.poll() is None:
                try:
                    proc.send_signal(signal.CTRL_BREAK_EVENT)
                except OSError:
                    pass
                try:
                    proc.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    pass
            if job:
                k,handle=job
                # Works even if the launcher has already exited.
                try:
                    k.TerminateJobObject(handle,1)
                finally:
                    k.CloseHandle(handle);proc._veriops_job=None
            elif proc.poll() is None:
                subprocess.run(["taskkill","/F","/T","/PID",str(proc.pid)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=False,timeout=10)
            if proc.poll() is None:
                proc.kill()
        finally:
            proc.wait(timeout=10)
    else:
        # Signal the group even if the leader exited normally.
        try:
            os.killpg(proc.pid,signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            pass
        try:
            os.killpg(proc.pid,signal.SIGKILL)
        except ProcessLookupError:
            pass
        except PermissionError:
            if group_has_live_processes(proc.pid):
                raise
        proc.wait(timeout=10)

def run_owned(args,*,timeout,check=False,**kwargs):
    """Wait for an owned process and always clean descendants on supported paths."""
    process=spawn_process(args,**kwargs)
    try:
        stdout,stderr=process.communicate(timeout=timeout)
        result=subprocess.CompletedProcess(args,process.returncode,stdout,stderr)
        if check:
            result.check_returncode()
        return result
    finally:
        terminate_process_tree(process)
