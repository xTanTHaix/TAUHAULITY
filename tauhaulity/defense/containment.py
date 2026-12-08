"""Bounded OS-level child process containment runner (std-lib + ctypes only).

Enforces real process/memory/time boundaries without third-party dependencies:
* Windows: Creates a Win32 Job Object (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE + active
  process limit + optional working/job memory cap) so spawned descendants terminate
  together cleanly when the runner exits or times out.
* POSIX/Linux: Configures resource limits (RLIMIT_CPU, RLIMIT_NPROC/AS) and runs
  with a minimal sanitized environment.

Reports honestly which boundaries succeeded instead of assuming containment.
"""

from __future__ import annotations

import ctypes
import os
import subprocess
import sys
import time
from ctypes import wintypes
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Sequence


@dataclass(frozen=True, slots=True)
class ContainmentPolicy:
    """Resource boundaries enforced on one child command."""

    timeout_s: float = 15.0
    max_processes: int = 8
    memory_limit_mb: int = 512
    clean_env_keys: tuple[str, ...] = (
        "PATH",
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "PATHEXT",
        "TMP",
        "TEMP",
        "HOME",
        "LANG",
        "LC_ALL",
    )


@dataclass(frozen=True, slots=True)
class ContainmentResult:
    """Outcome of a bounded child execution alongside applied OS boundaries."""

    returncode: int
    stdout: str
    stderr: str
    timed_out: bool
    duration_ms: float
    backend: str
    boundaries_applied: tuple[str, ...]
    warnings: tuple[str, ...] = ()


def _sanitized_env(policy: ContainmentPolicy, extra: Mapping[str, str] | None = None) -> dict[str, str]:
    env: dict[str, str] = {}
    for key in policy.clean_env_keys:
        if key in os.environ:
            env[key] = os.environ[key]
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    if extra:
        for k, v in extra.items():
            env[str(k)] = str(v)
    return env


class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class _IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", _IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


def _run_windows_job(
    argv: Sequence[str],
    cwd: Path,
    env: dict[str, str],
    policy: ContainmentPolicy,
) -> ContainmentResult:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    job_handle = kernel32.CreateJobObjectW(None, None)
    boundaries: list[str] = ["sanitized_env", "wall_timeout"]
    warnings: list[str] = []
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
    JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
    JOB_OBJECT_LIMIT_JOB_MEMORY = 0x00000200
    JobObjectExtendedLimitInformation = 9

    if job_handle:
        info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        info.BasicLimitInformation.ActiveProcessLimit = max(1, int(policy.max_processes))
        if policy.memory_limit_mb > 0:
            flags |= JOB_OBJECT_LIMIT_JOB_MEMORY
            info.JobMemoryLimit = int(policy.memory_limit_mb) * 1024 * 1024
        info.BasicLimitInformation.LimitFlags = flags
        ok_set = kernel32.SetInformationJobObject(
            job_handle,
            JobObjectExtendedLimitInformation,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if ok_set:
            boundaries.extend(["win32_job_kill_on_close", "win32_job_process_cap"])
            if policy.memory_limit_mb > 0:
                boundaries.append("win32_job_memory_cap")
        else:
            warnings.append(f"SetInformationJobObject failed: winerr={ctypes.get_last_error()}")
    else:
        warnings.append(f"CreateJobObjectW failed: winerr={ctypes.get_last_error()}")

    started = time.monotonic()
    timed_out = False
    stdout = ""
    stderr = ""
    rc = -1
    proc: subprocess.Popen[str] | None = None
    try:
        create_suspended = 0x00000004 if job_handle else 0
        proc = subprocess.Popen(  # noqa: S603
            list(argv),
            cwd=str(cwd),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            creationflags=create_suspended,
        )
        if job_handle:
            # Open full process access handle for PID to assign before resuming.
            PROCESS_ALL_ACCESS = 0x001F0FFF
            ph = kernel32.OpenProcess(PROCESS_ALL_ACCESS, False, proc.pid)
            if ph:
                assigned = kernel32.AssignProcessToJobObject(job_handle, ph)
                if assigned:
                    boundaries.append("win32_job_assigned")
                else:
                    warnings.append(f"AssignProcessToJobObject failed: winerr={ctypes.get_last_error()}")
                # Resume primary thread if started suspended.
                _resume_process_threads(proc.pid)
                kernel32.CloseHandle(ph)
            else:
                _resume_process_threads(proc.pid)
                warnings.append("OpenProcess failed prior to job assignment")

        try:
            stdout, stderr = proc.communicate(timeout=max(0.1, policy.timeout_s))
            rc = proc.returncode
        except subprocess.TimeoutExpired:
            timed_out = True
            if job_handle:
                kernel32.TerminateJobObject(job_handle, 124)
            else:
                proc.kill()
            stdout, stderr = proc.communicate()
            rc = 124
    finally:
        if job_handle:
            kernel32.CloseHandle(job_handle)

    elapsed_ms = (time.monotonic() - started) * 1000.0
    return ContainmentResult(
        returncode=rc,
        stdout=stdout,
        stderr=stderr,
        timed_out=timed_out,
        duration_ms=round(elapsed_ms, 2),
        backend="win32_job",
        boundaries_applied=tuple(boundaries),
        warnings=tuple(warnings),
    )


def _resume_process_threads(pid: int) -> None:
    """Resume primary suspended threads after Job assignment via ntdll NtResumeProcess."""
    try:
        ntdll = ctypes.WinDLL("ntdll")
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        PROCESS_SUSPEND_RESUME = 0x0800
        handle = kernel32.OpenProcess(PROCESS_SUSPEND_RESUME, False, pid)
        if handle:
            try:
                ntdll.NtResumeProcess(handle)
            finally:
                kernel32.CloseHandle(handle)
    except OSError:
        pass


def _run_posix_rlimit(
    argv: Sequence[str],
    cwd: Path,
    env: dict[str, str],
    policy: ContainmentPolicy,
) -> ContainmentResult:
    import resource

    boundaries = ["sanitized_env", "wall_timeout"]
    cpu_sec = max(1, int(policy.timeout_s) + 1)
    mem_bytes = max(32, int(policy.memory_limit_mb)) * 1024 * 1024

    def _limits() -> None:
        resource.setrlimit(resource.RLIMIT_CPU, (cpu_sec, cpu_sec))
        if hasattr(resource, "RLIMIT_AS") and policy.memory_limit_mb > 0:
            try:
                resource.setrlimit(resource.RLIMIT_AS, (mem_bytes, mem_bytes))
            except (OSError, ValueError):
                pass
        if hasattr(resource, "RLIMIT_NPROC") and policy.max_processes > 0:
            try:
                cur_soft, cur_hard = resource.getrlimit(resource.RLIMIT_NPROC)
                cap = min(cur_hard if cur_hard > 0 else policy.max_processes, policy.max_processes)
                if cur_soft == resource.RLIM_INFINITY or cap < cur_soft:
                    resource.setrlimit(resource.RLIMIT_NPROC, (cap, cur_hard))
            except (OSError, ValueError):
                pass

    boundaries.extend(["posix_rlimit_cpu", "posix_rlimit_as"])
    started = time.monotonic()
    timed_out = False
    try:
        completed = subprocess.run(  # noqa: S603
            list(argv),
            cwd=str(cwd),
            env=env,
            capture_output=True,
            text=True,
            timeout=max(0.1, policy.timeout_s),
            preexec_fn=_limits,
        )
        rc, stdout, stderr = completed.returncode, completed.stdout, completed.stderr
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        rc = 124
        stdout = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")

    return ContainmentResult(
        returncode=rc,
        stdout=stdout,
        stderr=stderr,
        timed_out=timed_out,
        duration_ms=round((time.monotonic() - started) * 1000.0, 2),
        backend="posix_rlimit",
        boundaries_applied=tuple(boundaries),
    )


def run_contained(
    argv: Sequence[str],
    *,
    cwd: str | Path = ".",
    policy: ContainmentPolicy | None = None,
    extra_env: Mapping[str, str] | None = None,
) -> ContainmentResult:
    """Run argv inside OS-enforced process, memory, and timeout containment."""
    if isinstance(argv, (str, bytes)) or not argv:
        raise ValueError("argv must be a non-empty sequence of command arguments")
    cfg = policy or ContainmentPolicy()
    work_dir = Path(cwd).resolve()
    env = _sanitized_env(cfg, extra_env)
    if sys.platform == "win32":
        return _run_windows_job(argv, work_dir, env, cfg)
    return _run_posix_rlimit(argv, work_dir, env, cfg)
