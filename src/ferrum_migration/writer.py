"""Private, atomic output writing.

* The output directory is created with mode 0700 and must not be a symlink.
* When ``--include-secrets`` is used on POSIX, the output directory must be
  owned by the current user, must not be group- or world-accessible
  (``mode & 0o077 == 0``), and must carry no extended filesystem ACLs
  (macOS extended ACLs, Linux POSIX ACLs, NFSv4 ACLs, RichACLs).
* On POSIX, directory validation, an exclusive advisory lock (``flock``), and
  all file checks/writes/publications are bound to one verified directory file
  descriptor (``dir_fd``).
* Every file is written to an exclusively created temp file (mode 0600) in the
  same directory, fsynced and published atomically (``linkat`` no-clobber
  without ``--force``, ``renameat`` with ``--force``).
* Existing files are only replaced with ``--force``; symlinked targets are refused.
* All collisions are checked before anything is written.
"""

from __future__ import annotations

import contextlib
import ctypes
import ctypes.util
import errno
import os
import secrets
import signal
import stat
import sys
import tempfile
from collections.abc import Iterator

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX
    fcntl = None  # type: ignore[assignment]

from .errors import OutputError

_LINUX_ACL_XATTRS = (
    "system.posix_acl_access",
    "system.posix_acl_default",
    "system.nfs4_acl",
    "system.nfs4_dacl",
    "system.nfs4_sacl",
    "system.cifs_acl",
    "system.smb3_acl",
    "system.cifs_ntsd",
    "system.cifs_ntsd_full",
    "system.smb3_ntsd",
    "system.smb3_ntsd_full",
    "system.richacl",
    "security.NTACL",
)
_LINUX_ACL_PREFIXES = ("system.posix_acl", "system.nfs4_", "system.cifs_", "system.smb3_", "system.richacl")
_DARWIN_ACL_TYPE_EXTENDED = 0x00000100
_DARWIN_LIBC = None


def _get_darwin_libc():
    global _DARWIN_LIBC
    if _DARWIN_LIBC is None:
        lib_path = ctypes.util.find_library("c") or "/usr/lib/libSystem.B.dylib"
        libc = ctypes.CDLL(lib_path, use_errno=True)
        libc.acl_get_fd_np.argtypes = [ctypes.c_int, ctypes.c_int]
        libc.acl_get_fd_np.restype = ctypes.c_void_p
        libc.acl_free.argtypes = [ctypes.c_void_p]
        libc.acl_free.restype = ctypes.c_int
        _DARWIN_LIBC = libc
    return _DARWIN_LIBC


def _has_extended_acl(fd: int) -> bool:
    """Return True if ``fd`` has an extended filesystem ACL (or if ACL inspection fails unexpectedly)."""
    if sys.platform == "darwin":
        try:
            libc = _get_darwin_libc()
        except OSError:
            return True
        ctypes.set_errno(0)
        acl = libc.acl_get_fd_np(fd, _DARWIN_ACL_TYPE_EXTENDED)
        if acl:
            libc.acl_free(acl)
            return True
        err = ctypes.get_errno()
        if err in (0, errno.ENOENT, errno.ENOTSUP, errno.EOPNOTSUPP, errno.ENOSYS):
            return False
        return True
    no_attr_errnos = (getattr(errno, "ENODATA", errno.ENOENT), errno.ENOENT,
                      errno.ENOTSUP, errno.EOPNOTSUPP, errno.ENOSYS)
    if hasattr(os, "listxattr"):
        try:
            attrs = os.listxattr(fd)
        except OSError as exc:
            if exc.errno not in no_attr_errnos:
                return True
        else:
            if any(attr in _LINUX_ACL_XATTRS or attr.startswith(_LINUX_ACL_PREFIXES) for attr in attrs):
                return True
    if hasattr(os, "getxattr"):
        for attr in _LINUX_ACL_XATTRS:
            try:
                os.getxattr(fd, attr)
                return True
            except OSError as exc:
                if exc.errno in no_attr_errnos:
                    continue
                return True
    return False


def _supports_posix_dir_fd() -> bool:
    return (os.name == "posix"
            and os.open in os.supports_dir_fd
            and os.stat in os.supports_dir_fd
            and os.stat in os.supports_follow_symlinks
            and os.rename in os.supports_dir_fd
            and os.unlink in os.supports_dir_fd)


def _check_private_dir_fd(dir_fd: int, info: os.stat_result) -> None:
    if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
        raise OutputError("the output directory is not owned by the current user; refusing to write secrets")
    if (stat.S_IMODE(info.st_mode) & 0o077) != 0:
        raise OutputError("the output directory is group- or world-accessible; refusing to write secrets "
                          "(chmod 0700 or choose a new output directory)")
    if _has_extended_acl(dir_fd):
        raise OutputError("the output directory has extended ACLs that may grant access beyond mode 0700; "
                          "refusing to write secrets (remove ACLs or choose a new private output directory)")


@contextlib.contextmanager
def open_output_dir(path: str, *, require_private: bool = False,
                    lock: bool = False) -> Iterator[tuple[str, int | None]]:
    """Create or validate ``path`` and yield ``(abspath, dir_fd)`` bound to the verified directory on POSIX."""
    target = os.path.abspath(path)
    if os.path.lexists(target):
        info = os.lstat(target)
        if stat.S_ISLNK(info.st_mode):
            raise OutputError("the output directory must not be a symlink")
        if not stat.S_ISDIR(info.st_mode):
            raise OutputError("the output path exists and is not a directory")
    else:
        try:
            os.makedirs(target, mode=0o700, exist_ok=True)
        except OSError:
            raise OutputError("the output directory cannot be created") from None

    if not _supports_posix_dir_fd():
        if require_private and os.name == "posix":
            info = os.lstat(target)
            if (stat.S_IMODE(info.st_mode) & 0o077) != 0:
                raise OutputError("the output directory is group- or world-accessible; refusing to write secrets "
                                  "(chmod 0700 or choose a new output directory)")
        yield target, None
        return

    flags = (os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
             | getattr(os, "O_CLOEXEC", 0))
    dir_fd = -1
    try:
        try:
            with _defer_sigint():
                dir_fd = os.open(target, flags)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise OutputError("the output directory must not be a symlink") from None
            if exc.errno == errno.ENOTDIR:
                raise OutputError("the output path exists and is not a directory") from None
            raise OutputError("the output directory cannot be opened safely") from None
        if lock:
            if fcntl is None:
                raise OutputError("the output directory cannot be locked safely to serialize writes")
            try:
                fcntl.flock(dir_fd, fcntl.LOCK_EX)
            except OSError:
                raise OutputError("the output directory could not be locked safely to serialize writes") from None
        info = os.fstat(dir_fd)
        if not stat.S_ISDIR(info.st_mode):
            raise OutputError("the output path exists and is not a directory")
        if require_private:
            _check_private_dir_fd(dir_fd, info)
        yield target, dir_fd
    finally:
        if dir_fd >= 0:
            try:
                os.close(dir_fd)
            except OSError:
                pass


def prepare_output_dir(path: str, *, require_private: bool = False) -> str:
    with open_output_dir(path, require_private=require_private) as (target, _dir_fd):
        return target


def _lstat_entry(directory: str, name: str, dir_fd: int | None) -> os.stat_result | None:
    try:
        if dir_fd is not None:
            return os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        return os.lstat(os.path.join(directory, name))
    except FileNotFoundError:
        return None
    except OSError:
        raise OutputError(f"cannot inspect {name} in the output directory") from None


@contextlib.contextmanager
def _defer_sigint():
    """Block SIGINT across descriptor acquisition/handoff so Ctrl-C cannot leak an unbound fd."""
    if hasattr(signal, "pthread_sigmask") and hasattr(signal, "SIGINT"):
        prev = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT})
        try:
            yield
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, prev)
    else:
        yield


def _write_one_dir_fd(dir_fd: int, name: str, content: str, force: bool) -> None:
    open_flags = (os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                  | getattr(os, "O_CLOEXEC", 0))
    temp_name: str | None = None
    fd = -1
    stream = None
    temp_removed = False
    try:
        for _ in range(32):
            candidate = f".ferrum-migration-{secrets.token_hex(12)}"
            try:
                with _defer_sigint():
                    fd = os.open(candidate, open_flags, 0o600, dir_fd=dir_fd)
                    temp_name = candidate
                break
            except FileExistsError:
                temp_name = None
                continue
            except OSError:
                temp_name = None
                raise OutputError(f"failed to write {name}") from None
        if temp_name is None or fd < 0:
            raise OutputError(f"failed to write {name}")
        os.fchmod(fd, 0o600)
        with _defer_sigint():
            stream = os.fdopen(fd, "w", encoding="utf-8", newline="\n")
            fd = -1
        with stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        if not force:
            if os.link not in os.supports_dir_fd:
                raise OutputError(f"cannot publish {name} without --force: atomic no-clobber linking is unavailable")
            try:
                os.link(temp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                os.unlink(temp_name, dir_fd=dir_fd)
                temp_removed = True
            except FileExistsError:
                raise OutputError(f"{name} already exists in the output directory (use --force to replace)") from None
            except OSError:
                raise OutputError(f"cannot publish {name} without --force: atomic no-clobber linking is not "
                                  "supported on this filesystem") from None
        else:
            os.rename(temp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            temp_removed = True
    except OutputError:
        raise
    except OSError:
        raise OutputError(f"failed to write {name}") from None
    finally:
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if temp_name is not None and not temp_removed:
            try:
                os.unlink(temp_name, dir_fd=dir_fd)
            except OSError:
                pass


def write_files(directory: str, files: dict[str, str], force: bool, forbidden: tuple[str, ...] = (), *,
                dir_fd: int | None = None) -> list[str]:
    """Write ``files`` atomically. ``forbidden`` names must not exist at all (checked first, even with ``force``)."""
    for name in forbidden:
        if _lstat_entry(directory, name, dir_fd) is not None:
            raise OutputError(f"{name} from an earlier run exists in the output directory; it would be stale next to "
                              "the requested resources file, and Ferrum's spec discovery prefers resources.yaml over "
                              "resources.json. Remove it or use a new output directory (--force never removes it)")
    for name in files:
        if os.sep in name or (os.altsep and os.altsep in name) or name.startswith("."):
            if name != ".gitignore":
                raise OutputError("invalid output file name")
        existing = _lstat_entry(directory, name, dir_fd)
        if existing is not None:
            if stat.S_ISLNK(existing.st_mode):
                raise OutputError(f"{name} in the output directory is a symlink; refusing to write")
            if not stat.S_ISREG(existing.st_mode):
                raise OutputError(f"{name} in the output directory is not a regular file; refusing to write")
            if not force:
                raise OutputError(f"{name} already exists in the output directory (use --force to replace)")
    written = []
    for name, content in files.items():
        target = os.path.join(directory, name)
        if dir_fd is not None:
            _write_one_dir_fd(dir_fd, name, content, force)
        else:
            handle = -1
            stream = None
            temp_path: str | None = None
            published = False
            try:
                with _defer_sigint():
                    handle, temp_path = tempfile.mkstemp(prefix=".ferrum-migration-", dir=directory)
                with _defer_sigint():
                    stream = os.fdopen(handle, "w", encoding="utf-8", newline="\n")
                    handle = -1
                with stream:
                    stream.write(content)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.chmod(temp_path, 0o600)
                os.replace(temp_path, target)
                published = True
            except OSError:
                raise OutputError(f"failed to write {name}") from None
            finally:
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass
                if handle >= 0:
                    try:
                        os.close(handle)
                    except OSError:
                        pass
                if temp_path is not None and not published:
                    try:
                        os.unlink(temp_path)
                    except OSError:
                        pass
        written.append(target)
    return written


def write_output_files(path: str, files: dict[str, str], force: bool, forbidden: tuple[str, ...] = (), *,
                       require_private: bool = False) -> tuple[str, list[str]]:
    """Open, lock and validate the output directory once and write all ``files`` bound to that directory."""
    with open_output_dir(path, require_private=require_private, lock=True) as (directory, dir_fd):
        written = write_files(directory, files, force, forbidden=forbidden, dir_fd=dir_fd)
        return directory, written
