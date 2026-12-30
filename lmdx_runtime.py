#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""LMDX 运行时（由 LMDX 生成器生成）

由 EXE 外壳启动，读取运行配置。
生成的程序中会内嵌密码或运行时询问密码，请妥善保管程序。
"""

import base64
import getpass
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path

MODE = "auto"
RUN_MODE = "normal"
_PASSWORD_MODE = "prompt"
_PASSWORD_B64 = ""
_FALLBACK_PASSWORD = True
_ITERATIONS = 310000
_CHUNK_SIZE = 1048576
_SUPPORT_FOLDERS = True
_FOLDER_MODE = "package"
_RECURSIVE = True
_SKIP_ENCRYPTED = True
_CONFLICT_POLICY = "rename"
_OUTPUT_DIR = ''
_PACKAGE_COMPRESSION = True
_CURRENT_DIR_RECURSIVE = False
_SKIP_HIDDEN_CURRENT = True
_DELETE_SOURCE = False
_WRITE_LOG = False
_OPEN_OUTPUT = False
_SHOW_PROGRESS = True
_PREVIEW_ALLOW_EDIT = False
_PREVIEW_ALLOW_COPY = True
_PREVIEW_ALLOW_DELETE = True
_PREVIEW_AUTO_CLEANUP = True
_PROGRAM_LABEL = "LMDX程序"
_PROGRAM_DIR = ""
_PROGRAM_FILE = ""

ENCRYPTED_EXTENSION = ".lmdx"
PACKAGE_COMMENT = b"LMDXDIR1"
MAGIC = b"LMDX"
FORMAT_VERSION = 2
KDF_PBKDF2_SHA256 = 1
CIPHER_AES_256_GCM = 1
FIXED_HEADER_SIZE = 32
SALT_LEN = 16
IV_LEN = 12
TAG_LEN = 16
MAX_NAME_BYTES = 4096
LEGACY_ITERATIONS = 114514
MIN_ITERATIONS = 10000
MAX_ITERATIONS = 5000000
MIN_CHUNK_SIZE = 64 * 1024
MAX_CHUNK_SIZE = 16 * 1024 * 1024
MAX_SAFE_INTEGER = 9007199254740991

_PROGRAM_NAMES = frozenset({
    "lmdx_generator.py",
    "lmdx_generator_config.json",
    "lmdx_encrypt.py",
    "lmdx_decrypt.py",
    "lmdx_auto.py",
    "lmdx_encrypt_dir.py",
    "lmdx_decrypt_dir.py",
    "lmdx_inspect.py",
    "加密器.bat",
    "解密器.bat",
    "自动处理.bat",
    "检查器.bat",
    "预览器.bat",
    "预览器.exe",
    "一键加密当前目录.bat",
    "一键解密当前目录.bat",
    "生成器.bat",
    "加密器.exe",
    "解密器.exe",
    "自动处理.exe",
    "LMDX检查器.exe",
    "LMDX预览器.exe",
    "一键加密当前目录.exe",
    "一键解密当前目录.exe",
    "lmdx_log.txt",
    "lmdx_failures.txt",
})
_PROGRAM_NAMES_LOWER = frozenset(name.lower() for name in _PROGRAM_NAMES)

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM
    _CRYPTO_BACKEND = "cryptography"
except Exception:
    _AESGCM = None
    try:
        from Crypto.Cipher import AES as _AES
        _CRYPTO_BACKEND = "pycryptodome"
    except Exception:
        _AES = None
        _CRYPTO_BACKEND = None


def _apply_runtime_config():
    """EXE 外壳通过环境变量传入配置；直接运行 Python 时保持源码内嵌配置。"""
    raw = os.environ.get("LMDX_RUNTIME_CONFIG_B64", "")
    cfg = {}
    if raw:
        try:
            cfg = json.loads(base64.b64decode(raw.encode("ascii")).decode("utf-8"))
        except Exception:
            raise RuntimeError("运行时配置损坏")
        if not isinstance(cfg, dict):
            raise RuntimeError("运行时配置格式无效")
    g = globals()
    text_keys = {
        "mode": "MODE",
        "run_mode": "RUN_MODE",
        "password_mode": "_PASSWORD_MODE",
        "password_b64": "_PASSWORD_B64",
        "folder_mode": "_FOLDER_MODE",
        "conflict_policy": "_CONFLICT_POLICY",
        "output_dir": "_OUTPUT_DIR",
        "program_label": "_PROGRAM_LABEL",
        "program_dir": "_PROGRAM_DIR",
        "program_file": "_PROGRAM_FILE",
    }
    bool_keys = {
        "fallback_password": "_FALLBACK_PASSWORD",
        "support_folders": "_SUPPORT_FOLDERS",
        "recursive": "_RECURSIVE",
        "skip_encrypted": "_SKIP_ENCRYPTED",
        "package_compression": "_PACKAGE_COMPRESSION",
        "current_dir_recursive": "_CURRENT_DIR_RECURSIVE",
        "skip_hidden_current": "_SKIP_HIDDEN_CURRENT",
        "delete_source": "_DELETE_SOURCE",
        "write_log": "_WRITE_LOG",
        "open_output": "_OPEN_OUTPUT",
        "show_progress": "_SHOW_PROGRESS",
        "preview_allow_edit": "_PREVIEW_ALLOW_EDIT",
        "preview_allow_copy": "_PREVIEW_ALLOW_COPY",
        "preview_allow_delete": "_PREVIEW_ALLOW_DELETE",
        "preview_auto_cleanup": "_PREVIEW_AUTO_CLEANUP",
    }
    for key, target in text_keys.items():
        if key in cfg:
            g[target] = "" if cfg[key] is None else str(cfg[key])
    for key, target in bool_keys.items():
        if key in cfg:
            g[target] = bool(cfg[key])
    for key, target in (("iterations", "_ITERATIONS"), ("chunk_size", "_CHUNK_SIZE")):
        if key in cfg:
            g[target] = int(cfg[key])
    if os.environ.get("LMDX_PROGRAM_DIR"):
        g["_PROGRAM_DIR"] = os.environ["LMDX_PROGRAM_DIR"]
    if os.environ.get("LMDX_PROGRAM_FILE"):
        g["_PROGRAM_FILE"] = os.environ["LMDX_PROGRAM_FILE"]


_apply_runtime_config()


class SkipOperation(Exception):
    def __init__(self, message):
        Exception.__init__(self, message)


def ensure_crypto():
    if _CRYPTO_BACKEND is None:
        raise RuntimeError("缺少 AES-GCM 支持库，请先在命令行执行：pip install cryptography")


def _is_embedded_password(password):
    if _PASSWORD_MODE != "embedded":
        return False
    try:
        embedded = base64.b64decode(_PASSWORD_B64).decode("utf-8")
    except Exception:
        return False
    return password == embedded


def _read_password_input(prompt="请输入密码: "):
    """在控制台或打包窗口进程中获取密码；无控制台输入时尝试简单对话框。"""
    raw = os.environ.get("LMDX_PASSWORD_INPUT")
    if raw is not None:
        value = str(raw).strip()
        if value:
            return value
    try:
        import msvcrt
        import ctypes
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-10)
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)) and os.isatty(0):
            pass
    except Exception:
        pass
    try:
        if os.isatty(0):
            return getpass.getpass(prompt)
    except Exception:
        pass
    try:
        import tkinter as tk
        import tkinter.simpledialog as simpledialog
        root = tk.Tk()
        root.withdraw()
        try:
            root.attributes("-topmost", True)
        except Exception:
            pass
        value = simpledialog.askstring("LMDX 密码", prompt.strip(), parent=root, show="*")
        try:
            root.destroy()
        except Exception:
            pass
        return (value or "").strip()
    except Exception:
        return ""


def get_password():
    if _PASSWORD_MODE == "embedded":
        raw = base64.b64decode(_PASSWORD_B64)
        return raw.decode("utf-8")
    while True:
        password = _read_password_input("请输入密码: ")
        if password:
            return password
        if os.environ.get("LMDX_PASSWORD_INPUT") is not None:
            return password
        print("密码不能为空，请重试。")


def _prompt_fallback_password(src):
    """内嵌密码解密失败时，提示用户输入该 .lmdx 的密码；返回 None 表示放弃。"""
    name = Path(src).name
    print("内嵌密码无法解密：{}".format(name))
    while True:
        alt = _read_password_input("请输入该文件的正确密码（直接回车跳过）：").strip()
        if not alt:
            return None
        if _is_embedded_password(alt) and _PASSWORD_MODE == "embedded":
            print("这仍然是内嵌密码，密码不正确，请重新输入。")
            continue
        return alt


def decrypt_with_retry(src, password, dest_dir=None, progress_label=None):
    """用指定密码解密；内嵌模式失败时允许用户输入备用密码重试。"""
    try:
        return decrypt_file(src, password, dest_dir=dest_dir, progress_label=progress_label), password
    except RuntimeError as exc:
        if (
            not _FALLBACK_PASSWORD
            or _PASSWORD_MODE != "embedded"
            or "密码错误" not in str(exc)
        ):
            raise
        alt = _prompt_fallback_password(src)
        if alt is None:
            raise
        while True:
            print("正在尝试重新解密：{}".format(Path(src).name))
            try:
                return decrypt_file(src, alt, dest_dir=dest_dir, progress_label=progress_label), alt
            except RuntimeError as retry_exc:
                if "密码错误" not in str(retry_exc):
                    raise
                print("密码错误，请重新输入该文件的正确密码。")
                alt = _read_password_input("请输入该文件的正确密码（直接回车跳过）：").strip()
                if not alt:
                    raise
                while _is_embedded_password(alt):
                    print("这仍然是内嵌密码，密码不正确，请重新输入。")
                    alt = _read_password_input("请输入该文件的正确密码（直接回车跳过）：").strip()
                    if not alt:
                        raise


def select_targets_with_dialog(dialog_title, allow_folders=True, only_lmdx=False, multiple=True, choose_type=None):
    """双击（没有拖入参数）时提供图形文件选择窗口；取消返回空列表。"""
    if os.environ.get("LMDX_NO_DIALOG"):
        return []
    try:
        import tkinter as tk
        from tkinter import filedialog
        import tkinter.messagebox as messagebox
    except Exception:
        return []
    root = None
    try:
        root = tk.Tk()
        root.withdraw()
        try:
            root.attributes("-topmost", True)
        except Exception:
            pass

        if choose_type == "folder":
            selected = filedialog.askdirectory(title="选择文件夹 - " + dialog_title, parent=root)
            return [selected] if selected else []
        if allow_folders and choose_type is None:
            mode = messagebox.askyesnocancel(
                dialog_title,
                "请选择文件或文件夹。\n\n是：选择文件（可多选）\n否：选择文件夹\n取消：退出",
                parent=root,
            )
            if mode is None:
                return []
            if not mode:
                selected = filedialog.askdirectory(title="选择文件夹 - " + dialog_title, parent=root)
                return [selected] if selected else []

        if only_lmdx:
            filetypes = [("LMDX 加密文件", "*.lmdx"), ("所有文件", "*.*")]
        else:
            filetypes = [("所有文件", "*.*")]
        if multiple:
            chosen = filedialog.askopenfilenames(
                title=dialog_title, filetypes=filetypes, parent=root
            )
            return list(chosen) if chosen else []
        chosen = filedialog.askopenfilename(title=dialog_title, filetypes=filetypes, parent=root)
        return [chosen] if chosen else []
    except Exception:
        return []
    finally:
        if root is not None:
            try:
                root.destroy()
            except Exception:
                pass


def confirm_targets(targets, action_label):
    """选择窗口返回路径后，先列清单让用户确认，避免误点。"""
    if not targets:
        return False
    if os.environ.get("LMDX_NO_CONFIRM"):
        return True
    print("===== LMDX {} =====".format(action_label))
    print("将处理 {} 个目标：".format(len(targets)))
    for target in targets[:20]:
        print("  - {}".format(target))
    if len(targets) > 20:
        print("  ... 以及另外 {} 个目标".format(len(targets) - 20))
    try:
        answer = input("确认开始？输入 YES 继续，其他任意输入取消：").strip().upper()
    except EOFError:
        return False
    return answer == "YES"


def aes_gcm_encrypt(key, nonce, data, aad):
    ensure_crypto()
    if _CRYPTO_BACKEND == "cryptography":
        return _AESGCM(key).encrypt(nonce, data, aad)
    cipher = _AES.new(key, _AES.MODE_GCM, nonce=nonce, mac_len=TAG_LEN)
    if aad:
        cipher.update(aad)
    ciphertext, tag = cipher.encrypt_and_digest(data)
    return ciphertext + tag


def aes_gcm_decrypt(key, nonce, data, aad):
    ensure_crypto()
    if _CRYPTO_BACKEND == "cryptography":
        return _AESGCM(key).decrypt(nonce, data, aad)
    if len(data) < TAG_LEN:
        raise ValueError("密文数据过短")
    cipher = _AES.new(key, _AES.MODE_GCM, nonce=nonce, mac_len=TAG_LEN)
    if aad:
        cipher.update(aad)
    return cipher.decrypt_and_verify(data[:-TAG_LEN], data[-TAG_LEN:])


_INVALID_FILENAME_CHARS = re.compile(r'[\\/:*?"<>|\x00-\x1f\x7f]')


def sanitize_filename(name):
    safe = _INVALID_FILENAME_CHARS.sub("_", str("" if name is None else name)).strip()
    if not safe or safe in (".", ".."):
        safe = "未命名文件"
    safe = re.sub(r"[. ]+$", "", safe)
    if not safe:
        safe = "未命名文件"
    if len(safe) > 200:
        dot = safe.rfind(".")
        ext = safe[dot:] if dot > 0 and len(safe) - dot <= 16 else ""
        safe = safe[:200 - len(ext)] + ext
    return safe


def get_encrypted_name(original_name):
    safe = sanitize_filename(original_name)
    dot = safe.rfind(".")
    base = safe[:dot] if dot > 0 else safe
    return (base or safe) + ENCRYPTED_EXTENSION


def with_number_suffix(name, number):
    dot = name.rfind(".")
    if dot <= 0:
        return "{}({})".format(name, number)
    return "{}({}){}".format(name[:dot], number, name[dot:])


def unique_path(path):
    if not path.exists():
        return path
    number = 2
    while True:
        candidate = path.with_name(with_number_suffix(path.name, number))
        if not candidate.exists():
            return candidate
        number += 1


def resolve_path(path):
    if not path.exists():
        return path
    if _CONFLICT_POLICY == "overwrite":
        return path
    if _CONFLICT_POLICY == "skip":
        raise SkipOperation("目标已存在，已跳过：{}".format(path))
    return unique_path(path)


def avoid_same_source(path, src):
    try:
        if path.resolve() == src.resolve():
            return unique_path(path)
    except OSError:
        pass
    return path


def derive_key(password, salt, iterations):
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, iterations, dklen=32
    )


def build_header(iterations, chunk_size, original_size, salt, iv, name_bytes):
    header = bytearray(FIXED_HEADER_SIZE + SALT_LEN + IV_LEN + len(name_bytes))
    header[0:4] = MAGIC
    header[4] = FORMAT_VERSION
    header[5] = KDF_PBKDF2_SHA256
    header[6] = CIPHER_AES_256_GCM
    header[7] = 0
    struct.pack_into(
        ">IIHHHHQ",
        header,
        8,
        iterations,
        chunk_size,
        SALT_LEN,
        IV_LEN,
        len(name_bytes),
        0,
        original_size,
    )
    salt_start = FIXED_HEADER_SIZE
    iv_start = salt_start + SALT_LEN
    name_start = iv_start + IV_LEN
    header[salt_start:iv_start] = salt
    header[iv_start:name_start] = iv
    header[name_start:] = name_bytes
    return bytes(header)


def parse_fixed_header(data):
    if len(data) < FIXED_HEADER_SIZE:
        raise RuntimeError("文件过短，不是有效的 LMDX 加密文件")
    if data[:4] != MAGIC:
        raise RuntimeError("不是有效的 LMDX 加密文件（文件头魔数不匹配）")
    version = data[4]
    if version != FORMAT_VERSION:
        raise RuntimeError("不支持的加密文件版本：v{}".format(version))
    if data[5] != KDF_PBKDF2_SHA256:
        raise RuntimeError("不支持的密钥派生算法")
    if data[6] != CIPHER_AES_256_GCM:
        raise RuntimeError("不支持的加密算法")
    if data[7] != 0:
        raise RuntimeError("文件头标志位异常，文件可能已损坏")
    (iterations, chunk_size, salt_len, iv_len, name_len, reserved, original_size) = (
        struct.unpack_from(">IIHHHHQ", data, 8)
    )
    if iterations < MIN_ITERATIONS or iterations > MAX_ITERATIONS:
        raise RuntimeError("文件头记录的迭代次数超出支持范围")
    if chunk_size < MIN_CHUNK_SIZE or chunk_size > MAX_CHUNK_SIZE:
        raise RuntimeError("文件头记录的加密分块大小异常")
    if salt_len != SALT_LEN or iv_len != IV_LEN:
        raise RuntimeError("文件头中的盐 / IV 长度异常")
    if name_len == 0 or name_len > MAX_NAME_BYTES:
        raise RuntimeError("文件头中的原始文件名长度异常")
    if reserved != 0:
        raise RuntimeError("文件头保留字段异常，文件可能已损坏")
    if original_size > MAX_SAFE_INTEGER:
        raise RuntimeError("文件头记录的原始文件大小超出支持范围")
    return {
        "version": version,
        "iterations": iterations,
        "chunk_size": chunk_size,
        "salt_len": salt_len,
        "iv_len": iv_len,
        "name_len": name_len,
        "original_size": original_size,
    }


def chunk_nonce(base_iv, index):
    counter = (struct.unpack_from(">I", base_iv, 8)[0] + index) & 0xFFFFFFFF
    return base_iv[:8] + struct.pack(">I", counter)


def build_aad(header, index, total_chunks):
    return header + struct.pack(">II", index, total_chunks)


def chunk_count(original_size, chunk_size):
    if original_size == 0:
        return 1
    return (original_size + chunk_size - 1) // chunk_size


def validate_parameters(iterations, chunk_size):
    if iterations < MIN_ITERATIONS or iterations > MAX_ITERATIONS:
        raise RuntimeError("迭代次数超出支持范围")
    if chunk_size < MIN_CHUNK_SIZE or chunk_size > MAX_CHUNK_SIZE:
        raise RuntimeError("分块大小超出支持范围")


def unlink_quiet(path):
    try:
        path.unlink()
    except OSError:
        pass


def make_temp_file(directory, prefix=".lmdx-part-"):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix=prefix, dir=str(directory))
    os.close(fd)
    return Path(name)


class Progress:
    def __init__(self, label, total):
        self.label = label
        self.total = total
        self.last = -1

    def update(self, done):
        pct = int(done * 100 / self.total) if self.total else 100
        if pct != self.last:
            sys.stdout.write("\r  {}：{}%".format(self.label, pct))
            sys.stdout.flush()
            self.last = pct
        if done >= self.total:
            sys.stdout.write("\n")
            sys.stdout.flush()


def maybe_progress(label, total):
    if _SHOW_PROGRESS and total >= 4:
        return Progress(label, total)
    return None


def path_is_proper_subdir(child, parent):
    try:
        child_r = Path(child).resolve()
        parent_r = Path(parent).resolve()
        return child_r != parent_r and parent_r in child_r.parents
    except OSError:
        return False


def is_hidden_path(path):
    path = Path(path)
    if path.name.startswith("."):
        return True
    if os.name == "nt":
        try:
            import ctypes
            attrs = ctypes.windll.kernel32.GetFileAttributesW(str(path))
            if attrs != 0xFFFFFFFF and (attrs & 0x2 or attrs & 0x4):
                return True
        except Exception:
            pass
    return False


def is_program_file(name):
    lower = name.lower()
    if lower in _PROGRAM_NAMES_LOWER:
        return True
    if _PROGRAM_FILE and lower == Path(_PROGRAM_FILE).name.lower():
        return True
    return name.startswith(".lmdx-")


def collect_files(base, recursive, only_lmdx=False, skip_hidden=False,
                  skip_program_names=False, exclude_dir=None):
    base = Path(base)
    results = []
    exclude_resolved = None
    if exclude_dir is not None:
        try:
            exclude_resolved = Path(exclude_dir).resolve()
        except OSError:
            exclude_resolved = None

    def wanted(p):
        if only_lmdx and not p.name.lower().endswith(ENCRYPTED_EXTENSION):
            return False
        if skip_hidden and is_hidden_path(p):
            return False
        if skip_program_names and is_program_file(p.name):
            return False
        if exclude_resolved is not None:
            try:
                if p.resolve() == exclude_resolved or exclude_resolved in p.resolve().parents:
                    return False
            except OSError:
                pass
        return True

    if not recursive:
        try:
            entries = list(base.iterdir())
        except OSError as exc:
            raise RuntimeError("无法读取目录：{}".format(exc))
        for p in entries:
            if p.is_file() and not p.is_symlink() and wanted(p):
                results.append(p)
    else:
        for root, dirs, files in os.walk(str(base), followlinks=False):
            root_path = Path(root)
            dirs[:] = [
                d for d in dirs
                if not (root_path / d).is_symlink()
                and not (skip_hidden and is_hidden_path(root_path / d))
                and not (
                    exclude_resolved is not None
                    and (root_path / d).resolve() == exclude_resolved
                )
            ]
            for name in files:
                p = root_path / name
                if p.is_symlink():
                    continue
                if wanted(p):
                    results.append(p)
    results.sort(key=lambda item: str(item))
    return results


def validate_zip(zf):
    for info in zf.infolist():
        name = info.filename
        if not name:
            continue
        if name.startswith(("/", "\\")) or "\\" in name:
            raise RuntimeError("压缩包中包含不安全的路径")
        if os.name == "nt" and ":" in name:
            raise RuntimeError("压缩包中包含不安全的路径")
        parts = [part for part in name.split("/") if part not in ("", ".")]
        if any(part == ".." for part in parts):
            raise RuntimeError("压缩包中包含不安全的路径")
        mode = info.external_attr >> 16
        if (mode & 0o170000) == 0o120000:
            raise RuntimeError("压缩包中包含不支持的符号链接")


def add_folder_to_zip(zf, folder):
    base = Path(folder)
    for root, dirs, files in os.walk(str(base), followlinks=False):
        root_path = Path(root)
        dirs[:] = [d for d in dirs if not (root_path / d).is_symlink()]
        rel = root_path.relative_to(base)
        if str(rel) not in (".", ""):
            zf.writestr(rel.as_posix().rstrip("/") + "/", b"")
        for name in files:
            file_path = root_path / name
            if file_path.is_symlink():
                continue
            arcname = (rel / name).as_posix()
            zf.write(str(file_path), arcname)


def encrypt_file(src, password, iterations, dest_dir=None, stored_name=None,
                 output_name=None, progress_label=None, chunk_size=None):
    src = Path(src)
    if not src.is_file():
        raise RuntimeError("不是有效的文件：{}".format(src))
    if not isinstance(password, str) or not password:
        raise RuntimeError("密码不能为空")
    chunk_size = _CHUNK_SIZE if chunk_size is None else chunk_size
    validate_parameters(iterations, chunk_size)

    if stored_name is None:
        stored_name = sanitize_filename(src.name)
    else:
        stored_name = sanitize_filename(stored_name)
    if output_name is None:
        output_name = get_encrypted_name(src.name)
    else:
        output_name = sanitize_filename(output_name)

    name_bytes = stored_name.encode("utf-8")
    if not name_bytes or len(name_bytes) > MAX_NAME_BYTES:
        raise RuntimeError("文件名过长，无法写入加密文件头")

    original_size = src.stat().st_size
    if original_size > MAX_SAFE_INTEGER:
        raise RuntimeError("文件过大，超出 LMDX 格式支持范围")
    total_chunks = chunk_count(original_size, chunk_size)
    if total_chunks > 0xFFFFFFFF:
        raise RuntimeError("文件过大，超出 LMDX 格式支持范围")

    dest_dir = Path(dest_dir) if dest_dir is not None else src.parent
    dest_dir.mkdir(parents=True, exist_ok=True)
    dst = resolve_path(dest_dir / output_name)
    dst = avoid_same_source(dst, src)

    salt = os.urandom(SALT_LEN)
    iv = os.urandom(IV_LEN)
    header = build_header(iterations, chunk_size, original_size, salt, iv, name_bytes)
    key = derive_key(password, salt, iterations)
    label = progress_label if progress_label is not None else src.name
    progress = maybe_progress(label, total_chunks)

    tmp = make_temp_file(dst.parent)
    try:
        with open(src, "rb") as fin, open(tmp, "wb") as fout:
            fout.write(header)
            remaining = original_size
            for index in range(total_chunks):
                want = min(chunk_size, remaining) if remaining > 0 else 0
                plain = fin.read(want)
                if len(plain) != want:
                    raise RuntimeError("源文件在加密过程中被修改")
                ciphertext = aes_gcm_encrypt(
                    key,
                    chunk_nonce(iv, index),
                    plain,
                    build_aad(header, index, total_chunks),
                )
                fout.write(ciphertext)
                remaining -= want
                if progress is not None:
                    progress.update(index + 1)
        os.replace(str(tmp), str(dst))
    except BaseException:
        unlink_quiet(tmp)
        raise
    return dst


def encrypt_folder_package(folder, password, iterations, dest_dir=None, progress_label=None):
    folder = Path(folder)
    if not folder.is_dir():
        raise RuntimeError("不是有效的文件夹：{}".format(folder))
    dest_dir = Path(dest_dir) if dest_dir is not None else folder.parent
    dest_dir.mkdir(parents=True, exist_ok=True)
    safe_folder = sanitize_filename(folder.name)
    stored_name = safe_folder + ".zip"
    output_name = safe_folder + ".lmdx"

    zip_fd, zip_name = tempfile.mkstemp(
        prefix=".lmdx-zip-", suffix=".zip", dir=str(dest_dir)
    )
    os.close(zip_fd)
    zip_path = Path(zip_name)
    try:
        compression = zipfile.ZIP_DEFLATED if _PACKAGE_COMPRESSION else zipfile.ZIP_STORED
        with zipfile.ZipFile(str(zip_path), "w", compression=compression) as zf:
            zf.comment = PACKAGE_COMMENT
            add_folder_to_zip(zf, folder)
        return encrypt_file(
            zip_path,
            password,
            iterations,
            dest_dir=dest_dir,
            stored_name=stored_name,
            output_name=output_name,
            progress_label=progress_label or folder.name,
        )
    finally:
        unlink_quiet(zip_path)


def decrypt_v2(src, password, dest_dir, progress_label=None):
    src = Path(src)
    file_size = src.stat().st_size
    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)

    with open(src, "rb") as fin:
        fixed = fin.read(FIXED_HEADER_SIZE)
        meta = parse_fixed_header(fixed)
        header_len = FIXED_HEADER_SIZE + meta["salt_len"] + meta["iv_len"] + meta["name_len"]
        if file_size < header_len:
            raise RuntimeError("加密文件不完整或已损坏")
        fin.seek(0)
        header = fin.read(header_len)
        salt_start = FIXED_HEADER_SIZE
        iv_start = salt_start + meta["salt_len"]
        name_start = iv_start + meta["iv_len"]
        salt = header[salt_start:iv_start]
        iv = header[iv_start:name_start]
        name_bytes = header[name_start:]
        try:
            decoded_name = name_bytes.decode("utf-8")
        except UnicodeDecodeError:
            raise RuntimeError("文件头中的原始文件名已损坏")
        if not decoded_name:
            raise RuntimeError("文件头中的原始文件名为空")

        original_size = meta["original_size"]
        chunk_size = meta["chunk_size"]
        total_chunks = chunk_count(original_size, chunk_size)
        if total_chunks > 0xFFFFFFFF:
            raise RuntimeError("文件过大，超出 LMDX 格式支持范围")
        expected_size = header_len + original_size + total_chunks * TAG_LEN
        if file_size != expected_size:
            raise RuntimeError("加密文件不完整或已被篡改（文件大小与文件头记录不符）")

        key = derive_key(password, salt, meta["iterations"])
        stored_name = sanitize_filename(decoded_name)
        label = progress_label if progress_label is not None else src.name
        progress = maybe_progress(label, total_chunks)

        tmp = make_temp_file(dest_dir, prefix=".lmdx-dec-")
        try:
            with open(tmp, "wb") as fout:
                remaining = original_size
                for index in range(total_chunks):
                    plain_len = min(chunk_size, remaining) if remaining > 0 else 0
                    cipher_len = plain_len + TAG_LEN
                    chunk = fin.read(cipher_len)
                    if len(chunk) != cipher_len:
                        raise RuntimeError("加密文件不完整或已损坏")
                    try:
                        plain = aes_gcm_decrypt(
                            key,
                            chunk_nonce(iv, index),
                            chunk,
                            build_aad(header, index, total_chunks),
                        )
                    except Exception:
                        raise RuntimeError("解密失败：密码错误或文件已损坏")
                    if len(plain) != plain_len:
                        raise RuntimeError("解密结果长度异常，文件可能已损坏")
                    fout.write(plain)
                    remaining -= plain_len
                    if progress is not None:
                        progress.update(index + 1)

            if stored_name.lower().endswith(".zip"):
                try:
                    with zipfile.ZipFile(str(tmp), "r") as zf:
                        if zf.comment.startswith(PACKAGE_COMMENT):
                            folder_name = stored_name[:-4] or "未命名文件夹"
                            folder_name = sanitize_filename(folder_name)
                            target = resolve_path(dest_dir / folder_name)
                            if target.exists() and not target.is_dir():
                                raise RuntimeError("解压目标已存在且不是文件夹：{}".format(target))
                            target.mkdir(parents=True, exist_ok=True)
                            validate_zip(zf)
                            zf.extractall(str(target))
                            unlink_quiet(tmp)
                            return target
                except zipfile.BadZipFile:
                    pass

            target = resolve_path(dest_dir / stored_name)
            target = avoid_same_source(target, src)
            if target.exists() and target.is_dir():
                raise RuntimeError("输出目标已存在且是文件夹：{}".format(target))
            os.replace(str(tmp), str(target))
            return target
        except BaseException:
            unlink_quiet(tmp)
            raise


def decrypt_legacy(src, password, dest_dir, progress_label=None):
    src = Path(src)
    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    with open(src, "rb") as fin:
        raw = fin.read()
    if len(raw) < SALT_LEN + IV_LEN + TAG_LEN:
        raise RuntimeError("文件格式不正确，不是有效的加密文件")
    salt = raw[:SALT_LEN]
    iv = raw[SALT_LEN:SALT_LEN + IV_LEN]
    ciphertext = raw[SALT_LEN + IV_LEN:]
    key = derive_key(password, salt, LEGACY_ITERATIONS)
    try:
        plain = aes_gcm_decrypt(key, iv, ciphertext, b"")
    except Exception:
        raise RuntimeError("解密失败：密码错误或文件已损坏")

    name = src.name
    if name.lower().endswith(ENCRYPTED_EXTENSION):
        name = name[:-len(ENCRYPTED_EXTENSION)]
    target = resolve_path(dest_dir / sanitize_filename(name))
    target = avoid_same_source(target, src)
    tmp = make_temp_file(dest_dir, prefix=".lmdx-dec-")
    try:
        with open(tmp, "wb") as fout:
            fout.write(plain)
        os.replace(str(tmp), str(target))
    except BaseException:
        unlink_quiet(tmp)
        raise
    return target


def decrypt_file(src, password, dest_dir=None, progress_label=None):
    src = Path(src)
    if not src.is_file():
        raise RuntimeError("不是有效的文件：{}".format(src))
    dest_dir = Path(dest_dir) if dest_dir is not None else src.parent
    with open(src, "rb") as fin:
        probe = fin.read(len(MAGIC))
    if probe == MAGIC:
        return decrypt_v2(src, password, dest_dir, progress_label=progress_label)
    return decrypt_legacy(src, password, dest_dir, progress_label=progress_label)


def inspect_one(src, password):
    src = Path(src)
    size = src.stat().st_size
    print("文件：{}".format(src))
    with open(src, "rb") as fin:
        probe = fin.read(len(MAGIC))
    if probe == MAGIC:
        with open(src, "rb") as fin:
            fixed = fin.read(FIXED_HEADER_SIZE)
            meta = parse_fixed_header(fixed)
            header_len = FIXED_HEADER_SIZE + meta["salt_len"] + meta["iv_len"] + meta["name_len"]
            if size < header_len:
                print("  结构：损坏（文件头不完整）")
                return False
            fin.seek(0)
            header = fin.read(header_len)
        salt_start = FIXED_HEADER_SIZE
        iv_start = salt_start + meta["salt_len"]
        name_start = iv_start + meta["iv_len"]
        salt = header[salt_start:iv_start]
        iv = header[iv_start:name_start]
        try:
            original_name = header[name_start:].decode("utf-8")
        except UnicodeDecodeError:
            print("  结构：损坏（原始文件名无法解码）")
            return False
        original_size = meta["original_size"]
        chunk_size = meta["chunk_size"]
        total_chunks = chunk_count(original_size, chunk_size)
        expected_size = header_len + original_size + total_chunks * TAG_LEN
        structure_ok = size == expected_size
        print("  格式：LMDX v{} / AES-256-GCM / PBKDF2-SHA256".format(meta["version"]))
        print("  原始名称：{}".format(original_name))
        print("  原始大小：{} 字节".format(original_size))
        print("  迭代次数：{}".format(meta["iterations"]))
        print("  分块大小：{} 字节（共 {} 块）".format(chunk_size, total_chunks))
        print("  结构：{}".format(
            "完整" if structure_ok else "不完整（实际 {} 字节，应为 {} 字节）".format(size, expected_size)
        ))
        if not structure_ok:
            return False
        if password is None:
            return True
        if original_size == 0:
            print("  密码校验：空文件无数据块，无法通过 GCM 标签验证")
            return True
        key = derive_key(password, salt, meta["iterations"])
        plain_len = min(chunk_size, original_size)
        cipher_len = plain_len + TAG_LEN
        with open(src, "rb") as fin:
            fin.seek(header_len)
            chunk = fin.read(cipher_len)
        try:
            plain = aes_gcm_decrypt(
                key,
                chunk_nonce(iv, 0),
                chunk,
                build_aad(header, 0, total_chunks),
            )
            if len(plain) != plain_len:
                raise ValueError("长度异常")
        except Exception:
            print("  密码校验：失败（密码不匹配或首个分块损坏）")
            return False
        print("  密码校验：通过（首个分块认证成功）")
        return True
    if size < SALT_LEN + IV_LEN + TAG_LEN:
        print("  结构：无效（长度不足，且不是 LMDX v2 文件）")
        return False
    print("  格式：旧版 LMDX 单体格式（无文件头，默认迭代 {} 次）".format(LEGACY_ITERATIONS))
    print("  结构：长度可用（{} 字节）".format(size))
    print("  提示：旧版格式需要完整解密才能验证密码，检查器只检查结构。")
    return True


def run_inspect(args):
    if not args:
        print("请把要检查的 .lmdx 文件或文件夹拖到 {} 上。".format(_PROGRAM_LABEL))
        return 1
    targets = []
    errors = []
    for raw in args:
        path = Path(raw)
        if not path.exists():
            errors.append("找不到：{}".format(path))
            print(errors[-1])
            continue
        if path.is_file():
            if path.name.lower().endswith(ENCRYPTED_EXTENSION):
                targets.append(path)
            else:
                print("跳过非 .lmdx 文件：{}".format(path))
            continue
        if path.is_dir():
            try:
                targets.extend(collect_files(path, recursive=True, only_lmdx=True))
            except Exception as exc:
                errors.append("无法读取目录 {}：{}".format(path, exc))
                print(errors[-1])
            continue
        errors.append("不是有效的文件或文件夹：{}".format(path))
    if not targets:
        print("没有可检查的 .lmdx 文件。")
        return 1 if errors else 0

    password = None
    if _PASSWORD_MODE == "embedded" and _PASSWORD_B64:
        password = base64.b64decode(_PASSWORD_B64).decode("utf-8")
    elif _PASSWORD_MODE == "prompt":
        try:
            password = get_password()
        except Exception as exc:
            print("错误：{}".format(exc))
            return 1

    print("发现 {} 个 .lmdx 文件。".format(len(targets)))
    good = 0
    bad = 0
    for target in targets:
        try:
            if inspect_one(target, password):
                good += 1
            else:
                bad += 1
        except Exception as exc:
            bad += 1
            print("  检查失败：{}".format(exc))
        print("")
    print("检查结束：通过 {} 个，异常 {} 个。".format(good, bad))
    if errors:
        print("输入错误：{} 个".format(len(errors)))
    return 0 if bad == 0 and not errors else 1


def build_encrypt_folder_jobs(folder, notices):
    folder = Path(folder)
    out_root = Path(_OUTPUT_DIR) if _OUTPUT_DIR else None
    if _FOLDER_MODE == "package":
        dest_dir = out_root if out_root is not None else folder.parent
        return [{"action": "encrypt_folder", "path": folder, "dest_dir": dest_dir}]
    exclude = out_root if (out_root is not None and path_is_proper_subdir(out_root, folder)) else None
    files = collect_files(folder, recursive=_RECURSIVE, exclude_dir=exclude)
    jobs = []
    for file_path in files:
        if _SKIP_ENCRYPTED and file_path.name.lower().endswith(ENCRYPTED_EXTENSION):
            continue
        dest_dir = None
        if out_root is not None:
            dest_dir = (
                out_root / sanitize_filename(folder.name)
                / file_path.parent.relative_to(folder)
            )
        jobs.append({"action": "encrypt_file", "path": file_path, "dest_dir": dest_dir})
    if not jobs:
        notices.append("文件夹中没有需要加密的文件：{}".format(folder))
    return jobs


def build_decrypt_folder_jobs(folder, notices):
    folder = Path(folder)
    out_root = Path(_OUTPUT_DIR) if _OUTPUT_DIR else None
    exclude = out_root if (out_root is not None and path_is_proper_subdir(out_root, folder)) else None
    files = collect_files(
        folder,
        recursive=_RECURSIVE,
        only_lmdx=True,
        exclude_dir=exclude,
    )
    jobs = []
    for file_path in files:
        dest_dir = None
        if out_root is not None:
            dest_dir = (
                out_root / sanitize_filename(folder.name)
                / file_path.parent.relative_to(folder)
            )
        jobs.append({"action": "decrypt_file", "path": file_path, "dest_dir": dest_dir})
    if not jobs:
        notices.append("文件夹中没有可解密的 .lmdx 文件：{}".format(folder))
    return jobs


def auto_file_action(path):
    with open(path, "rb") as fin:
        probe = fin.read(len(MAGIC))
    return "decrypt_file" if probe == MAGIC else "encrypt_file"


def build_jobs(targets):
    jobs = []
    errors = []
    notices = []
    out_root = Path(_OUTPUT_DIR) if _OUTPUT_DIR else None
    for raw in targets:
        path = Path(raw)
        if not path.exists():
            errors.append("找不到：{}".format(path))
            continue

        if path.is_file():
            if MODE == "encrypt":
                action = "encrypt_file"
            elif MODE == "decrypt":
                action = "decrypt_file"
            else:
                action = auto_file_action(path)
            if action == "encrypt_file" and _SKIP_ENCRYPTED and path.name.lower().endswith(ENCRYPTED_EXTENSION):
                notices.append("已是 .lmdx 文件，跳过：{}".format(path))
                continue
            jobs.append({"action": action, "path": path, "dest_dir": out_root})
            continue

        if path.is_dir():
            if not _SUPPORT_FOLDERS:
                errors.append("当前程序未启用文件夹支持，跳过：{}".format(path))
                continue

            if MODE == "encrypt":
                jobs.extend(build_encrypt_folder_jobs(path, notices))
            elif MODE == "decrypt":
                jobs.extend(build_decrypt_folder_jobs(path, notices))
            else:
                exclude = out_root if (out_root is not None and path_is_proper_subdir(out_root, path)) else None
                all_files = collect_files(path, recursive=_RECURSIVE, exclude_dir=exclude)
                lmdx_files = [f for f in all_files if f.name.lower().endswith(ENCRYPTED_EXTENSION)]
                if not all_files:
                    if _FOLDER_MODE == "package":
                        dest_dir = out_root if out_root is not None else path.parent
                        jobs.append({"action": "encrypt_folder", "path": path, "dest_dir": dest_dir})
                    else:
                        notices.append("文件夹为空，跳过：{}".format(path))
                elif len(lmdx_files) == len(all_files):
                    jobs.extend(build_decrypt_folder_jobs(path, notices))
                elif not lmdx_files:
                    jobs.extend(build_encrypt_folder_jobs(path, notices))
                else:
                    errors.append("文件夹内同时包含已加密和未加密文件，无法自动判断：{}".format(path))
            continue

        errors.append("不是有效的文件或文件夹：{}".format(path))
    return jobs, errors, notices


def build_current_dir_jobs(base):
    base = Path(base)
    out_root = Path(_OUTPUT_DIR) if _OUTPUT_DIR else None
    exclude = out_root if (out_root is not None and path_is_proper_subdir(out_root, base)) else None
    jobs = []
    notices = []

    if MODE == "encrypt":
        files = collect_files(
            base,
            recursive=_CURRENT_DIR_RECURSIVE,
            skip_hidden=_SKIP_HIDDEN_CURRENT,
            skip_program_names=True,
            exclude_dir=exclude,
        )
        for file_path in files:
            if _SKIP_ENCRYPTED and file_path.name.lower().endswith(ENCRYPTED_EXTENSION):
                continue
            dest_dir = None
            if out_root is not None:
                dest_dir = out_root / file_path.parent.relative_to(base)
            jobs.append({"action": "encrypt_file", "path": file_path, "dest_dir": dest_dir})
        if not jobs:
            notices.append("当前目录没有可加密的文件。")
    elif MODE == "decrypt":
        files = collect_files(
            base,
            recursive=_CURRENT_DIR_RECURSIVE,
            only_lmdx=True,
            skip_hidden=_SKIP_HIDDEN_CURRENT,
            skip_program_names=True,
            exclude_dir=exclude,
        )
        for file_path in files:
            dest_dir = None
            if out_root is not None:
                dest_dir = out_root / file_path.parent.relative_to(base)
            jobs.append({"action": "decrypt_file", "path": file_path, "dest_dir": dest_dir})
        if not jobs:
            notices.append("当前目录没有可解密的 .lmdx 文件。")
    return jobs, notices


def dangerous_directory_reason(path):
    try:
        target = Path(path).resolve()
    except OSError:
        return "无法解析目标目录"
    if target.parent == target:
        return "不能处理磁盘根目录：{}".format(target)
    candidates = []
    for env_name in ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramData"):
        value = os.environ.get(env_name)
        if value:
            candidates.append(Path(value))
    if os.name != "nt":
        candidates.extend(Path(item) for item in ("/etc", "/usr", "/bin", "/sbin", "/System", "/Library"))
    for candidate in candidates:
        try:
            root = candidate.resolve()
        except OSError:
            continue
        if target == root or root in target.parents:
            return "不能处理系统目录：{}".format(root)
    return None


def preview_file(src, password, dest_dir=None, progress_label=None):
    """仅解密到隔离临时目录，供预览器使用；绝不自动覆盖源 .lmdx。"""
    src = Path(src)
    tmp_root = Path(dest_dir) if dest_dir is not None else (Path(tempfile.gettempdir()) / ("LMDX-preview-" + time.strftime("%Y%m%d-%H%M%S")))
    tmp_root.mkdir(parents=True, exist_ok=True)
    return decrypt_file(src, password, dest_dir=tmp_root, progress_label=progress_label)


def _preview_chain_file(path):
    """预览链文件：源路径->临时目录，关闭时清理；每行两项，制表符分隔。"""
    return Path(path) / ".lmdx-preview-chains.txt"


def _preview_cleanup_dir(tmp_dir):
    try:
        tmp_dir = Path(tmp_dir)
        if not tmp_dir.exists():
            return
        for entry in sorted(tmp_dir.iterdir(), key=lambda item: len(str(item)), reverse=True):
            try:
                if entry.is_dir():
                    import shutil as _shutil
                    _shutil.rmtree(str(entry), ignore_errors=True)
                else:
                    if os.name == "nt":
                        import stat as _stat
                        try:
                            attrs = os.stat(str(entry)).st_file_attributes
                            os.chmod(str(entry), (attrs & ~_stat.FILE_ATTRIBUTE_READONLY) | _stat.S_IWRITE)
                        except OSError:
                            pass
                    entry.unlink()
            except OSError:
                pass
        try:
            tmp_dir.rmdir()
        except OSError:
            pass
    except OSError:
        pass


def _preview_apply_permissions(path):
    """按生成器开关设置临时明文基础权限，不让默认程序修改只读副本。"""
    try:
        path = Path(path)
        if path.is_file():
            os.chmod(str(path), 0o444 if not _PREVIEW_ALLOW_EDIT else 0o666)
            if os.name == "nt":
                import stat as _stat
                attrs = os.stat(str(path)).st_file_attributes
                if not _PREVIEW_ALLOW_EDIT:
                    os.chmod(str(path), (attrs & ~_stat.S_IWRITE) | _stat.FILE_ATTRIBUTE_READONLY)
                else:
                    os.chmod(str(path), (attrs | _stat.S_IWRITE) & ~_stat.FILE_ATTRIBUTE_READONLY)
    except OSError:
        pass


def _start_preview_viewer(path):
    try:
        path = Path(path)
        if os.name == "nt":
            return subprocess.Popen(["cmd", "/c", "start", "", str(path)], shell=False,
                                    creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
        if sys.platform == "darwin":
            return subprocess.Popen(["open", str(path)])
        return subprocess.Popen(["xdg-open", str(path)])
    except Exception:
        return None


def run_previewer(args):
    """交互式临时预览器：选择 .lmdx，解密到隔离目录，打开系统默认程序查看。"""
    try:
        ensure_crypto()
    except Exception as exc:
        print("错误：{}".format(exc))
        return 1

    if args:
        targets = [Path(item) for item in args]
    else:
        targets = [Path(item) for item in select_targets_with_dialog(
            "选择要预览的 .lmdx 文件 - " + _PROGRAM_LABEL,
            allow_folders=False,
            only_lmdx=True,
            multiple=False,
            choose_type="file",
        )]
        if not targets:
            print("未选择文件，已退出。")
            return 0
        if not confirm_targets(targets, "预览"):
            print("已取消。")
            return 0

    target = targets[0]
    if not target.is_file():
        print("错误：找不到要预览的文件：{}".format(target))
        return 1
    if target.suffix.lower() != ENCRYPTED_EXTENSION:
        print("错误：预览器只支持 .lmdx 文件：{}".format(target))
        return 1
    try:
        password = get_password()
    except Exception as exc:
        print("错误：{}".format(exc))
        return 1

    base = Path(os.environ.get("LOCALAPPDATA", tempfile.gettempdir())) / "LMDX" / "Preview"
    session_dir = base / ("session-" + time.strftime("%Y%m%d-%H%M%S") + "-" + str(os.getpid()))
    session_dir.mkdir(parents=True, exist_ok=True)
    try:
        opened, password = decrypt_with_retry(
            target, password, dest_dir=session_dir, progress_label=target.name
        )
    except Exception as exc:
        print("预览解密失败：{}".format(exc))
        return 1

    try:
        chain_file = _preview_chain_file(session_dir)
        with open(chain_file, "a", encoding="utf-8") as fh:
            fh.write("{}\t{}\n".format(target, session_dir))
    except OSError:
        pass

    perms = []
    if _PREVIEW_ALLOW_EDIT:
        perms.append("允许编辑临时副本")
    else:
        perms.append("只读预览，不允许编辑")
    perms.append("允许复制到其他位置" if _PREVIEW_ALLOW_COPY else "禁止复制")
    perms.append("允许删除临时文件" if _PREVIEW_ALLOW_DELETE else "禁止删除临时文件")
    print("临时预览文件：{}".format(opened))
    print("权限：{}".format("；".join(perms)))
    print("关闭预览程序或按 Enter 会{}。".format("自动清理临时文件" if _PREVIEW_AUTO_CLEANUP else "保留临时文件"))
    _preview_apply_permissions(opened)
    # 显示当前生成配置中启用的权限提示；真实 UI 权限由生成器开关和本程序操作范围控制。
    proc = _start_preview_viewer(opened)
    if proc is not None:
        print("已用系统默认程序打开；关闭该程序后按 Enter 清理并退出。")
    else:
        print("未能自动打开系统默认程序，请手动打开上面的临时文件；按 Enter 清理并退出。")
    try:
        input()
    except (EOFError, KeyboardInterrupt):
        pass
    if _PREVIEW_AUTO_CLEANUP:
        _preview_cleanup_dir(session_dir)
        print("已清理临时预览目录。")
    return 0


def confirm_current_dir(base, jobs, action_label):
    total_size = 0
    for job in jobs:
        try:
            path = job["path"]
            if path.is_file():
                total_size += path.stat().st_size
        except OSError:
            pass
    print("===== LMDX {} =====".format(action_label))
    print("目标目录：{}".format(base))
    print("将处理 {} 个文件，共约 {} 字节。".format(len(jobs), total_size))
    for job in jobs[:20]:
        try:
            shown = job["path"].relative_to(base)
        except ValueError:
            shown = job["path"]
        print("  - {}".format(shown))
    if len(jobs) > 20:
        print("  ... 以及另外 {} 个文件".format(len(jobs) - 20))
    if _DELETE_SOURCE and MODE == "encrypt":
        print("警告：加密成功后将删除源文件。")
    try:
        answer = input("确认继续？输入 YES 继续，其他任意输入取消：").strip().upper()
    except EOFError:
        return False
    if answer != "YES":
        return False
    if _DELETE_SOURCE and MODE == "encrypt":
        try:
            answer2 = input("再次确认删除源文件，输入 DELETE 继续：").strip().upper()
        except EOFError:
            return False
        if answer2 != "DELETE":
            return False
    return True


def open_directory(path):
    try:
        path = Path(path)
        if not path.exists():
            return
        if os.name == "nt":
            os.startfile(str(path))
        elif sys.platform == "darwin":
            subprocess.Popen(["open", str(path)])
        else:
            subprocess.Popen(["xdg-open", str(path)])
    except Exception:
        pass


def write_log(lines, failures):
    if _OUTPUT_DIR:
        log_dir = Path(_OUTPUT_DIR)
    elif _PROGRAM_DIR:
        log_dir = Path(_PROGRAM_DIR)
    else:
        log_dir = Path(__file__).resolve().parent
    try:
        log_dir.mkdir(parents=True, exist_ok=True)
        with open(log_dir / "lmdx_log.txt", "a", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        if failures:
            with open(log_dir / "lmdx_failures.txt", "a", encoding="utf-8") as fh:
                fh.write("\n".join(failures) + "\n")
    except OSError as exc:
        print("警告：写入日志失败：{}".format(exc))


def main(argv=None):
    args = sys.argv[1:] if argv is None else list(argv)
    try:
        ensure_crypto()
    except Exception as exc:
        print("错误：{}".format(exc))
        return 1

    if RUN_MODE == "inspect":
        return run_inspect(args)

    if RUN_MODE == "preview":
        return run_previewer(args)

    jobs = []
    errors = []
    notices = []

    if RUN_MODE == "current_dir":
        base = Path(_PROGRAM_DIR) if _PROGRAM_DIR else Path(__file__).resolve().parent
        reason = dangerous_directory_reason(base)
        if reason:
            print("安全限制：{}".format(reason))
            return 1
        if args:
            print("提示：一键程序不使用拖入参数，已按程序所在目录处理。")
        jobs, notices = build_current_dir_jobs(base)
        action_label = "加密" if MODE == "encrypt" else "解密"
        if not jobs:
            for notice in notices:
                print(notice)
            return 0
        if not confirm_current_dir(base, jobs, action_label):
            print("已取消。")
            return 0
    else:
        if not args:
            action_name = "解密" if MODE == "decrypt" else "处理"
            label = _PROGRAM_LABEL
            if not os.environ.get("LMDX_NO_DIALOG") and _PROGRAM_LABEL:
                try:
                    from tkinter import messagebox as _mb
                    label = _mb.askyesno(
                        _PROGRAM_LABEL,
                        "要{}文件或文件夹？\n\n是：选择文件（可多选）\n否：选择文件夹".format(action_name),
                    )
                    label = "file" if label else "folder"
                except Exception:
                    label = "file"
            selected = select_targets_with_dialog(
                "选择要{}的文件或文件夹 - {}".format(action_name, _PROGRAM_LABEL),
                allow_folders=_SUPPORT_FOLDERS,
                only_lmdx=False,
                multiple=True,
                choose_type=label if label in ("file", "folder") else None,
            )
            if not selected:
                print("未选择目标，已退出。")
                return 0
            if not confirm_targets(selected, action_name):
                print("已取消。")
                return 0
            args = selected
        jobs, errors, notices = build_jobs(args)
        for notice in notices:
            print(notice)
        for error in errors:
            print(error)

    if not jobs:
        print("没有可处理的文件。")
        return 1 if errors else 0

    try:
        password = get_password()
    except Exception as exc:
        print("错误：{}".format(exc))
        return 1

    failures = len(errors)
    failure_items = list(errors)
    successes = 0
    skipped = 0
    canceled = False
    output_dirs = set()
    decrypt_password = password
    log_lines = ["[{}] LMDX {} 开始".format(time.strftime("%Y-%m-%d %H:%M:%S"), MODE)]
    total_jobs = len(jobs)

    for index, job in enumerate(jobs, 1):
        src = job["path"]
        action = job["action"]
        action_label = "加密" if action.startswith("encrypt") else "解密"
        if _SHOW_PROGRESS:
            print("[{}/{}] {}：{}".format(index, total_jobs, action_label, src))
        try:
            if action == "encrypt_file":
                dst = encrypt_file(
                    src, password, _ITERATIONS, dest_dir=job.get("dest_dir")
                )
            elif action == "encrypt_folder":
                dst = encrypt_folder_package(
                    src, password, _ITERATIONS, dest_dir=job.get("dest_dir")
                )
            else:
                dst, decrypt_password = decrypt_with_retry(
                    src, decrypt_password, dest_dir=job.get("dest_dir")
                )

            if (
                _DELETE_SOURCE
                and RUN_MODE == "current_dir"
                and MODE == "encrypt"
                and action == "encrypt_file"
            ):
                try:
                    if src.resolve() != dst.resolve():
                        src.unlink()
                        print("  已删除源文件：{}".format(src.name))
                except OSError as exc:
                    print("  警告：无法删除源文件：{}".format(exc))
            print("  完成：{} -> {}".format(src.name, dst.name))
            successes += 1
            output_dirs.add(dst.parent)
            log_lines.append("成功 {} {} -> {}".format(action_label, src, dst))
        except KeyboardInterrupt:
            print("\n已取消。")
            canceled = True
            break
        except SkipOperation as exc:
            print("  跳过：{}".format(exc))
            skipped += 1
            log_lines.append("跳过 {} {}: {}".format(action_label, src, exc))
        except Exception as exc:
            print("  失败：{}".format(exc))
            failures += 1
            failure_items.append("{}: {}".format(src, exc))
            log_lines.append("失败 {} {}: {}".format(action_label, src, exc))

    print("处理结束：成功 {} 个，跳过 {} 个，失败 {} 个。".format(successes, skipped, failures))
    if failure_items:
        print("失败列表：")
        for item in failure_items:
            print("  - {}".format(item))
    log_lines.append(
        "[{}] 结束：成功 {}，跳过 {}，失败 {}".format(
            time.strftime("%Y-%m-%d %H:%M:%S"), successes, skipped, failures
        )
    )
    if _WRITE_LOG:
        write_log(log_lines, failure_items)
    if _OPEN_OUTPUT and output_dirs and not canceled:
        open_directory(sorted(path for path in output_dirs if path.exists())[0])

    if canceled:
        return 130
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
