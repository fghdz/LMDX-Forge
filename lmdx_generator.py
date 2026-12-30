#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""LMDX 加密器 / 解密器生成器（支持开关配置）。

图形界面：直接运行本文件或双击“生成器.bat”，设置密码和各项开关后点击“生成”。
生成结果（默认与本生成器同目录）至少包含：
  加密器.bat / 解密器.bat
  lmdx_encrypt.py / lmdx_decrypt.py
可选生成：
  自动处理.bat / lmdx_auto.py
  一键加密当前目录.bat / lmdx_encrypt_dir.py
  一键解密当前目录.bat / lmdx_decrypt_dir.py

把文件或文件夹拖到 加密器.bat、解密器.bat、自动处理.bat 上即可处理。
生成的程序与网页版使用同一套 LMDX v2 算法，并兼容旧版 .lmdx 解密。
"""

import argparse
import base64
import getpass
import importlib.util
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

DEFAULT_ITERATIONS = 310000
MIN_ITERATIONS = 10000
MAX_ITERATIONS = 5000000
MIN_CHUNK_SIZE = 64 * 1024
MAX_CHUNK_SIZE = 16 * 1024 * 1024
DEFAULT_CHUNK_SIZE = 1024 * 1024

CONFIG_FILE = "lmdx_generator_config.json"
LAUNCHER_FILE = "lmdx_launcher.exe"
LAUNCHER_CONFIG_MAGIC = b"LMDXCFG2"
LAUNCHER_CONFIG_DATA_SIZE = 65536
LAUNCHER_CONFIG_TOTAL_SIZE = len(LAUNCHER_CONFIG_MAGIC) + 4 + LAUNCHER_CONFIG_DATA_SIZE

DEFAULT_OPTIONS = {
    "password_mode": "embedded",
    "chunk_size": DEFAULT_CHUNK_SIZE,
    "support_folders": True,
    "folder_mode": "package",
    "recursive": True,
    "skip_encrypted": True,
    "conflict_policy": "rename",
    "package_compression": True,
    "auto_program": True,
    "inspector_program": True,
    "previewer_program": True,
    "preview_allow_edit": False,
    "preview_allow_copy": True,
    "preview_allow_delete": True,
    "preview_auto_cleanup": True,
    "current_dir_programs": False,
    "current_dir_recursive": False,
    "skip_hidden_current": True,
    "delete_source": False,
    "fallback_password": True,
    "show_progress": True,
    "write_log": False,
    "open_output": False,
    "self_test": True,
    "result_output_dir": "",
}

PROGRAM_TEMPLATE = r'''#!/usr/bin/env python3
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
'''


BAT_TEMPLATE = """@echo off
cd /d "%~dp0"
where python >nul 2>nul
if errorlevel 1 goto use_py
python "%~dp0script_name.py" %*
goto done
:use_py
where py >nul 2>nul
if errorlevel 1 goto no_python
py -3 "%~dp0script_name.py" %*
goto done
:no_python
echo Python 3 was not found. Please install Python 3 first.
:done
echo.
pause
"""


def validate_password(password):
    if not isinstance(password, str) or len(password) == 0:
        raise ValueError("密码不能为空")
    return password


def validate_iterations(value):
    if isinstance(value, str):
        text = value.strip()
        if not text.isdigit():
            raise ValueError("迭代次数必须是整数")
        value = int(text)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("迭代次数必须是整数")
    if value < MIN_ITERATIONS or value > MAX_ITERATIONS:
        raise ValueError(
            "迭代次数必须在 {} 到 {} 之间".format(MIN_ITERATIONS, MAX_ITERATIONS)
        )
    return value


def validate_chunk_size(value):
    if isinstance(value, str):
        text = value.strip()
        if not text.isdigit():
            raise ValueError("分块大小必须是整数")
        value = int(text)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("分块大小必须是整数")
    if value < MIN_CHUNK_SIZE or value > MAX_CHUNK_SIZE:
        raise ValueError(
            "分块大小必须在 {} 到 {} 字节之间".format(MIN_CHUNK_SIZE, MAX_CHUNK_SIZE)
        )
    return value


def normalize_options(options):
    merged = dict(DEFAULT_OPTIONS)
    if options:
        for key, value in options.items():
            if key in merged:
                merged[key] = value
    if merged["password_mode"] not in ("embedded", "prompt"):
        raise ValueError("密码方式无效")
    merged["chunk_size"] = validate_chunk_size(merged["chunk_size"])
    if merged["folder_mode"] not in ("package", "per_file"):
        raise ValueError("文件夹处理方式无效")
    if merged["conflict_policy"] not in ("rename", "overwrite", "skip"):
        raise ValueError("同名文件处理策略无效")
    bool_keys = (
        "support_folders",
        "recursive",
        "skip_encrypted",
        "package_compression",
        "auto_program",
        "inspector_program",
        "previewer_program",
        "preview_allow_edit",
        "preview_allow_copy",
        "preview_allow_delete",
        "preview_auto_cleanup",
        "current_dir_programs",
        "current_dir_recursive",
        "skip_hidden_current",
        "delete_source",
        "fallback_password",
        "show_progress",
        "write_log",
        "open_output",
        "self_test",
    )
    for key in bool_keys:
        merged[key] = bool(merged[key])
    output_dir = str(merged.get("result_output_dir") or "").strip()
    if output_dir:
        merged["result_output_dir"] = str(Path(output_dir).expanduser().resolve())
    else:
        merged["result_output_dir"] = ""
    return merged


def program_specs(options):
    specs = [
        {
            "script": "lmdx_encrypt.py",
            "bat": "加密器.bat",
            "exe": "加密器.exe",
            "mode": "encrypt",
            "run_mode": "normal",
            "title": "LMDX 拖拽加密器",
            "usage": "把要加密的文件或文件夹拖到 加密器.bat / 加密器.exe 上即可。",
        },
        {
            "script": "lmdx_decrypt.py",
            "bat": "解密器.bat",
            "exe": "解密器.exe",
            "mode": "decrypt",
            "run_mode": "normal",
            "title": "LMDX 拖拽解密器",
            "usage": "把要解密的文件或文件夹拖到 解密器.bat / 解密器.exe 上即可。",
        },
    ]
    if options["auto_program"]:
        specs.append(
            {
                "script": "lmdx_auto.py",
                "bat": "自动处理.bat",
                "exe": "自动处理.exe",
                "mode": "auto",
                "run_mode": "normal",
                "title": "LMDX 自动处理器",
                "usage": "把文件或文件夹拖到 自动处理.bat / 自动处理.exe 上，程序会自动判断加密还是解密。",
            }
        )
    if options["inspector_program"]:
        specs.append(
            {
                "script": "lmdx_inspect.py",
                "bat": "检查器.bat",
                "exe": "LMDX检查器.exe",
                "mode": "inspect",
                "run_mode": "inspect",
                "title": "LMDX 文件检查器",
                "usage": "把 .lmdx 文件或文件夹拖到 检查器.bat / LMDX检查器.exe 上，检查文件头、结构并验证密码。",
            }
        )
    if options.get("previewer_program", True):
        specs.append(
            {
                "script": "lmdx_preview.py",
                "bat": "预览器.bat",
                "exe": "LMDX预览器.exe",
                "mode": "preview",
                "run_mode": "preview",
                "title": "LMDX 临时预览器",
                "usage": "双击 LMDX预览器.exe 选择 .lmdx，或把 .lmdx 拖到它上；程序会临时解密到隔离目录并用系统默认程序打开。",
            }
        )
    if options["current_dir_programs"]:
        specs.extend(
            [
                {
                    "script": "lmdx_encrypt_dir.py",
                    "bat": "一键加密当前目录.bat",
                    "exe": "一键加密当前目录.exe",
                    "mode": "encrypt",
                    "run_mode": "current_dir",
                    "title": "LMDX 一键加密当前目录",
                    "usage": "双击 一键加密当前目录.bat / 一键加密当前目录.exe，程序会先列出文件并要求确认。",
                },
                {
                    "script": "lmdx_decrypt_dir.py",
                    "bat": "一键解密当前目录.bat",
                    "exe": "一键解密当前目录.exe",
                    "mode": "decrypt",
                    "run_mode": "current_dir",
                    "title": "LMDX 一键解密当前目录",
                    "usage": "双击 一键解密当前目录.bat / 一键解密当前目录.exe，程序会先列出文件并要求确认。",
                },
            ]
        )
    return specs


def generated_file_names(options, exe_mode=False):
    names = []
    for spec in program_specs(options):
        names.append(spec["exe"] if exe_mode else spec["script"])
        if not exe_mode:
            names.append(spec["bat"])
    return names


def generated_exe_names(options):
    return generated_file_names(options, exe_mode=True)


def build_program_code(password, iterations, options, spec):
    password_b64 = base64.b64encode(password.encode("utf-8")).decode("ascii") if password else ""
    code = PROGRAM_TEMPLATE
    replacements = {
        "__TITLE__": spec["title"],
        "__USAGE__": spec["usage"],
        "__MODE__": spec["mode"],
        "__RUN_MODE__": spec["run_mode"],
        "__BAT_NAME__": spec["bat"],
        "__PASSWORD_MODE__": options["password_mode"],
        "__PASSWORD_B64__": password_b64,
        "__FALLBACK_PASSWORD__": str(bool(options["fallback_password"])),
        "__ITERATIONS__": str(iterations),
        "__CHUNK_SIZE__": str(options["chunk_size"]),
        "__SUPPORT_FOLDERS__": str(bool(options["support_folders"])),
        "__FOLDER_MODE__": options["folder_mode"],
        "__RECURSIVE__": str(bool(options["recursive"])),
        "__SKIP_ENCRYPTED__": str(bool(options["skip_encrypted"])),
        "__CONFLICT_POLICY__": options["conflict_policy"],
        "__OUTPUT_DIR_REPR__": repr(options["result_output_dir"]),
        "__PACKAGE_COMPRESSION__": str(bool(options["package_compression"])),
        "__CURRENT_DIR_RECURSIVE__": str(bool(options["current_dir_recursive"])),
        "__SKIP_HIDDEN_CURRENT__": str(bool(options["skip_hidden_current"])),
        "__DELETE_SOURCE__": str(bool(options["delete_source"])),
        "__WRITE_LOG__": str(bool(options["write_log"])),
        "__OPEN_OUTPUT__": str(bool(options["open_output"])),
        "__SHOW_PROGRESS__": str(bool(options["show_progress"])),
        "__PREVIEW_ALLOW_EDIT__": str(bool(options["preview_allow_edit"])),
        "__PREVIEW_ALLOW_COPY__": str(bool(options["preview_allow_copy"])),
        "__PREVIEW_ALLOW_DELETE__": str(bool(options["preview_allow_delete"])),
        "__PREVIEW_AUTO_CLEANUP__": str(bool(options["preview_auto_cleanup"])),
    }
    for placeholder, value in replacements.items():
        code = code.replace(placeholder, value)
    return code


def generate_programs(password, iterations, output_dir=None, overwrite=False, options=None):
    opts = normalize_options(options)
    iterations = validate_iterations(iterations)
    if opts["password_mode"] == "embedded":
        password = validate_password(password)
    else:
        password = ""
    if output_dir is None:
        output_dir = Path(__file__).resolve().parent
    out = Path(output_dir).expanduser()
    out.mkdir(parents=True, exist_ok=True)

    specs = program_specs(opts)
    paths = []
    for spec in specs:
        paths.append(out / spec["script"])
        paths.append(out / spec["bat"])
    if not overwrite:
        existing = [path.name for path in paths if path.exists()]
        if existing:
            raise FileExistsError("以下文件已存在：{}".format("、".join(existing)))

    for spec in specs:
        script_path = out / spec["script"]
        bat_path = out / spec["bat"]
        code = build_program_code(password, iterations, opts, spec)
        with open(script_path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(code)
        bat = BAT_TEMPLATE.replace("script_name", Path(spec["script"]).stem)
        with open(bat_path, "w", encoding="ascii", newline="\r\n") as fh:
            fh.write(bat)
    return paths


def self_test_generated(output_dir, password):
    output_dir = Path(output_dir)
    if not password:
        return "skipped", "运行时输入密码模式，跳过自动自检。"
    try:
        def load_module(name, path):
            spec = importlib.util.spec_from_file_location(name, str(path))
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module

        encrypt_module = load_module("lmdx_generated_encrypt_test", output_dir / "lmdx_encrypt.py")
        decrypt_module = load_module("lmdx_generated_decrypt_test", output_dir / "lmdx_decrypt.py")
        if getattr(encrypt_module, "_PASSWORD_MODE", "") != "embedded":
            return "skipped", "当前为运行时输入密码模式，跳过自动自检。"

        with tempfile.TemporaryDirectory(prefix="lmdx-selftest-") as temp_name:
            root = Path(temp_name)
            src_root = root / "src"
            out_root = root / "out"
            src_root.mkdir()
            out_root.mkdir()
            sample = src_root / "selftest.txt"
            sample.write_text("LMDX self test 自检", encoding="utf-8")
            encrypted = encrypt_module.encrypt_file(
                sample,
                encrypt_module.get_password(),
                encrypt_module._ITERATIONS,
                dest_dir=out_root,
            )
            sample.unlink()
            decrypted = decrypt_module.decrypt_file(
                encrypted,
                decrypt_module.get_password(),
                dest_dir=out_root,
            )
            if decrypted.name != "selftest.txt" or decrypted.read_text(encoding="utf-8") != "LMDX self test 自检":
                return "failed", "文件自检结果不一致。"

            if getattr(encrypt_module, "_SUPPORT_FOLDERS", False):
                folder = src_root / "selftest_folder"
                (folder / "子目录" / "空目录").mkdir(parents=True)
                (folder / "a.txt").write_text("folder A", encoding="utf-8")
                (folder / "子目录" / "b.txt").write_text("folder B", encoding="utf-8")
                package = encrypt_module.encrypt_folder_package(
                    folder,
                    encrypt_module.get_password(),
                    encrypt_module._ITERATIONS,
                    dest_dir=out_root,
                )
                restored = decrypt_module.decrypt_file(
                    package,
                    decrypt_module.get_password(),
                    dest_dir=out_root,
                )
                if restored.name != "selftest_folder":
                    return "failed", "文件夹自检名称不一致。"
                if (restored / "a.txt").read_text(encoding="utf-8") != "folder A":
                    return "failed", "文件夹自检内容不一致。"
                if not (restored / "子目录" / "空目录").is_dir():
                    return "failed", "文件夹自检未保留空目录。"
        return "ok", "文件和文件夹的自检均已通过。"
    except Exception as exc:
        return "failed", "自动自检失败：{}".format(exc)


def generator_base_dir():
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def resource_path(name):
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS) / name
    return Path(__file__).resolve().parent / name


def find_launcher_template():
    candidates = []
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        candidates.append(Path(sys._MEIPASS) / LAUNCHER_FILE)
    here = Path(__file__).resolve().parent
    candidates.extend([
        here / LAUNCHER_FILE,
        here / "build" / LAUNCHER_FILE,
        here / "模板" / LAUNCHER_FILE,
    ])
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise RuntimeError("找不到 EXE 模板文件 {}，请重新构建生成器。".format(LAUNCHER_FILE))


def build_runtime_source():
    options = normalize_options({"password_mode": "prompt"})
    spec = {
        "title": "LMDX 运行时",
        "usage": "由 EXE 外壳启动，读取运行配置。",
        "mode": "auto",
        "run_mode": "normal",
        "bat": "LMDX程序",
    }
    return build_program_code("", DEFAULT_ITERATIONS, options, spec)


def build_generated_config(password, iterations, options, spec):
    password_b64 = (
        base64.b64encode(password.encode("utf-8")).decode("ascii")
        if options["password_mode"] == "embedded" and password else ""
    )
    return {
        "mode": spec["mode"],
        "run_mode": spec["run_mode"],
        "password_mode": options["password_mode"],
        "password_b64": password_b64,
        "fallback_password": bool(options["fallback_password"]),
        "iterations": int(iterations),
        "chunk_size": int(options["chunk_size"]),
        "support_folders": bool(options["support_folders"]),
        "folder_mode": options["folder_mode"],
        "recursive": bool(options["recursive"]),
        "skip_encrypted": bool(options["skip_encrypted"]),
        "conflict_policy": options["conflict_policy"],
        "output_dir": options["result_output_dir"],
        "package_compression": bool(options["package_compression"]),
        "current_dir_recursive": bool(options["current_dir_recursive"]),
        "skip_hidden_current": bool(options["skip_hidden_current"]),
        "delete_source": bool(options["delete_source"]),
        "write_log": bool(options["write_log"]),
        "open_output": bool(options["open_output"]),
        "show_progress": bool(options["show_progress"]),
        "preview_allow_edit": bool(options["preview_allow_edit"]),
        "preview_allow_copy": bool(options["preview_allow_copy"]),
        "preview_allow_delete": bool(options["preview_allow_delete"]),
        "preview_auto_cleanup": bool(options["preview_auto_cleanup"]),
        "program_label": spec["exe"],
        "title": spec["title"],
        "usage": spec["usage"],
    }


def patch_launcher_template(template_bytes, config):
    payload = json.dumps(config, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(payload) > LAUNCHER_CONFIG_DATA_SIZE:
        raise RuntimeError("运行时配置过长，无法写入 EXE")
    padding = b"\x00" * (LAUNCHER_CONFIG_DATA_SIZE - len(payload))
    block = LAUNCHER_CONFIG_MAGIC + struct.pack("<I", len(payload)) + payload + padding
    if len(block) != LAUNCHER_CONFIG_TOTAL_SIZE:
        raise RuntimeError("内部错误：EXE 配置区长度异常")
    marker_pos = template_bytes.rfind(LAUNCHER_CONFIG_MAGIC)
    if marker_pos != len(template_bytes) - LAUNCHER_CONFIG_TOTAL_SIZE:
        raise RuntimeError("EXE 模板缺少有效的配置区")
    return template_bytes[:marker_pos] + block


def generate_exe_programs(password, iterations, output_dir=None, overwrite=False, options=None):
    opts = normalize_options(options)
    iterations = validate_iterations(iterations)
    if opts["password_mode"] == "embedded":
        password = validate_password(password)
    else:
        password = ""
    out = Path(output_dir).expanduser() if output_dir else generator_base_dir()
    out.mkdir(parents=True, exist_ok=True)
    template = find_launcher_template().read_bytes()
    specs = program_specs(opts)
    paths = [out / spec["exe"] for spec in specs]
    if not overwrite:
        existing = [path.name for path in paths if path.exists()]
        if existing:
            raise FileExistsError("以下 EXE 已存在：{}".format("、".join(existing)))
    for spec in specs:
        config = build_generated_config(password, iterations, opts, spec)
        data = patch_launcher_template(template, config)
        target = out / spec["exe"]
        with open(target, "wb") as fh:
            fh.write(data)
    return paths


def self_test_exe_generated(output_dir, password, options=None):
    opts = normalize_options(options)
    if opts["password_mode"] != "embedded" or not password:
        return "skipped", "运行时输入密码模式，跳过自动自检。"
    out = Path(output_dir)
    encrypt_exe = out / "加密器.exe"
    decrypt_exe = out / "解密器.exe"
    if not encrypt_exe.is_file() or not decrypt_exe.is_file():
        return "failed", "未找到生成的加密器/解密器 EXE。"
    env = os.environ.copy()
    env["LMDX_NO_PAUSE"] = "1"

    def run_exe(exe, args):
        proc = subprocess.run(
            [str(exe)] + [str(item) for item in args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            timeout=240,
        )
        output = (proc.stdout + proc.stderr).decode("utf-8", errors="replace")
        return proc.returncode, output

    try:
        with tempfile.TemporaryDirectory(prefix="lmdx-exe-selftest-") as temp_name:
            root = Path(temp_name)
            sample = root / "selftest.txt"
            sample.write_text("LMDX EXE self test 自检", encoding="utf-8")
            code, output = run_exe(encrypt_exe, [sample])
            encrypted = root / "selftest.lmdx"
            if code != 0 or not encrypted.is_file():
                return "failed", "加密自检失败：{}".format(output.strip()[-300:])
            sample.unlink()
            code, output = run_exe(decrypt_exe, [encrypted])
            restored = root / "selftest.txt"
            if code != 0 or not restored.is_file():
                return "failed", "解密自检失败：{}".format(output.strip()[-300:])
            if restored.read_text(encoding="utf-8") != "LMDX EXE self test 自检":
                return "failed", "文件自检结果不一致。"

            if opts["support_folders"] and opts["folder_mode"] == "package":
                folder = root / "selftest_folder"
                (folder / "子目录" / "空目录").mkdir(parents=True)
                (folder / "a.txt").write_text("folder A", encoding="utf-8")
                (folder / "子目录" / "b.txt").write_text("folder B", encoding="utf-8")
                code, output = run_exe(encrypt_exe, [folder])
                package = root / "selftest_folder.lmdx"
                if code != 0 or not package.is_file():
                    return "failed", "文件夹打包自检失败：{}".format(output.strip()[-300:])
                shutil.rmtree(str(folder))
                code, output = run_exe(decrypt_exe, [package])
                if code != 0 or not folder.is_dir():
                    return "failed", "文件夹还原自检失败：{}".format(output.strip()[-300:])
                if (folder / "a.txt").read_text(encoding="utf-8") != "folder A":
                    return "failed", "文件夹自检内容不一致。"
                if not (folder / "子目录" / "空目录").is_dir():
                    return "failed", "文件夹自检未保留空目录。"

            if opts["inspector_program"]:
                inspector = out / "LMDX检查器.exe"
                if inspector.is_file():
                    code, output = run_exe(inspector, [encrypted])
                    if code != 0:
                        return "failed", "检查器自检失败：{}".format(output.strip()[-300:])
        return "ok", "文件、文件夹和检查器的自检均已通过。"
    except Exception as exc:
        return "failed", "EXE 自动自检失败：{}".format(exc)


def config_path():
    if getattr(sys, "frozen", False):
        return generator_base_dir() / CONFIG_FILE
    return Path(__file__).resolve().parent / CONFIG_FILE


def load_config():
    path = config_path()
    if not path.exists():
        return {}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_config(values):
    try:
        path = config_path()
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(values, fh, ensure_ascii=False, indent=2)
    except OSError:
        pass


def _prompt_password():
    while True:
        password = getpass.getpass("请输入密码: ")
        if not password:
            print("密码不能为空，请重试。")
            continue
        confirm = getpass.getpass("再次输入密码: ")
        if password != confirm:
            print("两次输入的密码不一致，请重试。")
            continue
        return password


def run_cli(args):
    options = dict(DEFAULT_OPTIONS)
    options["password_mode"] = args.password_mode
    options["chunk_size"] = args.chunk_size
    options["folder_mode"] = args.folder_mode
    options["support_folders"] = not args.no_folder_support
    options["recursive"] = not args.no_recursive
    options["conflict_policy"] = args.conflict
    options["auto_program"] = not args.no_auto
    options["inspector_program"] = not getattr(args, "no_inspector", False)
    options["previewer_program"] = not getattr(args, "no_previewer", False)
    options["preview_allow_edit"] = bool(getattr(args, "preview_allow_edit", False))
    options["preview_allow_copy"] = not bool(getattr(args, "preview_deny_copy", False))
    options["preview_allow_delete"] = not bool(getattr(args, "preview_deny_delete", False))
    options["preview_auto_cleanup"] = not bool(getattr(args, "preview_keep_temp", False))
    options["current_dir_programs"] = bool(args.current_dir)
    options["current_dir_recursive"] = bool(args.current_dir_recursive)
    options["delete_source"] = bool(args.delete_source)
    options["write_log"] = bool(args.write_log)
    options["open_output"] = bool(args.open_output)
    options["self_test"] = not args.no_self_test
    options["result_output_dir"] = args.result_dir or ""

    password = args.password
    if options["password_mode"] == "embedded":
        if password is None:
            password = _prompt_password()
        try:
            password = validate_password(password)
        except Exception as exc:
            print("错误：{}".format(exc))
            return 1
    else:
        password = ""

    iterations = args.iterations
    if iterations is None:
        raw = input("迭代次数 [{}]: ".format(DEFAULT_ITERATIONS)).strip()
        iterations = raw if raw else DEFAULT_ITERATIONS
    try:
        iterations = validate_iterations(iterations)
        options = normalize_options(options)
    except Exception as exc:
        print("错误：{}".format(exc))
        return 1

    output_dir = args.output or str(generator_base_dir())
    source_mode = bool(getattr(args, "source_mode", False))
    try:
        if source_mode:
            paths = generate_programs(
                password, iterations, output_dir, overwrite=bool(args.force), options=options
            )
        else:
            paths = generate_exe_programs(
                password, iterations, output_dir, overwrite=bool(args.force), options=options
            )
    except Exception as exc:
        print("错误：{}".format(exc))
        return 1
    print("已生成：")
    for path in paths:
        print("  {}".format(path))
    if options["self_test"] and options["password_mode"] == "embedded":
        if source_mode:
            status, message = self_test_generated(output_dir, password)
        else:
            status, message = self_test_exe_generated(output_dir, password, options=options)
        if status == "ok":
            print("自动自检：通过")
        elif status == "skipped":
            print("自动自检：{}".format(message))
        else:
            print("自动自检：失败 - {}".format(message))
    print("把文件或文件夹拖到对应的 {} 上即可。".format(".bat" if source_mode else ".exe"))
    return 0


def open_folder(path):
    try:
        path = Path(path)
        if os.name == "nt":
            os.startfile(str(path))
        elif sys.platform == "darwin":
            subprocess.Popen(["open", str(path)])
        else:
            subprocess.Popen(["xdg-open", str(path)])
    except Exception:
        pass


def run_gui():
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
    import tkinter.font as tkfont

    BG = "#070b14"
    PANEL = "#0d1626"
    CARD = "#101a2c"
    ENTRY_BG = "#0a1220"
    BORDER = "#223149"
    FG = "#e6eefb"
    MUTED = "#8da0bb"
    ACCENT = "#34d399"
    ACCENT_BRIGHT = "#5eead4"
    CYAN = "#22d3ee"
    WARN = "#fbbf24"
    DANGER = "#f87171"
    F_UI = "Microsoft YaHei UI"
    F_MONO = "Consolas"

    root = tk.Tk()
    root.title("LMDX FORGE · 独立 EXE 加密器生成器")
    root.configure(bg=BG)
    try:
        icon_path = resource_path("lmdx.ico")
        if icon_path.is_file():
            root.iconbitmap(default=str(icon_path))
    except Exception:
        pass
    root.geometry("1080x860")
    root.minsize(960, 740)
    try:
        root.tk.call("tk", "scaling", root.winfo_fpixels("1i") / 72.0)
    except Exception:
        pass

    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except Exception:
        pass
    style.configure(".", background=BG, foreground=FG, font=(F_UI, 10))
    style.configure("TFrame", background=BG)
    style.configure("Card.TFrame", background=CARD)
    style.configure("TLabel", background=BG, foreground=FG, font=(F_UI, 10))
    style.configure("Muted.TLabel", background=BG, foreground=MUTED, font=(F_UI, 9))
    style.configure("Card.TLabel", background=CARD, foreground=FG, font=(F_UI, 10))
    style.configure("CardMuted.TLabel", background=CARD, foreground=MUTED, font=(F_UI, 9))
    style.configure("TButton", background="#18263d", foreground=FG, bordercolor=BORDER,
                    lightcolor="#18263d", darkcolor="#18263d", focuscolor=BORDER,
                    padding=(12, 7), font=(F_UI, 10))
    style.map("TButton", background=[("active", "#223450"), ("disabled", "#0f172a")],
              foreground=[("disabled", "#4b5b73")])
    style.configure("Accent.TButton", background=ACCENT, foreground="#03130b",
                    bordercolor=ACCENT, lightcolor=ACCENT, darkcolor=ACCENT,
                    focuscolor=ACCENT, padding=(18, 10), font=(F_UI, 11, "bold"))
    style.map("Accent.TButton", background=[("active", "#6ee7b7"), ("disabled", "#183629")],
              foreground=[("disabled", "#5c7a6d")])
    style.configure("TEntry", fieldbackground=ENTRY_BG, foreground=FG, insertcolor=FG,
                    bordercolor=BORDER, lightcolor=BORDER, darkcolor=BORDER, padding=(8, 6))
    style.map("TEntry", fieldbackground=[("disabled", "#080f1a")],
              foreground=[("disabled", "#4b5b73")])
    style.configure("TCombobox", fieldbackground=ENTRY_BG, background="#16243a",
                    foreground=FG, arrowcolor=ACCENT, bordercolor=BORDER,
                    lightcolor=BORDER, darkcolor=BORDER, padding=(6, 4))
    style.map("TCombobox", fieldbackground=[("readonly", ENTRY_BG), ("disabled", "#080f1a")],
              foreground=[("readonly", FG), ("disabled", "#4b5b73")],
              background=[("readonly", "#16243a")])
    for widget_style, bg_color in (("TCheckbutton", BG), ("Card.TCheckbutton", CARD)):
        style.configure(widget_style, background=bg_color, foreground=FG, font=(F_UI, 10),
                        focuscolor=bg_color, padding=0)
        style.map(widget_style, background=[("active", bg_color)],
                  foreground=[("disabled", "#4b5b73")],
                  indicatorcolor=[("selected", ACCENT), ("!selected", ENTRY_BG)])
    style.configure("Danger.TCheckbutton", background=CARD, foreground="#fecaca",
                    font=(F_UI, 10), focuscolor=CARD, padding=0)
    style.map("Danger.TCheckbutton", background=[("active", CARD)],
              foreground=[("disabled", "#5a3b3b")],
              indicatorcolor=[("selected", DANGER), ("!selected", ENTRY_BG)])
    for widget_style in ("TRadiobutton", "Card.TRadiobutton"):
        style.configure(widget_style,
                        background=CARD if widget_style.startswith("Card") else BG,
                        foreground=FG, font=(F_UI, 10),
                        focuscolor=CARD if widget_style.startswith("Card") else BG, padding=0)
        style.map(widget_style,
                  background=[("active", CARD if widget_style.startswith("Card") else BG)],
                  foreground=[("disabled", "#4b5b73")],
                  indicatorcolor=[("selected", ACCENT), ("!selected", ENTRY_BG)])
    style.configure("TNotebook", background=BG, borderwidth=0, tabmargins=(0, 0, 0, 0))
    style.configure("TNotebook.Tab", background="#0d1626", foreground=MUTED,
                    padding=(18, 11), font=(F_UI, 10, "bold"), borderwidth=0)
    style.map("TNotebook.Tab",
              background=[("selected", CARD), ("active", "#16243a")],
              foreground=[("selected", ACCENT), ("active", FG)],
              expand=[("selected", (0, 0, 0, 2))])
    style.configure("Vertical.TScrollbar", background="#1b2a42", troughcolor=BG,
                    bordercolor=BG, arrowcolor=MUTED, gripcount=0)
    style.map("Vertical.TScrollbar", background=[("active", "#2a3d5c")])
    root.option_add("*TCombobox*Listbox.background", CARD)
    root.option_add("*TCombobox*Listbox.foreground", FG)
    root.option_add("*TCombobox*Listbox.selectBackground", ACCENT)
    root.option_add("*TCombobox*Listbox.selectForeground", "#04130a")
    root.option_add("*TCombobox*Listbox.font", (F_UI, 10))

    # ---------- 变量 ----------
    password_var = tk.StringVar()
    confirm_var = tk.StringVar()
    show_var = tk.BooleanVar(value=False)
    password_mode_var = tk.StringVar(value="embedded")
    iterations_var = tk.StringVar(value=str(DEFAULT_ITERATIONS))
    chunk_size_var = tk.StringVar(value=str(DEFAULT_CHUNK_SIZE))
    generator_output_var = tk.StringVar(value=str(generator_base_dir()))
    result_mode_var = tk.StringVar(value="alongside")
    result_output_var = tk.StringVar()
    self_test_var = tk.BooleanVar(value=True)
    show_progress_var = tk.BooleanVar(value=True)
    write_log_var = tk.BooleanVar(value=False)
    open_output_var = tk.BooleanVar(value=False)

    support_folders_var = tk.BooleanVar(value=True)
    folder_mode_var = tk.StringVar(value="package")
    recursive_var = tk.BooleanVar(value=True)
    skip_encrypted_var = tk.BooleanVar(value=True)
    conflict_var = tk.StringVar(value="rename")
    package_compression_var = tk.BooleanVar(value=True)
    fallback_password_var = tk.BooleanVar(value=True)

    auto_program_var = tk.BooleanVar(value=True)
    inspector_program_var = tk.BooleanVar(value=True)
    previewer_program_var = tk.BooleanVar(value=True)
    preview_allow_edit_var = tk.BooleanVar(value=False)
    preview_allow_copy_var = tk.BooleanVar(value=True)
    preview_allow_delete_var = tk.BooleanVar(value=True)
    preview_auto_cleanup_var = tk.BooleanVar(value=True)
    current_dir_programs_var = tk.BooleanVar(value=False)
    current_dir_recursive_var = tk.BooleanVar(value=False)
    skip_hidden_current_var = tk.BooleanVar(value=True)
    delete_source_var = tk.BooleanVar(value=False)

    status_var = tk.StringVar(value="就绪 · 所有生成物均为独立单文件 EXE")

    # ---------- 顶部标题 ----------
    header = tk.Frame(root, bg=BG)
    header.grid(row=0, column=0, sticky="ew", padx=24, pady=(18, 10))
    header.columnconfigure(1, weight=1)
    brand = tk.Frame(header, bg=BG)
    brand.grid(row=0, column=0, sticky="w")
    tk.Label(brand, text="LMDX", bg=BG, fg=ACCENT, font=(F_MONO, 26, "bold")).pack(side="left")
    tk.Label(brand, text="FORGE", bg=BG, fg=ACCENT_BRIGHT, font=(F_MONO, 26, "bold")).pack(side="left")
    tk.Label(header, text="独立 EXE 加密器生成器", bg=BG, fg=FG,
             font=(F_UI, 15, "bold")).grid(row=0, column=1, sticky="w", padx=(16, 0))
    tk.Label(header, text="AES-256-GCM  ·  PBKDF2-SHA256  ·  LMDX v2  ·  ZERO PYTHON RUNTIME",
             bg=BG, fg=MUTED, font=(F_MONO, 9)).grid(row=1, column=0, columnspan=2,
                                                     sticky="w", pady=(6, 0))
    badge = tk.Label(header, text=" STANDALONE EXE ", bg="#052e1c", fg=ACCENT,
                     font=(F_MONO, 9, "bold"), padx=10, pady=4)
    badge.grid(row=0, column=2, sticky="e")

    # ---------- 滚动页与卡片工具 ----------
    def make_scroll(parent):
        parent.grid_rowconfigure(0, weight=1)
        parent.grid_columnconfigure(0, weight=1)
        canvas = tk.Canvas(parent, bg=BG, highlightthickness=0, bd=0)
        canvas.grid(row=0, column=0, sticky="nsew")
        bar = ttk.Scrollbar(parent, orient="vertical", command=canvas.yview)
        bar.grid(row=0, column=1, sticky="ns")
        canvas.configure(yscrollcommand=bar.set)
        inner = tk.Frame(canvas, bg=BG)
        window = canvas.create_window((0, 0), window=inner, anchor="nw")
        inner.bind("<Configure>", lambda event: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>", lambda event: canvas.itemconfigure(window, width=event.width))

        def on_wheel(event):
            if canvas.winfo_ismapped():
                canvas.yview_scroll(-int(event.delta / 120), "units")
        root.bind_all("<MouseWheel>", on_wheel, add="+")
        return inner

    def make_card(parent, title=None, accent=ACCENT, danger=False):
        outer = tk.Frame(parent, bg=CARD,
                         highlightbackground=("#7f1d1d" if danger else BORDER),
                         highlightthickness=1)
        outer.pack(fill="x", padx=16, pady=(12, 0))
        inner = tk.Frame(outer, bg=CARD)
        inner.pack(fill="x", padx=18, pady=14)
        if title:
            tk.Label(inner, text=title, bg=CARD,
                     fg=(DANGER if danger else accent),
                     font=(F_UI, 10, "bold"), anchor="w").pack(fill="x")
        return inner

    def add_desc(parent, text, color=MUTED, padx=26):
        tk.Label(parent, text=text, bg=CARD, fg=color, font=(F_UI, 9),
                 justify="left", anchor="w", wraplength=860).pack(
            fill="x", padx=padx, pady=(2, 4))

    def add_check(parent, variable, title, desc, danger=False, command=None):
        style_name = "Danger.TCheckbutton" if danger else "Card.TCheckbutton"
        widget = ttk.Checkbutton(parent, text=title, variable=variable, style=style_name)
        if command is not None:
            widget.configure(command=command)
        widget.pack(anchor="w", pady=(10, 0))
        add_desc(parent, desc)
        return widget

    def add_radio(parent, variable, value, title, desc, command=None):
        widget = ttk.Radiobutton(parent, text=title, variable=variable, value=value,
                                 style="Card.TRadiobutton")
        if command is not None:
            widget.configure(command=command)
        widget.pack(anchor="w", pady=(8, 0))
        add_desc(parent, desc)
        return widget

    def add_line(parent, label_text, desc=""):
        tk.Label(parent, text=label_text, bg=CARD, fg=FG, font=(F_UI, 10),
                 anchor="w").pack(fill="x", pady=(10, 3))
        if desc:
            add_desc(parent, desc, padx=0)

    def add_entry(parent, label_text, variable, browse_cmd=None, desc=""):
        add_line(parent, label_text)
        row = tk.Frame(parent, bg=CARD)
        row.pack(fill="x")
        entry = ttk.Entry(row, textvariable=variable)
        entry.pack(side="left", fill="x", expand=True)
        if browse_cmd is not None:
            button = ttk.Button(row, text="浏览…", command=browse_cmd)
            button.pack(side="left", padx=(8, 0))
            entry.browse_button = button
        else:
            entry.browse_button = None
        if desc:
            add_desc(parent, desc)
        return entry

    def add_combo(parent, label_text, variable, values, desc, readonly=False, width=20):
        add_line(parent, label_text, desc)
        widget = ttk.Combobox(parent, textvariable=variable, values=values,
                              width=width, state=("readonly" if readonly else "normal"))
        widget.pack(anchor="w", pady=(2, 0))
        return widget

    # ---------- 主区域 ----------
    notebook = ttk.Notebook(root)
    notebook.grid(row=1, column=0, sticky="nsew", padx=18, pady=0)
    root.rowconfigure(1, weight=1)
    root.columnconfigure(0, weight=1)

    tab_basic = ttk.Frame(notebook)
    tab_folder = ttk.Frame(notebook)
    tab_extra = ttk.Frame(notebook)
    tab_danger = ttk.Frame(notebook)
    notebook.add(tab_basic, text="01 · 密码与安全")
    notebook.add(tab_folder, text="02 · 文件夹与输出")
    notebook.add(tab_extra, text="03 · 额外程序")
    notebook.add(tab_danger, text="04 · 危险操作")

    # ===== 密码与安全 =====
    basic = make_scroll(tab_basic)
    card = make_card(basic, "密码策略")
    password_widgets = []
    rb_embedded = add_radio(
        card, password_mode_var, "embedded", "内嵌密码（拖拽即用）",
        "把密码编译进每个生成的 EXE。双击/拖拽立刻可用，最省事；但任何拿到 EXE 的人都能尝试逆向提取密码，"
        "只适合自己保管，不要分享带有内嵌密码的程序。",
        command=lambda: update_password_state(),
    )
    rb_prompt = add_radio(
        card, password_mode_var, "prompt", "运行时输入密码（更安全）",
        "生成的 EXE 不保存密码，每次运行前在控制台输入。适合把程序放到不可信设备或分享给别人；"
        "安全性取决于你自己记住的强密码。",
        command=lambda: update_password_state(),
    )
    password_widgets.extend([rb_embedded, rb_prompt])
    password_entry = add_entry(
        card, "密码", password_var,
        desc="建议至少 16 位，混合大小写、数字和符号；密码不会写入生成器配置文件，但内嵌模式会写入生成的 EXE。",
    )
    confirm_entry = add_entry(
        card, "确认密码", confirm_var,
        desc="必须与上面一致，避免生成后无法解密。",
    )
    show_check = ttk.Checkbutton(card, text="显示密码", variable=show_var,
                                 style="Card.TCheckbutton", command=lambda: toggle_show_password())
    show_check.pack(anchor="w", pady=(10, 0))
    add_desc(card, "仅影响当前界面显示，不会改变实际密码内容。")

    card = make_card(basic, "密钥派生与分块")
    iterations_combo = add_combo(
        card, "迭代次数（PBKDF2-HMAC-SHA256）", iterations_var,
        ("100000", "310000", "600000", "1000000", "2000000"),
        "每增加一次迭代，破解密码的暴力尝试成本就线性增加，同时每次打开文件也会更慢。"
        "默认 310000 适合日常；600000 更抗暴力破解；不建议盲目拉到几百万，否则大文件/一键批处理会明显变慢。"
        "取值范围 {} - {}，会写入每个 .lmdx 文件头，解密时自动读取。".format(MIN_ITERATIONS, MAX_ITERATIONS),
        width=18,
    )
    chunk_combo = add_combo(
        card, "分块大小（字节）", chunk_size_var,
        ("65536", "262144", "1048576", "4194304", "16777216"),
        "把大文件切成多块分别做 AES-GCM 认证。块越小，进度越细、内存占用越低，但认证标签和开销略多；"
        "块越大，处理越快、内存占用越高。1 MiB 是默认均衡值，最大 16 MiB。分块大小会写入文件头，解密端自动适配。",
        width=18,
    )
    add_desc(card, "提示：迭代次数和分块大小每个加密文件都会记录在文件头，解密器不需要重新设置。")

    card = make_card(basic, "生成后行为")
    self_test_check = add_check(
        card, self_test_var, "生成后自动自检",
        "生成完成后，用生成的 EXE 在临时目录里自动完成一次加密→解密→文件夹还原→检查器验证。"
        "能第一时间发现打包或配置问题；运行时输入密码模式无法自动自检，会自动跳过。",
    )
    add_check(card, show_progress_var, "生成程序显示处理进度",
              "在拖拽/一键处理时显示百分比进度。关闭后输出更干净，适合批处理日志。")
    add_check(card, write_log_var, "写处理日志",
              "在结果输出目录或程序所在目录追加 lmdx_log.txt；有失败时额外写 lmdx_failures.txt。"
              "适合批量处理后的审计和排错。")
    add_check(card, open_output_var, "完成后打开输出文件夹",
              "加密/解密成功后自动用资源管理器打开输出目录。批量处理时频繁弹窗，默认关闭。")

    # ===== 文件夹与输出 =====
    folder = make_scroll(tab_folder)
    card = make_card(folder, "文件夹处理")
    add_check(
        card, support_folders_var, "支持拖拽文件夹",
        "启用后可以把整个文件夹拖到加密/解密 EXE 上。关闭后只处理单个文件，更适合极简使用。",
        command=lambda: toggle_folder_options(),
    )
    folder_combo = add_combo(
        card, "文件夹处理方式", folder_mode_var,
        ("package", "per_file"),
        "package = 把整个文件夹压成一个 .lmdx 包（保留目录结构和空目录），解密时自动还原为文件夹；"
        "per_file = 把文件夹里的每个文件分别加密成 .lmdx，适合后续单独传输/管理。",
        readonly=True, width=20,
    )
    recursive_check = add_check(
        card, recursive_var, "逐文件模式递归子文件夹",
        "仅在 per_file 模式生效：进入子文件夹逐层处理。关闭后只处理文件夹第一层。",
    )
    skip_encrypted_check = add_check(
        card, skip_encrypted_var, "加密时跳过已有的 .lmdx 文件",
        "避免把已经加密的文件再次加密成 .lmdx.lmdx（名称会按规则变为 .lmdx 且覆盖风险上升）。"
        "如果你确实要嵌套加密，可关闭此项。",
    )
    package_compression_check = add_check(
        card, package_compression_var, "文件夹打包时压缩内容（ZIP_DEFLATED）",
        "先压缩文件夹再整体加密，通常能减小体积；对图片、视频、压缩包等已压缩数据提升有限，"
        "并会消耗额外 CPU。关闭后按原始字节打包（ZIP_STORED）。",
    )
    conflict_combo = add_combo(
        card, "同名目标处理策略", conflict_var,
        ("rename", "overwrite", "skip"),
        "rename = 自动追加 (2)、(3) 等避免覆盖；overwrite = 直接覆盖已有目标（危险，可能丢失旧结果）；"
        "skip = 跳过已存在的目标并继续处理其余文件。",
        readonly=True, width=20,
    )
    add_check(
        card, fallback_password_var, "内嵌密码解密失败时提示输入备用密码",
        "内嵌密码不对时，允许临时输入该文件的正确密码重试；可连续重输，也可在预览器中使用。"
        "适合同时管理多套密码的人；不需要时关闭可减少误操作。",
    )

    card = make_card(folder, "结果输出位置")
    add_radio(
        card, result_mode_var, "alongside", "输出到源文件旁边",
        "加密/解密结果保存在被处理文件或文件夹的同一目录。最直观，适合临时使用。",
        command=lambda: toggle_result_output_state(),
    )
    add_radio(
        card, result_mode_var, "custom", "输出到指定文件夹",
        "所有结果统一放到一个绝对路径。适合集中管理、备份到另一块磁盘；如果目标目录在源文件夹内部，"
        "程序会避开源目录以免递归处理。",
        command=lambda: toggle_result_output_state(),
    )
    result_output_entry = add_entry(
        card, "指定输出文件夹", result_output_var,
        browse_cmd=lambda: choose_result_output(),
        desc="填写或选择绝对路径；建议不要和正在处理的源目录混在一起。",
    )
    result_browse_button = None

    # ===== 额外程序 =====
    extra = make_scroll(tab_extra)
    card = make_card(extra, "额外程序（全部为单文件 EXE）")
    add_check(
        card, auto_program_var, "生成 自动处理.exe",
        "拖入文件或文件夹后自动判断：.lmdx 走解密，其他文件走加密；文件夹全加密或全未加密时自动选择。"
        "混合文件夹无法判断，程序会拒绝并提示，避免误操作。",
    )
    add_check(
        card, inspector_program_var, "生成 LMDX检查器.exe（新功能）",
        "独立的体检工具：读取 .lmdx 文件头，检查结构完整性、原始名称、大小、迭代次数和分块数；"
        "再用当前密码验证首个数据块。可以快速发现文件损坏、传输截断或密码不匹配，不会修改文件。",
    )
    add_check(
        card, previewer_program_var, "生成 LMDX预览器.exe（临时查看器）",
        "双击后选择 .lmdx（也可以拖入），程序会临时解密到 %LOCALAPPDATA%\\LMDX\\Preview 的隔离目录，"
        "用系统默认程序打开；支持内嵌/运行时密码。退出时按下面权限策略清理，不会覆盖原始 .lmdx。",
        command=lambda: toggle_previewer_options(),
    )
    preview_allow_edit_check = add_check(
        card, preview_allow_edit_var, "预览器允许编辑临时副本",
        "默认关闭：只读预览，避免查看器误改临时明文。开启后只修改隔离临时文件；如需写回 .lmdx 仍需重新加密。",
    )
    preview_allow_copy_check = add_check(
        card, preview_allow_copy_var, "预览器允许复制临时明文",
        "开启后用户可以把临时文件复制到桌面或其他目录；关闭时仅在隔离临时目录中查看。",
    )
    preview_allow_delete_check = add_check(
        card, preview_allow_delete_var, "预览器允许删除临时文件",
        "开启后用户可以手动删除临时明文；关闭后临时文件由退出清理流程统一处理。",
    )
    preview_auto_cleanup_check = add_check(
        card, preview_auto_cleanup_var, "预览器退出时自动清理临时目录",
        "建议开启：关闭查看器并按 Enter 后删除隔离临时目录；关闭会保留临时明文，存在泄露风险。",
    )
    tk.Label(
        card,
        text=(
            ">>> 生成物说明\n"
            "· 每个程序都是独立单文件 EXE，目标设备不需要 Python，也不需要安装加密库。\n"
            "· 首次运行会把运行时解压到 %LOCALAPPDATA%\\LMDX\\runtime，之后复用；不会污染当前目录。\n"
            "· 生成器本身也是独立 EXE；双击 生成器.exe 即可配置并生成整套程序。\n"
            "· 自动处理.exe 与 LMDX检查器.exe 属于“额外程序”，不勾选就不生成。"
        ),
        bg=CARD, fg=MUTED, font=(F_UI, 9), justify="left", anchor="w", wraplength=860,
    ).pack(fill="x", pady=(12, 0))

    # ===== 危险操作 =====
    danger = make_scroll(tab_danger)
    banner = tk.Frame(danger, bg="#2a0b0b", highlightbackground="#7f1d1d", highlightthickness=1)
    banner.pack(fill="x", padx=16, pady=(12, 0))
    tk.Label(
        banner,
        text="⚠ 危险操作区：这里的程序会在“程序自己所在目录”批量处理文件，误操作可能影响整个目录。",
        bg="#2a0b0b", fg="#fecaca", font=(F_UI, 10, "bold"), justify="left",
        anchor="w", wraplength=880,
    ).pack(fill="x", padx=16, pady=12)
    card = make_card(danger, "一键当前目录程序", accent=DANGER, danger=True)
    add_check(
        card, current_dir_programs_var, "生成 一键加密当前目录.exe / 一键解密当前目录.exe",
        "双击后处理的是这两个 EXE 所在的整个文件夹，不是拖拽目标。运行前会列出文件并要求输入 YES；"
        "会跳过自身、生成器和其他 LMDX 程序文件；默认不删除任何源文件，也不会处理磁盘根目录或系统目录。",
        danger=True, command=lambda: toggle_current_dir_options(),
    )
    current_dir_recursive_check = add_check(
        card, current_dir_recursive_var, "一键模式递归子文件夹",
        "开启后一路进入子目录。文件多时影响范围很大；建议先在测试目录验证，默认关闭。",
        danger=True,
    )
    skip_hidden_current_check = add_check(
        card, skip_hidden_current_var, "一键模式跳过隐藏/系统文件",
        "跳过以 . 开头的文件、隐藏文件和系统文件，降低误伤概率；不建议关闭。",
        danger=True,
    )
    delete_source_check = add_check(
        card, delete_source_var, "一键加密成功后删除源文件（危险）",
        "加密成功并生成 .lmdx 后删除源文件，删除前会要求再次输入 DELETE。只作用于一键加密程序；"
        "强烈建议先保留一份备份，并确认能正常解密后再启用。",
        danger=True,
    )
    tk.Label(
        card,
        text=(
            ">>> 安全护栏\n"
            "1. 一键程序只处理 EXE 所在目录，且会跳过自身与程序文件。\n"
            "2. 不能处理磁盘根目录、Windows/Program Files 等系统目录。\n"
            "3. 加密默认保留源文件；删除源文件必须同时勾选本项并在运行时再次输入 DELETE。\n"
            "4. 一键模式始终逐文件处理，不受“文件夹处理方式”影响。\n"
            "5. 生成前请用“自动自检”确认加密→解密链路正常。"
        ),
        bg=CARD, fg=MUTED, font=(F_UI, 9), justify="left", anchor="w", wraplength=860,
    ).pack(fill="x", pady=(12, 0))

    # ---------- 底部输出与操作 ----------
    bottom = tk.Frame(root, bg=PANEL, highlightbackground=BORDER, highlightthickness=1)
    bottom.grid(row=2, column=0, sticky="ew", padx=18, pady=(10, 16))
    bottom_inner = tk.Frame(bottom, bg=PANEL)
    bottom_inner.pack(fill="x", padx=18, pady=14)
    row = tk.Frame(bottom_inner, bg=PANEL)
    row.pack(fill="x")
    tk.Label(row, text="生成 EXE 保存到", bg=PANEL, fg=MUTED, font=(F_UI, 9)).pack(side="left")
    generator_output_entry = ttk.Entry(row, textvariable=generator_output_var)
    generator_output_entry.pack(side="left", fill="x", expand=True, padx=(10, 8))

    def choose_generator_output():
        selected = filedialog.askdirectory(
            title="选择生成 EXE 的保存目录",
            initialdir=generator_output_var.get() or str(generator_base_dir()),
        )
        if selected:
            generator_output_var.set(selected)

    ttk.Button(row, text="浏览…", command=choose_generator_output).pack(side="left")
    tk.Label(bottom_inner, text="生成的每个程序都是单文件 EXE；覆盖已有文件前会再次确认。",
             bg=PANEL, fg=MUTED, font=(F_UI, 9)).pack(fill="x", pady=(4, 0))

    action_row = tk.Frame(bottom_inner, bg=PANEL)
    action_row.pack(fill="x", pady=(12, 0))
    generate_button = ttk.Button(action_row, text="▶  生成独立 EXE", style="Accent.TButton")
    generate_button.pack(side="left")
    open_generated_button = ttk.Button(
        action_row, text="打开输出文件夹",
        command=lambda: open_folder(generator_output_var.get()),
    )
    open_generated_button.pack(side="left", padx=(10, 0))
    tk.Label(action_row, textvariable=status_var, bg=PANEL, fg=ACCENT,
             font=(F_UI, 9), justify="left", anchor="w").pack(
        side="left", fill="x", expand=True, padx=(14, 0))

    # ---------- 状态切换 ----------
    def toggle_show_password():
        char = "" if show_var.get() else "*"
        password_entry.configure(show=char)
        confirm_entry.configure(show=char)

    def update_password_state():
        state = "normal" if password_mode_var.get() == "embedded" else "disabled"
        for widget in (password_entry, confirm_entry, show_check, self_test_check):
            widget.configure(state=state)
        if state == "disabled":
            self_test_var.set(False)

    def toggle_result_output_state():
        state = "normal" if result_mode_var.get() == "custom" else "disabled"
        result_output_entry.configure(state=state)
        if result_browse_button is not None:
            result_browse_button.configure(state=state)

    def toggle_folder_options():
        enabled = bool(support_folders_var.get())
        folder_combo.configure(state=("readonly" if enabled else "disabled"))
        for widget in (recursive_check, skip_encrypted_check, package_compression_check):
            widget.configure(state=("normal" if enabled else "disabled"))

    def toggle_current_dir_options():
        enabled = bool(current_dir_programs_var.get())
        for widget in (current_dir_recursive_check, skip_hidden_current_check, delete_source_check):
            widget.configure(state=("normal" if enabled else "disabled"))

    def toggle_previewer_options():
        enabled = bool(previewer_program_var.get())
        for widget in (
            preview_allow_edit_check,
            preview_allow_copy_check,
            preview_allow_delete_check,
            preview_auto_cleanup_check,
        ):
            widget.configure(state=("normal" if enabled else "disabled"))

    def choose_result_output():
        selected = filedialog.askdirectory(
            title="选择加密结果输出文件夹",
            initialdir=result_output_var.get() or generator_output_var.get(),
        )
        if selected:
            result_output_var.set(selected)

    result_browse_button = getattr(result_output_entry, "browse_button", None)

    # ---------- 配置读写 ----------
    def load_gui_config():
        data = load_config()
        if not data:
            return
        if data.get("password_mode") in ("embedded", "prompt"):
            password_mode_var.set(data["password_mode"])
        if data.get("iterations") is not None:
            iterations_var.set(str(data.get("iterations")))
        if data.get("chunk_size") is not None:
            chunk_size_var.set(str(data.get("chunk_size")))
        if data.get("generator_output") and Path(data.get("generator_output")).is_dir():
            generator_output_var.set(str(data.get("generator_output")))
        if data.get("result_mode") in ("alongside", "custom"):
            result_mode_var.set(data["result_mode"])
        if data.get("result_output_dir"):
            result_output_var.set(str(data.get("result_output_dir")))
        if data.get("folder_mode") in ("package", "per_file"):
            folder_mode_var.set(data["folder_mode"])
        if data.get("conflict_policy") in ("rename", "overwrite", "skip"):
            conflict_var.set(data["conflict_policy"])
        mapping = {
            "self_test": self_test_var,
            "show_progress": show_progress_var,
            "write_log": write_log_var,
            "open_output": open_output_var,
            "support_folders": support_folders_var,
            "recursive": recursive_var,
            "skip_encrypted": skip_encrypted_var,
            "package_compression": package_compression_var,
            "fallback_password": fallback_password_var,
            "auto_program": auto_program_var,
            "inspector_program": inspector_program_var,
            "previewer_program": previewer_program_var,
            "preview_allow_edit": preview_allow_edit_var,
            "preview_allow_copy": preview_allow_copy_var,
            "preview_allow_delete": preview_allow_delete_var,
            "preview_auto_cleanup": preview_auto_cleanup_var,
            "current_dir_programs": current_dir_programs_var,
            "current_dir_recursive": current_dir_recursive_var,
            "skip_hidden_current": skip_hidden_current_var,
            "delete_source": delete_source_var,
        }
        for key, variable in mapping.items():
            if key in data:
                variable.set(bool(data[key]))

    def save_gui_config():
        save_config(
            {
                "password_mode": password_mode_var.get(),
                "iterations": iterations_var.get(),
                "chunk_size": chunk_size_var.get(),
                "generator_output": generator_output_var.get(),
                "result_mode": result_mode_var.get(),
                "result_output_dir": result_output_var.get(),
                "folder_mode": folder_mode_var.get(),
                "conflict_policy": conflict_var.get(),
                "self_test": self_test_var.get(),
                "show_progress": show_progress_var.get(),
                "write_log": write_log_var.get(),
                "open_output": open_output_var.get(),
                "support_folders": support_folders_var.get(),
                "recursive": recursive_var.get(),
                "skip_encrypted": skip_encrypted_var.get(),
                "package_compression": package_compression_var.get(),
                "fallback_password": fallback_password_var.get(),
                "auto_program": auto_program_var.get(),
                "inspector_program": inspector_program_var.get(),
                "previewer_program": previewer_program_var.get(),
                "preview_allow_edit": preview_allow_edit_var.get(),
                "preview_allow_copy": preview_allow_copy_var.get(),
                "preview_allow_delete": preview_allow_delete_var.get(),
                "preview_auto_cleanup": preview_auto_cleanup_var.get(),
                "current_dir_programs": current_dir_programs_var.get(),
                "current_dir_recursive": current_dir_recursive_var.get(),
                "skip_hidden_current": skip_hidden_current_var.get(),
                "delete_source": delete_source_var.get(),
            }
        )

    def on_generate():
        password_mode = password_mode_var.get()
        password = password_var.get()
        if password_mode == "embedded":
            if not password:
                messagebox.showerror("错误", "请输入密码")
                return
            if password != confirm_var.get():
                messagebox.showerror("错误", "两次输入的密码不一致")
                return
        if result_mode_var.get() == "custom" and not result_output_var.get().strip():
            messagebox.showerror("错误", "请选择加密结果输出文件夹")
            return
        try:
            iterations = validate_iterations(iterations_var.get())
            options = normalize_options(
                {
                    "password_mode": password_mode,
                    "chunk_size": chunk_size_var.get(),
                    "support_folders": support_folders_var.get(),
                    "folder_mode": folder_mode_var.get(),
                    "recursive": recursive_var.get(),
                    "skip_encrypted": skip_encrypted_var.get(),
                    "conflict_policy": conflict_var.get(),
                    "package_compression": package_compression_var.get(),
                    "auto_program": auto_program_var.get(),
                    "inspector_program": inspector_program_var.get(),
                    "previewer_program": previewer_program_var.get(),
                    "preview_allow_edit": preview_allow_edit_var.get(),
                    "preview_allow_copy": preview_allow_copy_var.get(),
                    "preview_allow_delete": preview_allow_delete_var.get(),
                    "preview_auto_cleanup": preview_auto_cleanup_var.get(),
                    "current_dir_programs": current_dir_programs_var.get(),
                    "current_dir_recursive": current_dir_recursive_var.get(),
                    "skip_hidden_current": skip_hidden_current_var.get(),
                    "delete_source": delete_source_var.get(),
                    "fallback_password": fallback_password_var.get(),
                    "show_progress": show_progress_var.get(),
                    "write_log": write_log_var.get(),
                    "open_output": open_output_var.get(),
                    "self_test": self_test_var.get(),
                    "result_output_dir": result_output_var.get() if result_mode_var.get() == "custom" else "",
                }
            )
        except Exception as exc:
            messagebox.showerror("错误", str(exc))
            return

        out_dir = Path(generator_output_var.get().strip() or str(generator_base_dir()))
        existing = [name for name in generated_exe_names(options) if (out_dir / name).exists()]
        overwrite = False
        if existing:
            if not messagebox.askyesno(
                "覆盖确认",
                "输出文件夹中已存在以下程序，是否覆盖？\n\n" + "\n".join(existing),
            ):
                return
            overwrite = True
        try:
            status_var.set("正在生成 EXE ...")
            root.update_idletasks()
            paths = generate_exe_programs(
                password, iterations, out_dir, overwrite=overwrite, options=options
            )
        except Exception as exc:
            status_var.set("生成失败")
            messagebox.showerror("生成失败", str(exc))
            return
        save_gui_config()
        status_var.set("生成成功：" + str(out_dir))
        root.update_idletasks()
        self_test_message = ""
        if options["self_test"] and password_mode == "embedded":
            status_var.set("正在自检生成的 EXE ...")
            root.update_idletasks()
            status, message = self_test_exe_generated(out_dir, password, options=options)
            if status == "ok":
                self_test_message = "\n\n自动自检：通过"
            elif status == "skipped":
                self_test_message = "\n\n自动自检：{}".format(message)
            else:
                self_test_message = "\n\n自动自检失败：{}".format(message)
            status_var.set("就绪 · " + ("自检通过" if status == "ok" else "请查看自检提示"))
        else:
            status_var.set("就绪 · 生成成功（未执行自检）")
        messagebox.showinfo(
            "生成成功",
            "已生成独立 EXE：\n{}{}\n\n把文件或文件夹拖到 加密器.exe / 解密器.exe 上即可；"
            "目标设备不需要 Python。".format("\n".join(str(path) for path in paths), self_test_message),
        )

    generate_button.configure(command=on_generate)

    load_gui_config()
    update_password_state()
    toggle_result_output_state()
    toggle_folder_options()
    toggle_current_dir_options()
    toggle_previewer_options()
    root.protocol("WM_DELETE_WINDOW", lambda: (save_gui_config(), root.destroy()))
    root.mainloop()
    return 0

def main(argv=None):
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")
    parser = argparse.ArgumentParser(description="LMDX 加密器/解密器生成器")
    parser.add_argument("--cli", action="store_true", help="使用命令行模式")
    parser.add_argument("--password", help="密码（不提供则交互输入）")
    parser.add_argument(
        "--password-mode", choices=("embedded", "prompt"), default="embedded",
        help="生成程序中保存密码还是运行时询问"
    )
    parser.add_argument("--iterations", help="迭代次数（10000 - 5000000）")
    parser.add_argument("--chunk-size", default=str(DEFAULT_CHUNK_SIZE), help="加密分块大小（字节）")
    parser.add_argument("--output", help="生成文件保存文件夹")
    parser.add_argument("--result-dir", help="生成程序的加密结果输出目录（留空为源文件旁边）")
    parser.add_argument("--folder-mode", choices=("package", "per_file"), default="package")
    parser.add_argument("--conflict", choices=("rename", "overwrite", "skip"), default="rename")
    parser.add_argument("--no-folder-support", action="store_true")
    parser.add_argument("--no-recursive", action="store_true")
    parser.add_argument("--no-auto", action="store_true")
    parser.add_argument("--no-inspector", action="store_true", help="不生成 LMDX 检查器")
    parser.add_argument("--no-previewer", action="store_true", help="不生成 LMDX 预览器")
    parser.add_argument("--preview-allow-edit", action="store_true", help="预览器允许编辑临时副本")
    parser.add_argument("--preview-deny-copy", action="store_true", help="预览器禁止复制临时文件")
    parser.add_argument("--preview-deny-delete", action="store_true", help="预览器禁止删除临时文件")
    parser.add_argument("--preview-keep-temp", action="store_true", help="预览器退出后保留临时文件")
    parser.add_argument("--source-mode", action="store_true", help="生成 Python 源码和 bat（开发者兼容模式）")
    parser.add_argument("--current-dir", action="store_true", help="生成一键加密/解密当前目录程序")
    parser.add_argument("--current-dir-recursive", action="store_true")
    parser.add_argument("--delete-source", action="store_true")
    parser.add_argument("--write-log", action="store_true")
    parser.add_argument("--open-output", action="store_true")
    parser.add_argument("--no-self-test", action="store_true")
    parser.add_argument("--force", action="store_true", help="覆盖已存在的生成文件")
    args = parser.parse_args(argv)

    if args.cli or args.password is not None:
        return run_cli(args)
    try:
        return run_gui()
    except Exception as exc:
        print("图形界面启动失败：{}".format(exc))
        return run_cli(args)


if __name__ == "__main__":
    sys.exit(main())
