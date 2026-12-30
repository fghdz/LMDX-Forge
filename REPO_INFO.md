# GitHub 仓库信息

## 推荐仓库名

```text
LMDX-Forge
```

备选：

```text
lmdx-forge-windows
lmdx-standalone-encryptor
```

## 仓库介绍

```text
Windows 单文件文件加密工具：生成独立 EXE 加密器/解密器，支持 AES-256-GCM、文件夹打包、自动处理、LMDX 检查器与临时预览器。
```

## 标签

```text
windows
encryption
aes-256-gcm
file-encryption
pyinstaller
offline-tool
python
single-file-exe
```

## GitHub 主页建议文案

```text
LMDX Forge 是一个开源 Windows 文件加密工具，可以生成无需 Python 环境的单文件 EXE 加密/解密程序。支持 AES-256-GCM、PBKDF2、文件夹打包、自动判断加密解密、文件检查、临时预览，以及内嵌密码失败时重新输入密码。
```

## 发布到 GitHub 时的建议目录

```text
LMDX-Forge/
├─ README.md          ← 使用本目录的 README
├─ LICENSE             ← MIT License
├─ .gitignore
├─ lmdx_generator.py
├─ lmdx_runtime.py
├─ launcher.cs
├─ lmdx.ico
├─ demo/
└─ README / 使用教程 / 源码说明
```

不要把 `build/`、`__pycache__/`、临时 `.lmdx` 文件和本机临时测试输出提交到 Git 仓库。
