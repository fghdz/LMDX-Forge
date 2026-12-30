# LMDX Forge

LMDX Forge 是一个同时提供 **浏览器网页版**、**Python 源码版** 和 **Windows 独立 EXE 版** 的文件加密工具套件。

它可以加密/解密 LMDX v2 单文件，也可以把加密/解密程序生成成单文件 EXE，让没有 Python 环境的电脑直接使用。三个版本共享 **LMDX v2** 格式，生成的文件可以跨版本互通。

> 简单说：**一个仓库，三种用法：网页版直接打开、Python 版可定制、EXE 版双击即用；三者文件格式完全通用。**

---

网页端连接 ：https://fghdz.github.io/LMDX-Forge/


## 三个版本，通用格式

| 版本 | 入口 | 说明 |
| --- | --- | --- |
| 网页版 | `index.html` + `lmdx.js` | 纯浏览器本地加密，文件不离开设备；支持 LMDX v2 文件加密/解密和检查 |
| Python 源码版 | `lmdx_generator.py` / `lmdx_runtime.py` | 开发、定制、生成新的 EXE 程序 |
| 独立 EXE 版 | `demo/LMDX生成器.exe` 等 | 无需安装 Python，双击即用 |

它们使用同一套 **LMDX v2** 文件格式：

- 相同的 AES-256-GCM 加密
- 相同的 PBKDF2-HMAC-SHA256 密钥派生
- 相同的文件头结构、salt、IV、原始文件名与原始大小字段
- 相同的 `.lmdx` 扩展名和 GCM 附加认证数据规则

### 互通能力

- 网页版加密的 `.lmdx` → Python/EXE 版可以解密
- Python/EXE 版加密的 `.lmdx` → 网页版可以解密单个文件
- 三个版本都会从文件头读取迭代次数、分块大小、原文件名，不需要手工重新设置参数
- 网页版支持单文件处理；文件夹整体打包（`package` 模式）由 Python/EXE 版提供
- 网页版不保存密码、不上传文件；所有加解密都在浏览器本地完成

> 网页版与 EXE 版的操作区别、兼容范围和文件缺失时的处理方式，统一由 [使用教程](使用教程.md) 说明。

## 网页版入口和 EXE 入口

### 网页版

不需要安装任何东西，直接用 Chrome / Edge 打开仓库根目录的 `index.html` 即可。

网页版文件列表：

```text
index.html              网页版界面
lmdx.js                 网页版 LMDX v2 核心
引用的文件/jszip.min.js  多文件打包下载依赖
```

网页版支持：

- 拖放或选择多个文件
- 加密文件为 `.lmdx`
- 解密 `.lmdx` 文件
- 自动识别文件模式
- 查看 LMDX v2 文件头和检查信息
- 大文件流式输出（需要支持 File System Access API 的 Chrome / Edge）

网页版生成的 `.lmdx` 可以直接交给 `demo/加密器.exe`、`demo/解密器.exe` 或 Python 版处理。

### EXE 版

仓库里的成品 EXE 都放在 `demo/`：

- `demo/LMDX生成器.exe`：生成新的 EXE 程序
- `demo/加密器.exe`：加密文件或文件夹
- `demo/解密器.exe`：解密 `.lmdx`
- `demo/自动处理.exe`：自动判断并加密/解密
- `demo/LMDX检查器.exe`：只读检查 `.lmdx` 结构
- `demo/LMDX预览器.exe`：临时解密预览

EXE 版不需要 Python，双击即可运行。完整操作步骤和示例请看 [使用教程](使用教程.md)。

### Python 版

仓库根目录保留了 `lmdx_generator.py` 和 `lmdx_runtime.py`，用于查看逻辑、二次开发、生成新的 EXE 或在没有现成 EXE 时运行 Python 版本。

---

## 功能一览

- AES-256-GCM 加密
- PBKDF2-HMAC-SHA256 密钥派生
- 单文件 `.lmdx` 加密格式
- 网页版入口：`index.html` + `lmdx.js`
- 网页版本地处理，不上传文件
- 网页版支持多文件拖放、文件头检查、流式输出
- 网页版 + Python 版 + EXE 版格式互通
- 文件夹整体打包加密，保留目录结构
- 可生成以下独立 EXE：
  - `加密器.exe`
  - `解密器.exe`
  - `自动处理.exe`
  - `LMDX检查器.exe`
  - `LMDX预览器.exe`
  - 可选的一键加密/解密当前目录程序
- 加密器、解密器支持：
  - 双击后弹出文件/文件夹选择窗口
  - 拖拽文件或文件夹到 EXE 上直接处理
- 自动处理程序：
  - `.lmdx` 自动解密
  - 普通文件自动加密
- 检查器：
  - 只读检查 LMDX 文件结构
  - 显示版本、原始文件名、大小、迭代次数、分块大小等
  - 校验首个 GCM 数据块，快速发现文件损坏或密码不匹配
- 预览器：
  - 临时解密到隔离目录
  - 不覆盖源 `.lmdx`
  - 默认只读预览
  - 关闭后自动清理临时文件
- 内嵌密码解密失败时：
  - 自动提示输入该 `.lmdx` 的正确密码
  - 输错可继续重试
  - 输入正确后继续解密
- 支持运行时输入密码模式，生成的 EXE 不保存密码

---

## 目录结构

```text
LMDX-Forge/
├─ README.md
├─ LICENSE
├─ 使用教程.md
├─ .gitignore
├─ index.html              ← 网页版入口
├─ index.legacy.html       ← 旧版网页界面
├─ lmdx.js                 ← 网页版加密核心
├─ 引用的文件/jszip.min.js ← 网页版多文件打包依赖
├─ test-lmdx.cjs           ← Node 测试脚本
├─ lmdx_generator.py       ← 生成器源码
├─ lmdx_runtime.py         ← 运行时源码
├─ launcher.cs             ← EXE 启动器
├─ lmdx.ico                ← 图标
├─ 生成器.bat              ← 源码版快速启动
└─ demo/                   ← 可直接运行的成品示例
   ├─ LMDX生成器.exe
   ├─ 加密器.exe
   ├─ 解密器.exe
   ├─ 自动处理.exe
   ├─ LMDX检查器.exe
   ├─ LMDX预览器.exe
   ├─ 使用教程.md
   └─ README.md
```

---

## 快速开始

### 方式一：直接用 EXE

打开 `demo/`，双击 `LMDX生成器.exe`。

它会在图形界面里让你设置密码、迭代次数、分块大小、文件夹模式和额外程序，然后点击“生成独立 EXE”。

日常使用只需要：

- `加密器.exe`：加密文件或文件夹
- `解密器.exe`：解密 `.lmdx`
- `自动处理.exe`：自动判断该加密还是解密
- `LMDX检查器.exe`：只读检查 `.lmdx`
- `LMDX预览器.exe`：临时预览 `.lmdx`

### 方式二：用网页版

直接用 Chrome / Edge 打开仓库根目录的 `index.html`。

网页版使用 `lmdx.js` 作为加密核心，支持 LMDX v2 单文件加密、解密和文件检查；生成的文件可以和 Python/EXE 版互通。页面依赖的 `引用的文件/jszip.min.js` 也必须一并保留。

网页版不需要安装 Python，也不会把文件上传到网络；关闭浏览器前请自行保存结果。

### 方式三：用 Python 源码

需要 Python 环境。先安装依赖，然后运行：

```powershell
python lmdx_generator.py
```

也可以参考 `demo/` 中的配置文件理解参数。

---

## 文档

- [使用教程](使用教程.md)：网页版、Python 版和所有 EXE 的详细使用方法。教程第 0～2 节专门说明仓库根目录的网页版、Python 版和网页版操作步骤；第 3 节之后说明 EXE 生成器及各个成品 EXE。
- [Demo 说明](demo/README.md)：示例密码、参数和注意事项
- [LICENSE](LICENSE)：本项目使用的 MIT License
- [REPO_INFO.md](REPO_INFO.md)：GitHub 仓库名和简介建议

---

## 为什么做这个项目

很多文件加密脚本需要 Python 或额外依赖，部署到另一台电脑时比较麻烦。

LMDX Forge 的目标是：

1. 把加密流程做简单；
2. 把生成的程序做成单文件 EXE；
3. 让普通用户不需要安装 Python；
4. 让加密、解密、检查、预览都能直接操作；
5. 同时保留网页版，让不想安装任何软件的人也能在浏览器中使用；
6. 三个版本统一使用 LMDX v2，保证文件互通。

---

## 开源协议

本项目使用 **MIT License**。

你可以自由使用、修改、分发和商用，但需要保留版权声明和许可证文本。

详见 `LICENSE` 文件。

---

## 安全提示

- 请使用强密码。
- 密码丢失后无法恢复。
- 内嵌密码模式适合自用，不适合高安全级别的公开分发。
- 需要更高安全性时，请使用“运行时输入密码”模式。
- 重要文件请先备份。
- `overwrite`、`delete_source` 等危险选项默认关闭，请谨慎开启。
- Demo 中的示例密码只用于演示，请不要用于真实重要文件。

---

## 作者声明

项目由 AI 辅助编写，代码遵循 MIT License 开源；欢迎提出 issue、贡献代码或改进文档。

如果你发现安全问题，请优先通过 GitHub Issue 或仓库中的安全联系方式反馈。

---

## Star

如果这个项目对你有帮助，欢迎点一个 Star。
