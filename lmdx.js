/*!
 * LMDX v2 文件格式与加解密核心
 *
 * 文件布局（所有整数均为大端序）：
 *   0   .. 3    魔数 "LMDX"
 *   4           版本号（当前为 2）
 *   5           密钥派生算法 ID（1 = PBKDF2-HMAC-SHA256）
 *   6           加密算法 ID（1 = AES-256-GCM）
 *   7           标志位（保留，当前为 0）
 *   8   .. 11   PBKDF2 迭代次数（uint32）
 *   12  .. 15   明文分块大小（uint32，字节）
 *   16  .. 17   盐长度（uint16，固定 16）
 *   18  .. 19   IV 前缀长度（uint16，固定 12）
 *   20  .. 21   原始文件名 UTF-8 字节长度（uint16）
 *   22  .. 23   保留字段（uint16，固定 0）
 *   24  .. 31   原始文件大小（uint64，字节）
 *   32  ..     盐（16 字节）
 *   +16 ..     IV/随机数前缀（12 字节）
 *   +12 ..     原始文件名（nameLen 字节，UTF-8）
 *
 * 数据区由若干 chunk 组成，每块为 AES-GCM 密文（明文长度 + 16 字节认证标签）。
 * 第 i 块的 nonce = IV 前 8 字节 || (IV 后 4 字节 + i mod 2^32)，
 * 附加认证数据（AAD）= 完整文件头 || uint32(i) || uint32(总块数)，
 * 因此文件头（迭代次数、盐、IV、文件名、原大小等）与每一块的位置都被认证，
 * 篡改文件头、换块顺序、截断文件都会被拒绝。
 *
 * 同时保留旧版格式解密兼容：salt(16) || iv(12) || AES-GCM 密文，PBKDF2 迭代 114514 次。
 */
(function (root, factory) {
    'use strict';
    var api = factory(root);
    if (typeof module === 'object' && module.exports) {
        module.exports = api;
    }
    root.LMDX = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function (root) {
    'use strict';

    const ENCRYPTED_EXTENSION = '.lmdx';
    const MAGIC = Object.freeze([0x4c, 0x4d, 0x44, 0x58]); // "LMDX"
    const FORMAT_VERSION = 2;
    const KDF_PBKDF2_SHA256 = 1;
    const CIPHER_AES_256_GCM = 1;
    const FIXED_HEADER_SIZE = 32;
    const SALT_LEN = 16;
    const IV_LEN = 12;
    const TAG_LEN = 16;
    const MAX_NAME_BYTES = 4096;

    const DEFAULT_ITERATIONS = 310000;
    const MIN_ITERATIONS = 10000;
    const MAX_ITERATIONS = 5000000;

    const DEFAULT_CHUNK_SIZE = 1024 * 1024; // 1 MiB
    const MIN_CHUNK_SIZE = 64 * 1024;
    const MAX_CHUNK_SIZE = 16 * 1024 * 1024;

    const LEGACY_ITERATIONS = 114514;

    const textEncoder = new TextEncoder();

    function getCrypto() {
        const c = root.crypto;
        if (!c || !c.subtle || !c.getRandomValues) {
            throw new Error('当前环境不支持 Web Crypto，请使用现代浏览器并通过本地文件或 HTTPS 打开本页面');
        }
        return c;
    }

    function utf8Encode(str) {
        return textEncoder.encode(str);
    }

    function utf8Decode(bytes) {
        return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    }

    function setUint64(view, offset, value) {
        const high = Math.floor(value / 4294967296);
        const low = value >>> 0;
        view.setUint32(offset, high, false);
        view.setUint32(offset + 4, low, false);
    }

    function getUint64(view, offset) {
        const high = view.getUint32(offset, false);
        const low = view.getUint32(offset + 4, false);
        return high * 4294967296 + low;
    }

    function matchesMagic(bytes) {
        if (!bytes || bytes.length < MAGIC.length) return false;
        for (let i = 0; i < MAGIC.length; i++) {
            if (bytes[i] !== MAGIC[i]) return false;
        }
        return true;
    }

    function sanitizeFileName(name) {
        let safe = String(name == null ? '' : name)
            .replace(/[\\/:*?"<>|\u0000-\u001f\u007f]/g, '_')
            .trim();
        if (!safe || safe === '.' || safe === '..') safe = '未命名文件';
        safe = safe.replace(/[. ]+$/g, '');
        if (!safe) safe = '未命名文件';
        if (safe.length > 200) {
            const dot = safe.lastIndexOf('.');
            const ext = (dot > 0 && safe.length - dot <= 16) ? safe.slice(dot) : '';
            safe = safe.slice(0, 200 - ext.length) + ext;
        }
        return safe;
    }

    function stripEncryptedExtension(fileName) {
        if (fileName.toLowerCase().endsWith(ENCRYPTED_EXTENSION)) {
            return fileName.slice(0, -ENCRYPTED_EXTENSION.length);
        }
        return fileName;
    }

    // 任何后缀的文件加密后都只保留 .lmdx 后缀：photo.jpg -> photo.lmdx。
    // 原始完整文件名（含后缀）写入文件头，解密时原样恢复。
    function getEncryptedFileName(originalName) {
        const safe = sanitizeFileName(originalName);
        const dot = safe.lastIndexOf('.');
        const base = dot > 0 ? safe.slice(0, dot) : safe;
        return (base || safe) + ENCRYPTED_EXTENSION;
    }

    function buildHeader(params) {
        const nameBytes = params.nameBytes;
        const total = FIXED_HEADER_SIZE + SALT_LEN + IV_LEN + nameBytes.length;
        const header = new Uint8Array(total);
        const view = new DataView(header.buffer);

        header.set(MAGIC, 0);
        header[4] = FORMAT_VERSION;
        header[5] = KDF_PBKDF2_SHA256;
        header[6] = CIPHER_AES_256_GCM;
        header[7] = 0;
        view.setUint32(8, params.iterations, false);
        view.setUint32(12, params.chunkSize, false);
        view.setUint16(16, SALT_LEN, false);
        view.setUint16(18, IV_LEN, false);
        view.setUint16(20, nameBytes.length, false);
        view.setUint16(22, 0, false);
        setUint64(view, 24, params.originalSize);

        header.set(params.salt, FIXED_HEADER_SIZE);
        header.set(params.iv, FIXED_HEADER_SIZE + SALT_LEN);
        header.set(nameBytes, FIXED_HEADER_SIZE + SALT_LEN + IV_LEN);
        return header;
    }

    function parseFixedHeader(bytes) {
        if (!bytes || bytes.length < FIXED_HEADER_SIZE) {
            throw new Error('文件过短，不是有效的 LMDX 加密文件');
        }
        if (!matchesMagic(bytes)) {
            throw new Error('不是有效的 LMDX 加密文件（文件头魔数不匹配）');
        }
        const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
        const version = bytes[4];
        if (version !== FORMAT_VERSION) {
            throw new Error('不支持的加密文件版本：v' + version);
        }
        if (bytes[5] !== KDF_PBKDF2_SHA256) {
            throw new Error('不支持的密钥派生算法');
        }
        if (bytes[6] !== CIPHER_AES_256_GCM) {
            throw new Error('不支持的加密算法');
        }
        if (bytes[7] !== 0) {
            throw new Error('文件头标志位异常，文件可能已损坏');
        }

        const iterations = view.getUint32(8, false);
        if (iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) {
            throw new Error('文件头记录的迭代次数超出支持范围');
        }
        const chunkSize = view.getUint32(12, false);
        if (chunkSize < MIN_CHUNK_SIZE || chunkSize > MAX_CHUNK_SIZE) {
            throw new Error('文件头记录的加密分块大小异常');
        }
        const saltLen = view.getUint16(16, false);
        const ivLen = view.getUint16(18, false);
        const nameLen = view.getUint16(20, false);
        if (saltLen !== SALT_LEN || ivLen !== IV_LEN) {
            throw new Error('文件头中的盐 / IV 长度异常');
        }
        if (nameLen === 0 || nameLen > MAX_NAME_BYTES) {
            throw new Error('文件头中的原始文件名长度异常');
        }
        if (view.getUint16(22, false) !== 0) {
            throw new Error('文件头保留字段异常，文件可能已损坏');
        }

        const originalSize = getUint64(view, 24);
        if (!Number.isSafeInteger(originalSize)) {
            throw new Error('文件头记录的原始文件大小超出支持范围');
        }

        return {
            version,
            iterations,
            chunkSize,
            saltLen,
            ivLen,
            nameLen,
            originalSize
        };
    }

    function chunkNonce(baseIv, index) {
        const nonce = new Uint8Array(baseIv);
        const view = new DataView(nonce.buffer);
        const counter = (view.getUint32(8, false) + index) >>> 0;
        view.setUint32(8, counter, false);
        return nonce;
    }

    function buildAad(header, index, totalChunks) {
        const aad = new Uint8Array(header.length + 8);
        aad.set(header, 0);
        const view = new DataView(aad.buffer);
        view.setUint32(header.length, index, false);
        view.setUint32(header.length + 4, totalChunks, false);
        return aad;
    }

    async function deriveAesKey(password, salt, iterations, usages) {
        const cryptoObj = getCrypto();
        const keyMaterial = await cryptoObj.subtle.importKey(
            'raw',
            utf8Encode(password),
            { name: 'PBKDF2' },
            false,
            ['deriveKey']
        );
        return cryptoObj.subtle.deriveKey(
            {
                name: 'PBKDF2',
                salt: salt,
                iterations: iterations,
                hash: 'SHA-256'
            },
            keyMaterial,
            { name: 'AES-GCM', length: 256 },
            false,
            usages
        );
    }

    function normalizeIterations(value) {
        const iterations = value === undefined ? DEFAULT_ITERATIONS : value;
        if (!Number.isInteger(iterations) || iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) {
            throw new Error('迭代次数必须是 ' + MIN_ITERATIONS + ' 到 ' + MAX_ITERATIONS + ' 之间的整数');
        }
        return iterations;
    }

    function normalizeChunkSize(value) {
        const chunkSize = value === undefined ? DEFAULT_CHUNK_SIZE : value;
        if (!Number.isInteger(chunkSize) || chunkSize < MIN_CHUNK_SIZE || chunkSize > MAX_CHUNK_SIZE) {
            throw new Error('分块大小必须是 ' + MIN_CHUNK_SIZE + ' 到 ' + MAX_CHUNK_SIZE + ' 之间的整数');
        }
        return chunkSize;
    }

    /**
     * 加密文件。返回 { name, blob, size, streamed? }，不直接触发下载。
     * 传入 options.createSink(name) 时逐块写入目标文件（大文件低内存模式），此时 blob 为 null。
     * @param {Blob & {name: string}} file
     * @param {string} password
     * @param {{iterations?: number, chunkSize?: number, onProgress?: (fraction: number) => void, createSink?: (name: string) => Promise<{name?: string, write: (chunk: Uint8Array) => Promise<void>|void, close: () => Promise<void>|void, abort?: () => Promise<void>|void}>}} [options]
     */
    async function encryptFile(file, password, options) {
        options = options || {};
        if (!file || typeof file.slice !== 'function') {
            throw new Error('无效的文件对象');
        }
        if (typeof password !== 'string' || password.length === 0) {
            throw new Error('请输入密码');
        }

        const cryptoObj = getCrypto();
        const iterations = normalizeIterations(options.iterations);
        const chunkSize = normalizeChunkSize(options.chunkSize);
        const onProgress = typeof options.onProgress === 'function' ? options.onProgress : null;
        const sinkFactory = typeof options.createSink === 'function' ? options.createSink : null;

        // 文件头保存原始完整文件名（含后缀），加密后的输出文件名统一替换为 .lmdx
        const baseName = sanitizeFileName(file.name || '未命名文件');
        const nameBytes = utf8Encode(baseName);
        if (nameBytes.length === 0 || nameBytes.length > MAX_NAME_BYTES) {
            throw new Error('文件名过长，无法写入加密文件头');
        }
        const outputName = getEncryptedFileName(baseName);

        const salt = cryptoObj.getRandomValues(new Uint8Array(SALT_LEN));
        const iv = cryptoObj.getRandomValues(new Uint8Array(IV_LEN));
        const header = buildHeader({
            iterations: iterations,
            chunkSize: chunkSize,
            originalSize: file.size,
            salt: salt,
            iv: iv,
            nameBytes: nameBytes
        });

        const key = await deriveAesKey(password, salt, iterations, ['encrypt']);
        const totalChunks = Math.max(1, Math.ceil(file.size / chunkSize));
        if (totalChunks > 0xffffffff) {
            throw new Error('文件过大，超出 LMDX 格式支持范围');
        }
        const expectedSize = header.length + file.size + totalChunks * TAG_LEN;

        let sink = null;
        let parts = null;
        try {
            if (sinkFactory) {
                // 流式输出：逐块写入目标文件，内存占用只与分块大小有关
                sink = await sinkFactory(outputName);
                if (!sink || typeof sink.write !== 'function' || typeof sink.close !== 'function') {
                    throw new Error('无效的流式输出目标');
                }
                await sink.write(header);
            } else {
                // 普通模式：每块立即转成 Blob，由浏览器托管（较大文件可换页到磁盘）
                parts = [new Blob([header])];
            }

            for (let i = 0; i < totalChunks; i++) {
                const start = i * chunkSize;
                const end = Math.min(start + chunkSize, file.size);
                const plain = new Uint8Array(await file.slice(start, end).arrayBuffer());
                const ciphertext = new Uint8Array(await cryptoObj.subtle.encrypt(
                    {
                        name: 'AES-GCM',
                        iv: chunkNonce(iv, i),
                        additionalData: buildAad(header, i, totalChunks),
                        tagLength: TAG_LEN * 8
                    },
                    key,
                    plain
                ));
                if (sink) {
                    await sink.write(ciphertext);
                } else {
                    parts.push(new Blob([ciphertext]));
                }
                if (onProgress) onProgress((i + 1) / totalChunks);
            }

            const finalName = (sink && typeof sink.name === 'string' && sink.name)
                ? sanitizeFileName(sink.name)
                : outputName;

            if (sink) {
                await sink.close();
                return {
                    name: finalName,
                    blob: null,
                    size: expectedSize,
                    streamed: true
                };
            }

            const blob = new Blob(parts, { type: 'application/octet-stream' });
            return {
                name: finalName,
                blob: blob,
                size: blob.size
            };
        } catch (err) {
            if (sink && typeof sink.abort === 'function') {
                try { await sink.abort(); } catch (abortErr) { /* 忽略清理错误 */ }
            }
            throw err;
        }
    }

    async function decryptV2(file, password, options) {
        const cryptoObj = getCrypto();
        const onProgress = typeof options.onProgress === 'function' ? options.onProgress : null;
        const sinkFactory = typeof options.createSink === 'function' ? options.createSink : null;

        const fixedBytes = new Uint8Array(await file.slice(0, FIXED_HEADER_SIZE).arrayBuffer());
        const meta = parseFixedHeader(fixedBytes);
        const headerLen = FIXED_HEADER_SIZE + meta.saltLen + meta.ivLen + meta.nameLen;
        if (file.size < headerLen) {
            throw new Error('加密文件不完整或已损坏');
        }

        const header = new Uint8Array(await file.slice(0, headerLen).arrayBuffer());
        if (header.length !== headerLen) {
            throw new Error('加密文件不完整或已损坏');
        }

        const saltStart = FIXED_HEADER_SIZE;
        const ivStart = saltStart + meta.saltLen;
        const nameStart = ivStart + meta.ivLen;
        const salt = header.slice(saltStart, ivStart);
        const iv = header.slice(ivStart, nameStart);
        const nameBytes = header.slice(nameStart, headerLen);

        let decodedName;
        try {
            decodedName = utf8Decode(nameBytes);
        } catch (err) {
            throw new Error('文件头中的原始文件名已损坏');
        }
        if (!decodedName) {
            throw new Error('文件头中的原始文件名为空');
        }

        const outputName = sanitizeFileName(decodedName);
        const totalChunks = Math.max(1, Math.ceil(meta.originalSize / meta.chunkSize));
        if (totalChunks > 0xffffffff) {
            throw new Error('文件过大，超出 LMDX 格式支持范围');
        }
        const expectedSize = headerLen + meta.originalSize + totalChunks * TAG_LEN;
        if (file.size !== expectedSize) {
            throw new Error('加密文件不完整或已被篡改（文件大小与文件头记录不符）');
        }

        const key = await deriveAesKey(password, salt, meta.iterations, ['decrypt']);

        let sink = null;
        let parts = null;
        let offset = headerLen;
        try {
            if (sinkFactory) {
                sink = await sinkFactory(outputName);
                if (!sink || typeof sink.write !== 'function' || typeof sink.close !== 'function') {
                    throw new Error('无效的流式输出目标');
                }
            } else {
                parts = [];
            }

            for (let i = 0; i < totalChunks; i++) {
                const plainLen = Math.min(meta.chunkSize, meta.originalSize - i * meta.chunkSize);
                const cipherLen = plainLen + TAG_LEN;
                const chunk = new Uint8Array(await file.slice(offset, offset + cipherLen).arrayBuffer());
                if (chunk.length !== cipherLen) {
                    throw new Error('加密文件不完整或已损坏');
                }

                let plain;
                try {
                    plain = await cryptoObj.subtle.decrypt(
                        {
                            name: 'AES-GCM',
                            iv: chunkNonce(iv, i),
                            additionalData: buildAad(header, i, totalChunks),
                            tagLength: TAG_LEN * 8
                        },
                        key,
                        chunk
                    );
                } catch (err) {
                    throw new Error('解密失败：密码错误或文件已损坏');
                }

                const plainBytes = new Uint8Array(plain);
                if (plainBytes.length !== plainLen) {
                    throw new Error('解密结果长度异常，文件可能已损坏');
                }
                if (sink) {
                    await sink.write(plainBytes);
                } else {
                    parts.push(new Blob([plainBytes]));
                }
                offset += cipherLen;
                if (onProgress) onProgress((i + 1) / totalChunks);
            }

            const finalName = (sink && typeof sink.name === 'string' && sink.name)
                ? sanitizeFileName(sink.name)
                : outputName;

            if (sink) {
                await sink.close();
                return {
                    name: finalName,
                    blob: null,
                    size: meta.originalSize,
                    streamed: true,
                    legacy: false
                };
            }

            const blob = new Blob(parts, { type: 'application/octet-stream' });
            return {
                name: finalName,
                blob: blob,
                size: blob.size,
                legacy: false
            };
        } catch (err) {
            if (sink && typeof sink.abort === 'function') {
                try { await sink.abort(); } catch (abortErr) { /* 忽略清理错误 */ }
            }
            throw err;
        }
    }

    async function decryptLegacy(file, password, options) {
        const cryptoObj = getCrypto();
        const onProgress = typeof options.onProgress === 'function' ? options.onProgress : null;
        const sinkFactory = typeof options.createSink === 'function' ? options.createSink : null;
        const buffer = await file.arrayBuffer();
        if (buffer.byteLength < SALT_LEN + IV_LEN + TAG_LEN) {
            throw new Error('文件格式不正确，不是有效的加密文件');
        }

        const salt = new Uint8Array(buffer, 0, SALT_LEN);
        const iv = new Uint8Array(buffer, SALT_LEN, IV_LEN);
        const ciphertext = new Uint8Array(buffer, SALT_LEN + IV_LEN);

        let plain;
        try {
            const key = await deriveAesKey(password, salt, LEGACY_ITERATIONS, ['decrypt']);
            plain = await cryptoObj.subtle.decrypt(
                { name: 'AES-GCM', iv: iv, tagLength: 128 },
                key,
                ciphertext
            );
        } catch (err) {
            throw new Error('解密失败：密码错误或文件已损坏');
        }

        const restored = sanitizeFileName(stripEncryptedExtension(file.name || '解密文件'));

        if (sinkFactory) {
            let sink = null;
            try {
                sink = await sinkFactory(restored);
                if (!sink || typeof sink.write !== 'function' || typeof sink.close !== 'function') {
                    throw new Error('无效的流式输出目标');
                }
                await sink.write(new Uint8Array(plain));
                const finalName = (typeof sink.name === 'string' && sink.name)
                    ? sanitizeFileName(sink.name)
                    : restored;
                await sink.close();
                if (onProgress) onProgress(1);
                return {
                    name: finalName,
                    blob: null,
                    size: plain.byteLength,
                    streamed: true,
                    legacy: true
                };
            } catch (err) {
                if (sink && typeof sink.abort === 'function') {
                    try { await sink.abort(); } catch (abortErr) { /* 忽略清理错误 */ }
                }
                throw err;
            }
        }

        if (onProgress) onProgress(1);
        const blob = new Blob([plain], { type: 'application/octet-stream' });
        return {
            name: restored,
            blob: blob,
            size: blob.size,
            legacy: true
        };
    }

    /**
     * 解密文件，自动识别新版 LMDX v2 与旧版格式。返回 { name, blob, size, legacy, streamed? }。
     * 传入 options.createSink(name) 时逐块写入目标文件（大文件低内存模式），此时 blob 为 null。
     * @param {Blob & {name: string}} file
     * @param {string} password
     * @param {{onProgress?: (fraction: number) => void, createSink?: (name: string) => Promise<{name?: string, write: (chunk: Uint8Array) => Promise<void>|void, close: () => Promise<void>|void, abort?: () => Promise<void>|void}>}} [options]
     */
    async function decryptFile(file, password, options) {
        options = options || {};
        if (!file || typeof file.slice !== 'function') {
            throw new Error('无效的文件对象');
        }
        if (typeof password !== 'string' || password.length === 0) {
            throw new Error('请输入密码');
        }

        // 先嗅探 4 字节魔数，决定走 v2 还是旧版兼容路径
        const probeBuffer = await file.slice(0, MAGIC.length).arrayBuffer();
        const probe = new Uint8Array(probeBuffer);
        if (probe.length === MAGIC.length && matchesMagic(probe)) {
            return decryptV2(file, password, options);
        }
        return decryptLegacy(file, password, options);
    }

    /**
     * 读取加密文件头部信息（不解密内容），用于界面展示。
     * 返回 { format: 'lmdx-v2' | 'legacy' | 'unknown', iterations, ... }
     */
    async function inspectFile(file) {
        const probe = new Uint8Array(await file.slice(0, FIXED_HEADER_SIZE).arrayBuffer());
        if (probe.length < MAGIC.length || !matchesMagic(probe)) {
            return {
                format: file.size >= SALT_LEN + IV_LEN + TAG_LEN ? 'legacy' : 'unknown',
                iterations: LEGACY_ITERATIONS
            };
        }

        const meta = parseFixedHeader(probe);
        const headerLen = FIXED_HEADER_SIZE + meta.saltLen + meta.ivLen + meta.nameLen;
        let storedName = '';
        if (file.size >= headerLen) {
            const nameBytes = new Uint8Array(
                await file.slice(FIXED_HEADER_SIZE + meta.saltLen + meta.ivLen, headerLen).arrayBuffer()
            );
            try {
                storedName = sanitizeFileName(utf8Decode(nameBytes));
            } catch (err) {
                storedName = '';
            }
        }

        return {
            format: 'lmdx-v2',
            version: meta.version,
            iterations: meta.iterations,
            chunkSize: meta.chunkSize,
            originalSize: meta.originalSize,
            storedName: storedName
        };
    }

    return {
        ENCRYPTED_EXTENSION: ENCRYPTED_EXTENSION,
        FORMAT_VERSION: FORMAT_VERSION,
        DEFAULT_ITERATIONS: DEFAULT_ITERATIONS,
        MIN_ITERATIONS: MIN_ITERATIONS,
        MAX_ITERATIONS: MAX_ITERATIONS,
        DEFAULT_CHUNK_SIZE: DEFAULT_CHUNK_SIZE,
        MIN_CHUNK_SIZE: MIN_CHUNK_SIZE,
        MAX_CHUNK_SIZE: MAX_CHUNK_SIZE,
        SALT_LEN: SALT_LEN,
        IV_LEN: IV_LEN,
        TAG_LEN: TAG_LEN,
        LEGACY_ITERATIONS: LEGACY_ITERATIONS,
        encryptFile: encryptFile,
        decryptFile: decryptFile,
        inspectFile: inspectFile,
        sanitizeFileName: sanitizeFileName,
        getEncryptedFileName: getEncryptedFileName,
        stripEncryptedExtension: stripEncryptedExtension
    };
});
