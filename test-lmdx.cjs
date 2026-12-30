'use strict';

// 用 Node 自带的 Web Crypto 测试 LMDX v2 核心（浏览器端使用同一份 lmdx.js）。
if (!globalThis.crypto) {
    globalThis.crypto = require('node:crypto').webcrypto;
}

const assert = require('node:assert/strict');
const LMDX = require('./lmdx.js');

function makeFile(data, name) {
    const blob = new Blob([data]);
    Object.defineProperty(blob, 'name', { value: name, enumerable: true });
    return blob;
}

const SALT_LEN = LMDX.SALT_LEN;
const IV_LEN = LMDX.IV_LEN;
const TAG_LEN = LMDX.TAG_LEN;
const FIXED_HEADER_SIZE = 32;

(async function main() {
    /* 1. 基本往返：中文文件名、中文内容、迭代次数写入文件头 */
    const text = '你好，LMDX v2！这是一段用于测试的中文内容。'.repeat(50);
    const src = makeFile(Buffer.from(text, 'utf8'), '报告 2025.txt');
    const enc = await LMDX.encryptFile(src, 'P@ssw0rd-测试', { iterations: 10000 });
    assert.equal(enc.name, '报告 2025.lmdx');

    const encBytes = new Uint8Array(await enc.blob.arrayBuffer());
    assert.equal(String.fromCharCode(encBytes[0], encBytes[1], encBytes[2], encBytes[3]), 'LMDX');
    assert.equal(encBytes[4], 2);
    assert.equal(new DataView(encBytes.buffer).getUint32(8, false), 10000);
    assert.ok(enc.size > 32 + SALT_LEN + IV_LEN + TAG_LEN);

    const info = await LMDX.inspectFile(makeFile(encBytes, enc.name));
    assert.equal(info.format, 'lmdx-v2');
    assert.equal(info.version, 2);
    assert.equal(info.iterations, 10000);
    assert.equal(info.chunkSize, LMDX.DEFAULT_CHUNK_SIZE);
    assert.equal(info.originalSize, Buffer.byteLength(text, 'utf8'));
    assert.equal(info.storedName, '报告 2025.txt');

    const dec = await LMDX.decryptFile(makeFile(encBytes, enc.name), 'P@ssw0rd-测试');
    assert.equal(dec.name, '报告 2025.txt');
    assert.equal(dec.legacy, false);
    assert.equal(Buffer.from(await dec.blob.arrayBuffer()).toString('utf8'), text);

    /* 2. 错误密码被拒绝 */
    await assert.rejects(
        () => LMDX.decryptFile(makeFile(encBytes, enc.name), 'wrong-password'),
        /密码错误或文件已损坏/
    );

    /* 3. 密文被篡改（同长度）被拒绝 */
    const tampered = new Uint8Array(encBytes);
    tampered[tampered.length - 1] ^= 0x01;
    await assert.rejects(
        () => LMDX.decryptFile(makeFile(tampered, enc.name), 'P@ssw0rd-测试'),
        /密码错误或文件已损坏/
    );

    /* 4. 篡改文件头（迭代次数）被拒绝 */
    const tamperedHeader = new Uint8Array(encBytes);
    new DataView(tamperedHeader.buffer).setUint32(8, 123456, false);
    await assert.rejects(
        () => LMDX.decryptFile(makeFile(tamperedHeader, enc.name), 'P@ssw0rd-测试'),
        /密码错误或文件已损坏/
    );

    /* 5. 截断文件被拒绝 */
    await assert.rejects(
        () => LMDX.decryptFile(makeFile(encBytes.slice(0, encBytes.length - 1), enc.name), 'P@ssw0rd-测试'),
        /不完整|大小与文件头记录不符|密码错误/
    );

    /* 6. 空文件往返 */
    const empty = makeFile(new Uint8Array(0), 'empty.bin');
    const encEmpty = await LMDX.encryptFile(empty, 'empty-password', { iterations: 10000 });
    const decEmpty = await LMDX.decryptFile(makeFile(await encEmpty.blob.arrayBuffer(), encEmpty.name), 'empty-password');
    assert.equal(decEmpty.name, 'empty.bin');
    assert.equal(decEmpty.size, 0);

    /* 7. 分块加密 + 进度 + 调换块顺序被拒绝 */
    const chunkSize = 64 * 1024;
    const bigBytes = new Uint8Array(chunkSize * 2 + 12345);
    for (let i = 0; i < bigBytes.length; i++) bigBytes[i] = (i * 31 + 7) & 0xff;
    const bigFile = makeFile(bigBytes, '大文件.bin');
    const progress = [];
    const encBig = await LMDX.encryptFile(bigFile, 'chunk-password', {
        iterations: 10000,
        chunkSize: chunkSize,
        onProgress: (p) => progress.push(p)
    });
    assert.equal(progress.length, 3);
    assert.equal(progress[progress.length - 1], 1);

    const encBigBytes = new Uint8Array(await encBig.blob.arrayBuffer());
    const decBig = await LMDX.decryptFile(makeFile(encBigBytes, encBig.name), 'chunk-password');
    assert.deepEqual(new Uint8Array(await decBig.blob.arrayBuffer()), bigBytes);
    assert.equal(decBig.name, '大文件.bin');

    const headerLen = FIXED_HEADER_SIZE + SALT_LEN + IV_LEN + Buffer.byteLength('大文件.bin', 'utf8');
    const swapped = new Uint8Array(encBigBytes);
    const chunkLen = chunkSize + TAG_LEN;
    const first = swapped.slice(headerLen, headerLen + chunkLen);
    swapped.set(swapped.slice(headerLen + chunkLen, headerLen + chunkLen * 2), headerLen);
    swapped.set(first, headerLen + chunkLen);
    await assert.rejects(
        () => LMDX.decryptFile(makeFile(swapped, encBig.name), 'chunk-password'),
        /密码错误或文件已损坏/
    );

    /* 8. 旧版格式（salt 16 + iv 12 + AES-GCM，PBKDF2 114514）兼容解密 */
    const webcrypto = globalThis.crypto;
    const salt = webcrypto.getRandomValues(new Uint8Array(SALT_LEN));
    const iv = webcrypto.getRandomValues(new Uint8Array(IV_LEN));
    const legacyPass = 'legacy-pass-旧版';
    const keyMaterial = await webcrypto.subtle.importKey(
        'raw', new TextEncoder().encode(legacyPass), 'PBKDF2', false, ['deriveKey']
    );
    const legacyKey = await webcrypto.subtle.deriveKey(
        { name: 'PBKDF2', salt, iterations: LMDX.LEGACY_ITERATIONS, hash: 'SHA-256' },
        keyMaterial,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt']
    );
    const legacyPlain = new TextEncoder().encode('旧版加密内容 legacy content');
    const legacyCipher = new Uint8Array(await webcrypto.subtle.encrypt(
        { name: 'AES-GCM', iv, tagLength: 128 }, legacyKey, legacyPlain
    ));
    const legacyBytes = new Uint8Array(SALT_LEN + IV_LEN + legacyCipher.length);
    legacyBytes.set(salt, 0);
    legacyBytes.set(iv, SALT_LEN);
    legacyBytes.set(legacyCipher, SALT_LEN + IV_LEN);

    const legacyName = '旧文件.txt.lmdx';
    const legacyInfo = await LMDX.inspectFile(makeFile(legacyBytes, legacyName));
    assert.equal(legacyInfo.format, 'legacy');

    const legacyDec = await LMDX.decryptFile(makeFile(legacyBytes, legacyName), legacyPass);
    assert.equal(legacyDec.name, '旧文件.txt');
    assert.equal(legacyDec.legacy, true);
    assert.equal(new TextDecoder().decode(await legacyDec.blob.arrayBuffer()), '旧版加密内容 legacy content');

    await assert.rejects(
        () => LMDX.decryptFile(makeFile(legacyBytes, legacyName), 'wrong'),
        /密码错误或文件已损坏/
    );

    /* 9. 非法/恶意文件头被拒绝 */
    const badIter = new Uint8Array(encBytes);
    new DataView(badIter.buffer).setUint32(8, 0xffffffff, false);
    await assert.rejects(
        () => LMDX.decryptFile(makeFile(badIter, enc.name), 'P@ssw0rd-测试'),
        /迭代次数超出支持范围/
    );

    const badVersion = new Uint8Array(encBytes);
    badVersion[4] = 99;
    await assert.rejects(
        () => LMDX.decryptFile(makeFile(badVersion, enc.name), 'P@ssw0rd-测试'),
        /不支持的加密文件版本/
    );

    /* 10. 文件名清洗 */
    assert.equal(LMDX.sanitizeFileName('a/b:c*d?.txt'), 'a_b_c_d_.txt');
    const weird = await LMDX.encryptFile(makeFile(new Uint8Array([1, 2, 3]), 'x'), 'pw', { iterations: 10000 });
    assert(weird.name.endsWith('.lmdx'));

    /* 11. 任意后缀加密后统一替换为 .lmdx，解密时恢复完整原名 */
    const nameCases = [
        ['photo.jpg', 'photo.lmdx', 'photo.jpg'],
        ['clip.mp4', 'clip.lmdx', 'clip.mp4'],
        ['说明.txt', '说明.lmdx', '说明.txt'],
        ['archive.tar.gz', 'archive.tar.lmdx', 'archive.tar.gz'],
        ['README', 'README.lmdx', 'README'],
        ['.env', '.env.lmdx', '.env']
    ];
    for (const [srcName, encName, decName] of nameCases) {
        const e = await LMDX.encryptFile(makeFile(new Uint8Array([1, 2, 3, 4]), srcName), 'pw', { iterations: 10000 });
        assert.equal(e.name, encName, srcName + ' 加密名');
        const d = await LMDX.decryptFile(makeFile(await e.blob.arrayBuffer(), e.name), 'pw');
        assert.equal(d.name, decName, srcName + ' 解密名');
    }
    assert.equal(LMDX.getEncryptedFileName('photo.jpg'), 'photo.lmdx');
    assert.equal(LMDX.getEncryptedFileName('clip.mp4'), 'clip.lmdx');

    /* 12. 流式输出（createSink）与普通模式结果一致，内存不随文件累积 */
    const streamEncChunks = [];
    let sawSuggestName = null;
    const streamEnc = await LMDX.encryptFile(bigFile, 'chunk-password', {
        iterations: 10000,
        chunkSize: chunkSize,
        createSink: async (name) => {
            sawSuggestName = name;
            return {
                name: name,
                write: async (chunk) => { streamEncChunks.push(new Uint8Array(chunk)); },
                close: async () => {},
                abort: async () => { streamEncChunks.length = 0; }
            };
        }
    });
    assert.equal(sawSuggestName, '大文件.lmdx');
    assert.equal(streamEnc.name, '大文件.lmdx');
    assert.equal(streamEnc.blob, null);
    assert.equal(streamEnc.streamed, true);
    assert.equal(streamEnc.size, streamEncChunks.reduce((total, c) => total + c.length, 0));

    const streamEncBytes = new Uint8Array(await new Blob(streamEncChunks).arrayBuffer());
    const streamDecChunks = [];
    const streamDec = await LMDX.decryptFile(makeFile(streamEncBytes, streamEnc.name), 'chunk-password', {
        createSink: async (name) => ({
            name: name,
            write: async (chunk) => { streamDecChunks.push(new Uint8Array(chunk)); },
            close: async () => {},
            abort: async () => { streamDecChunks.length = 0; }
        })
    });
    assert.equal(streamDec.name, '大文件.bin');
    assert.equal(streamDec.blob, null);
    assert.equal(streamDec.streamed, true);
    assert.deepEqual(new Uint8Array(await new Blob(streamDecChunks).arrayBuffer()), bigBytes);

    /* 13. 流式目标写入失败时会调用 abort 清理 */
    let abortCalled = false;
    await assert.rejects(
        () => LMDX.encryptFile(makeFile(new Uint8Array([1, 2, 3]), 'fail.txt'), 'pw', {
            iterations: 10000,
            createSink: async () => ({
                write: async () => { throw new Error('磁盘写入失败'); },
                close: async () => {},
                abort: async () => { abortCalled = true; }
            })
        }),
        /磁盘写入失败/
    );
    assert.equal(abortCalled, true);

    console.log('全部测试通过 ✓');
})().catch((err) => {
    console.error(err);
    process.exit(1);
});
