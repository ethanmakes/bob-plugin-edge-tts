// 纯逻辑单测：node tests/test.js
// 参考向量 tests/vectors.json 由原版 edge-tts 7.4.2（Python）生成，是判定移植正确性的地面真值。
"use strict";
const assert = require("assert");
const fs = require("fs");
const path = require("path");
const M = require("../main.js");

let passed = 0;
function ok(name) {
  passed++;
  console.log("  ✓ " + name);
}

// 1. 标准 SHA-256 自测（验证压缩核心 / K 表 / 消息扩展无误）
assert.strictEqual(
  M.standardSha256Hex([]),
  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
);
assert.strictEqual(
  M.standardSha256Hex(M.asciiBytes("abc")),
  "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
);
ok("标准 SHA-256 已知向量（空串 / abc）");

// 2. Sec-MS-GEC v2 全令牌向量（Python 原版生成）
const vectors = JSON.parse(
  fs.readFileSync(path.join(__dirname, "vectors.json"), "utf8")
);
for (const v of vectors.tokens) {
  assert.strictEqual(M.generateSecMsGecV2(v.ts), v.token, "ts=" + v.ts);
}
ok("Sec-MS-GEC v2 令牌 × " + vectors.tokens.length + "（与 Python 原版逐字一致）");

// 3. 定制摘要 + CS64 中间向量（多长度，含多块输入）
function hexToBytes(hex) {
  const out = [];
  for (let i = 0; i < hex.length; i += 2) out.push(parseInt(hex.slice(i, i + 2), 16));
  return out;
}
for (const d of vectors.digests) {
  const input = hexToBytes(d.input_hex);
  const digest = M.customSha256Digest(input);
  assert.strictEqual(M.bytesToHex(digest).toUpperCase(), d.sha256_custom);
  assert.strictEqual(M.bytesToHex(digest).toUpperCase(), d.token_hash[1]);
  assert.deepStrictEqual(M.cs64Digest(input, digest), d.cs64_pair);
  const th = M.tokenHash(input);
  assert.strictEqual(th[0], d.token_hash[0]);
  assert.strictEqual(th[1], d.token_hash[1]);
}
ok("定制 SHA-256 + CS64 中间向量 × " + vectors.digests.length + "（长度 7~1000 字节）");

// 4. 日期格式（与 Python strftime 输出逐字对比）
assert.strictEqual(
  M.dateToString(new Date(1796533856000)),
  "Sun Dec 06 2026 05:10:56 GMT+0000 (Coordinated Universal Time)"
);
ok("dateToString 格式");

// 5. SSML 拼装 + XML 转义
assert.strictEqual(
  M.buildSsml("zh-CN-XiaoxiaoNeural", "+0%", "+0Hz", M.escapeXml('a<b>&"x"')),
  "<speak version='1.0' xmlns='http://www.w3.org/2001/10/synthesis' xml:lang='zh-CN'>" +
    "<voice name='zh-CN-XiaoxiaoNeural'>" +
    "<prosody pitch='+0Hz' rate='+0%' volume='+0%'>a&lt;b&gt;&amp;\"x\"</prosody>" +
    "</voice></speak>"
);
ok("SSML 拼装与转义");

// 6. speech.config 帧关键内容
const cfg = M.buildConfigFrame("Wed Dec 02 2026 10:10:56 GMT+0000 (Coordinated Universal Time)");
assert.ok(cfg.indexOf("Path:speech.config\r\n\r\n") > 0);
assert.ok(cfg.indexOf('"outputFormat":"audio-24khz-48kbitrate-mono-mp3"') > 0);
assert.ok(cfg.indexOf("Z\r\n") === -1); // config 帧时间戳不带 Z
const ssmlFrame = M.buildSsmlFrame("abc123", "Wed Dec 02 2026 10:10:56 GMT+0000 (Coordinated Universal Time)", "<speak/>");
assert.ok(ssmlFrame.indexOf("X-Timestamp:Wed Dec 02 2026 10:10:56 GMT+0000 (Coordinated Universal Time)Z\r\n") === 0 || ssmlFrame.indexOf("(Coordinated Universal Time)Z\r\n") > 0); // ssml 帧带 Z
ok("speech.config / ssml 帧（含时间戳 Z 的有无）");

// 7. 二进制帧解析（按 edge-tts 的切片规则构造假帧）
function buildFrame(headerText, audioBytes) {
  const headerBytes = M.utf8Bytes(headerText);
  return [
    (headerBytes.length >> 8) & 0xff,
    headerBytes.length & 0xff,
    ...headerBytes,
    ...audioBytes,
  ];
}
const audio = [0xff, 0xfb, 0x90, 0x00, 0x11, 0x22, 0x33];
const parsed = M.parseBinaryFrameBytes(
  buildFrame("X-RequestId:deadbeef\r\nContent-Type:audio/mpeg\r\nPath:audio\r\n", audio)
);
assert.strictEqual(parsed.path, "audio");
assert.strictEqual(parsed.contentType, "audio/mpeg");
assert.deepStrictEqual(parsed.audio, audio);
const terminal = M.parseBinaryFrameBytes(buildFrame("Path:audio\r\n", []));
assert.strictEqual(terminal.path, "audio");
assert.strictEqual(terminal.contentType, null);
assert.deepStrictEqual(terminal.audio, []);
ok("二进制音频帧解析（音频帧 + 结束标记帧）");

// 8. 文本帧 Path 解析
assert.strictEqual(
  M.parseTextFramePath("X-Timestamp:now\r\nPath:turn.end\r\n\r\n{}"),
  "turn.end"
);
assert.strictEqual(M.parseTextFramePath("Path:response\r\n\r\n{}"), "response");
ok("文本帧 Path 解析");

// 9. 文本切分：不超字节上限、不丢字、优先在句末断开
const longText = "这是一个测试句子，用来验证切分逻辑是否正确。".repeat(60);
const chunks = M.splitText(longText, 100);
assert.ok(chunks.length > 1);
for (const c of chunks) assert.ok(M.utf8Bytes(c).length <= 100, "chunk 超限");
assert.strictEqual(chunks.join(""), longText);
assert.ok(chunks.slice(0, -1).every((c) => c.endsWith("。")), "切点应落在句末");
const shortChunks = M.splitText("你好，世界", 1500);
assert.deepStrictEqual(shortChunks, ["你好，世界"]);
ok("长文本切分（字节上限 / 无损拼接 / 句末切点）");

// 10. 不兼容字符清理
assert.strictEqual(M.removeIncompatibleCharacters("a\x0bb\x00c\nd"), "a b c\nd");
ok("控制字符清理");

console.log("\n全部通过：" + passed + " 组测试");
