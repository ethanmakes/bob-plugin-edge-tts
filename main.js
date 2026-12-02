/*
 * Bob 语音合成插件 —— Microsoft Edge TTS（免费朗读通道，无需 Azure 密钥）
 *
 * 协议实现移植自开源项目 rany2/edge-tts 7.4.2（drm.py / protocol.py /
 * communicate.py / text.py），并针对 Bob 的 JavaScriptCore 环境重写。
 *
 * 重要：现行 Sec-MS-GEC 已是 "v2" 令牌，其摘要部分 *不是* 标准 SHA-256，
 * 而是 edge-tts 作者逆向出的一个被故意混淆的定制摘要（变形初始状态、
 * 变形消息扩展、第 14 轮常量替换）外加一个 CS64 校验和。本文件中的
 * customSha256Digest / cs64Digest 为逐行移植，已用原 Python 实现生成的
 * 参考向量在 tests/ 中验证一致。标准 SHA-256 仅用于自测压缩核心
 * （standardSha256Hex），不参与令牌生成。
 *
 * 运行环境：Bob 插件沙箱（JavaScriptCore），无 Node / DOM / TextEncoder，
 * 因此 UTF-8 编解码、摘要算法均为手写实现。
 */

// ---------------------------------------------------------------------------
// 常量
// ---------------------------------------------------------------------------

// Edge 朗读通道的公开客户端标识（随 Microsoft Edge 浏览器公开分发，
// 并非任何人的私钥/密钥；所有 Edge TTS 开源客户端都内置同一值）。
var TRUSTED_CLIENT_TOKEN = "6A5AA1D4EAFF4E9FB37E23D68491D6F4";
var CHROMIUM_FULL_VERSION = "143.0.3650.75";
var SEC_MS_GEC_VERSION = "2-" + CHROMIUM_FULL_VERSION;
var WSS_BASE_URL =
  "wss://speech.platform.bing.com/consumer/speech/synthesize/readaloud/edge/v1" +
  "?TrustedClientToken=" + TRUSTED_CLIENT_TOKEN;
var OUTPUT_FORMAT = "audio-24khz-48kbitrate-mono-mp3";
var DEFAULT_VOICE = "zh-CN-XiaoxiaoNeural";
// 单块文本的 UTF-8 字节上限（SSML 还有约 200 字节包装开销，
// Edge 单次请求上限约 4096 字节，留足余量）。
var MAX_CHUNK_BYTES = 1500;
var WIN_EPOCH = 11644473600; // 1601-01-01 与 1970-01-01 之间相差的秒数

// ---------------------------------------------------------------------------
// 32 位整数小工具
// ---------------------------------------------------------------------------

function u32(x) {
  return x >>> 0;
}

function rotr(x, n) {
  return u32((x >>> n) | (x << (32 - n)));
}

function rol16(x) {
  return u32((x << 16) | (x >>> 16));
}

// ---------------------------------------------------------------------------
// SHA-256 压缩核心（标准实现）+ edge-tts 定制摘要
// ---------------------------------------------------------------------------

var SHA256_K = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
  0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
  0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
  0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
  0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
  0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
  0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

// 标准 SHA-256 初始状态（edge-tts 定制摘要里叫 _SHA256_INITIAL，
// 用作第一块的前馈相加值）。
var SHA256_INITIAL = [
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c,
  0x1f83d9ab, 0x5be0cd19,
];

// 定制摘要的变形初始状态（edge-tts drm.py: _SHA256_STATE）。
var CUSTOM_SHA256_STATE = [
  0xfd9fbea2, 0x91243ce7, 0xbe499094, 0xcd2e1e0a, 0x6c006f49, 0x04bd35ab,
  0xfeb0a7e4, 0x03effbd2,
];

// 定制摘要第一块消息扩展的基底（edge-tts drm.py: _SHA256_SCHEDULE）。
var CUSTOM_SHA256_SCHEDULE = [
  0xeb24bf9e, 0x1558691f, 0xa0c09ee2, 0x0cfa32ba, 0xa622ee8c, 0xd1dd9491,
  0xc0dd25a0, 0xf9e70ab6, 0xf0c31573, 0x7058ce4e, 0x7188e606, 0x00e5ab33,
  0xd258b060, 0x72766564,
];

var CUSTOM_ADJUSTMENT = 0xc9dc06a7; // 同时替换第一块第 14 轮的 K 常量
var CUSTOM_SIGMA0_ADJUSTMENT = 0x059c0b80;
var CUSTOM_SIGMA1_ADJUSTMENT = 0x000b92c0;

function sigma0(x) {
  return u32(rotr(x, 7) ^ rotr(x, 18) ^ (x >>> 3));
}

function sigma1(x) {
  return u32(rotr(x, 17) ^ rotr(x, 19) ^ (x >>> 10));
}

function bigSigma0(x) {
  return u32(rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22));
}

function bigSigma1(x) {
  return u32(rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25));
}

// 标准 SHA-256 的 64 轮压缩。firstRound > 0 时从中间轮次续跑
// （定制摘要第一块从第 14 轮开始，且第 14 轮常量被替换）。
function sha256Rounds(state, w, firstRound) {
  var a = state[0], b = state[1], c = state[2], d = state[3];
  var e = state[4], f = state[5], g = state[6], h = state[7];
  for (var i = firstRound; i < 64; i++) {
    var k = firstRound === 14 && i === 14 ? CUSTOM_ADJUSTMENT : SHA256_K[i];
    var ch = u32(g ^ (e & (f ^ g)));
    var t1 = u32(h + bigSigma1(e) + ch + k + w[i]);
    var maj = u32((a & b) | (c & (a | b)));
    var t2 = u32(bigSigma0(a) + maj);
    h = g; g = f; f = e;
    e = u32(d + t1);
    d = c; c = b; b = a;
    a = u32(t1 + t2);
  }
  return [a, b, c, d, e, f, g, h];
}

// 标准 SHA-256 消息扩展（定制摘要的后续块也用它）。
function expandSchedule(words, firstWord) {
  for (var i = firstWord; i < 64; i++) {
    words[i] = u32(
      sigma1(words[i - 2]) + words[i - 7] + sigma0(words[i - 15]) + words[i - 16]
    );
  }
}

// 定制摘要的第一块初始化（移植 _sha256_init）：
// 前 7 字节数据以特殊方式装入消息字，扩展被多处变形，
// 压缩从第 14 轮起跑，前馈相加的是标准初始状态。
function customSha256Init(data) {
  var words = [];
  var i;
  for (i = 0; i < 14; i++) words.push(0);
  words.push(u32((data[0] << 16) | (data[1] << 8) | data[2]));
  words.push(u32((data[3] << 24) | (data[4] << 16) | (data[5] << 8) | data[6]));
  for (var index = 16; index < 30; index++) {
    var value = CUSTOM_SHA256_SCHEDULE[index - 16];
    if (index - 2 >= 14) {
      value +=
        index === 16
          ? u32(sigma1(words[index - 2]) ^ CUSTOM_SIGMA1_ADJUSTMENT)
          : sigma1(words[index - 2]);
    }
    if (index - 7 >= 14) {
      value += words[index - 7];
    }
    if (index - 15 >= 14) {
      value +=
        index === 29
          ? u32(sigma0(words[index - 15]) ^ CUSTOM_SIGMA0_ADJUSTMENT)
          : sigma0(words[index - 15]);
    }
    words.push(u32(value));
  }
  words.push(
    u32(
      sigma1(words[28]) +
        words[23] +
        sigma0(words[15]) +
        words[14] +
        CUSTOM_ADJUSTMENT -
        SHA256_K[14]
    )
  );
  expandSchedule(words, 31);
  var working = sha256Rounds(CUSTOM_SHA256_STATE, words, 14);
  var out = [];
  for (i = 0; i < 8; i++) out.push(u32(SHA256_INITIAL[i] + working[i]));
  return out;
}

// 定制摘要（移植 _sha256_digest）：输入字节数组，输出 32 字节数组。
// 填充方式也很特别：总长度按 57 + len(data) 计算。
function customSha256Digest(data) {
  var state = customSha256Init(data);
  var length = 57 + data.length;
  var padded = data.slice(7);
  padded.push(0x80);
  var zeros = (((55 - length) % 64) + 64) % 64;
  var i, j;
  for (i = 0; i < zeros; i++) padded.push(0);
  var bitLength = length * 8;
  var lengthBytes = [];
  var tmp = bitLength;
  for (i = 7; i >= 0; i--) {
    lengthBytes[i] = tmp % 256;
    tmp = Math.floor(tmp / 256);
  }
  padded = padded.concat(lengthBytes);
  for (var offset = 0; offset < padded.length; offset += 64) {
    var words = [];
    for (i = 0; i < 16; i++) {
      var o = offset + i * 4;
      words.push(
        u32(
          (padded[o] << 24) |
            (padded[o + 1] << 16) |
            (padded[o + 2] << 8) |
            padded[o + 3]
        )
      );
    }
    expandSchedule(words, 16);
    var working = sha256Rounds(state, words, 0);
    for (j = 0; j < 8; j++) state[j] = u32(state[j] + working[j]);
  }
  var out = [];
  for (i = 0; i < 8; i++) {
    out.push(
      (state[i] >>> 24) & 0xff,
      (state[i] >>> 16) & 0xff,
      (state[i] >>> 8) & 0xff,
      state[i] & 0xff
    );
  }
  return out;
}

// ---------------------------------------------------------------------------
// CS64 校验和（移植 _cs64_digest）
// ---------------------------------------------------------------------------

// 每项为 [系数, 偏移]（edge-tts drm.py: _CS64_COEFFICIENTS）。
var CS64_COEFFICIENTS = [
  [0xe82e91b1, 0xb32700d0], [0x44de24c6, 0x88dff51d], [0x3beb65bc, 0x29514038],
  [0xc89c5933, 0xb328cbdf], [0x8d1ec211, 0xd405b4d5], [0x314ef5d5, 0x26e55f3c],
  [0xe92491b1, 0x607801c6], [0xf0a5b9d5, 0x82b2c1fb], [0x06064cf3, 0xfa51a3da],
  [0xda79fa60, 0x207cc464], [0xbed20560, 0x3c3c74f3], [0x89f9c9f8, 0xd2d14b61],
  [0x35fa38c6, 0xbb04a2c1], [0xcb49e3c6, 0xc5626167],
];
var CS64_FACTOR = 0x82893933;
var CS64_ADJUSTMENT0 = 0xf2f90b1a;
var CS64_ADJUSTMENT1 = 0x0b1a0000;

// 字节数组按小端切成 32 位字，补 0 到 4 字节对齐，奇数个再补一个 0。
function wordsLE4Even(data) {
  var padded = data.slice();
  while (padded.length % 4 !== 0) padded.push(0);
  var words = [];
  for (var i = 0; i < padded.length; i += 4) {
    words.push(
      u32(
        padded[i] |
          (padded[i + 1] << 8) |
          (padded[i + 2] << 16) |
          (padded[i + 3] << 24)
      )
    );
  }
  if (words.length % 2 === 1) words.push(0);
  return words;
}

// 输入原始数据字节数组与定制摘要（32 字节），输出 [wordA, wordB]。
// 所有 32 位乘法用 Math.imul 取低 32 位，与 Python 的大整数运算后掩码等价。
function cs64Digest(data, digest) {
  var keyA = u32(digest[0] | (digest[1] << 8) | (digest[2] << 16) | (digest[3] << 24)) | 1;
  var keyB = u32(digest[4] | (digest[5] << 8) | (digest[6] << 16) | (digest[7] << 24)) | 1;
  var factors = [
    u32(Math.imul(keyA, CS64_FACTOR)),
    u32(Math.imul(keyB, CS64_FACTOR)),
  ];
  var keys = [keyA, keyB];
  var terms = [];
  var offsets = [];
  var i;
  for (i = 0; i < CS64_COEFFICIENTS.length; i++) {
    terms.push(u32(Math.imul(CS64_COEFFICIENTS[i][0], factors[i % 2])));
    offsets.push(CS64_COEFFICIENTS[i][1]);
  }
  var dataWords = wordsLE4Even([0].concat(data));
  for (i = 0; i < dataWords.length; i++) {
    var word = dataWords[i];
    var term = Math.imul(word, keys[i % 2]);
    var off = Math.imul(rol16(word), i % 2 === 0 ? 0xef0569fb : 0xc31713db);
    if (i === 0) {
      term += Math.imul(CS64_ADJUSTMENT0, factors[0]);
      off += CS64_ADJUSTMENT1;
    }
    terms.push(u32(term));
    offsets.push(u32(off));
  }
  var swapAcc = 0, swapLast = 0, state = 0, acc = 0;
  for (i = 0; i < terms.length; i += 2) {
    var x = terms[i], y = terms[i + 1];
    var t = rol16(u32(offsets[i] + x));
    var q = u32(Math.imul(t, 0x76f50f34));
    swapAcc += u32(Math.imul(rol16(q), 0xc3efea97) + q);
    t = rol16(u32(offsets[i + 1] + y));
    q = u32(Math.imul(t, 0x1881ce3c));
    swapLast = u32(Math.imul(rol16(q), 0x35bd1ec9) + q);
    swapAcc = u32(swapAcc + swapLast);

    state = u32(Math.imul(state, keyA) + x);
    state = u32(Math.imul(rol16(state), 0xcf98b111));
    state = u32(Math.imul(rol16(state), 0x87085b9f));
    state = u32(Math.imul(rol16(state), 0x12ceb96d));
    state = u32(Math.imul(rol16(state), 0x257e1d83));
    acc += state;
    t = u32(Math.imul(state, keyB) + y);
    t = u32(Math.imul(rol16(t), 0xa27416f5));
    t = u32(Math.imul(rol16(t), 0xd38396ff));
    state = u32(Math.imul(rol16(u32(Math.imul(rol16(t), 0x7c932b89))), 0xbfa49f69));
    acc = u32(acc + state);
  }
  return [u32(swapLast ^ state), u32(swapAcc ^ acc)];
}

// ---------------------------------------------------------------------------
// 字节 / 十六进制 / UTF-8 工具（无 TextEncoder，手写）
// ---------------------------------------------------------------------------

function bytesToHex(bytes) {
  var hex = "";
  for (var i = 0; i < bytes.length; i++) {
    var s = bytes[i].toString(16);
    if (s.length < 2) s = "0" + s;
    hex += s;
  }
  return hex;
}

function wordToHexLE(word) {
  return bytesToHex([
    word & 0xff,
    (word >>> 8) & 0xff,
    (word >>> 16) & 0xff,
    (word >>> 24) & 0xff,
  ]);
}

function asciiBytes(str) {
  var out = [];
  for (var i = 0; i < str.length; i++) out.push(str.charCodeAt(i) & 0xff);
  return out;
}

// 字符串 → UTF-8 字节数组（正确处理代理对）。
function utf8Bytes(str) {
  var out = [];
  for (var i = 0; i < str.length; i++) {
    var cp = str.codePointAt(i);
    if (cp > 0xffff) i++; // 跳过代理对的后半
    if (cp < 0x80) {
      out.push(cp);
    } else if (cp < 0x800) {
      out.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
    } else if (cp < 0x10000) {
      out.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
    } else {
      out.push(
        0xf0 | (cp >> 18),
        0x80 | ((cp >> 12) & 0x3f),
        0x80 | ((cp >> 6) & 0x3f),
        0x80 | (cp & 0x3f)
      );
    }
  }
  return out;
}

function utf8ByteLength(str) {
  return utf8Bytes(str).length;
}

// UTF-8 字节数组 → 字符串（帧头是纯 ASCII，解码器从简但完整）。
function utf8Decode(bytes) {
  var out = "";
  var i = 0;
  while (i < bytes.length) {
    var b = bytes[i];
    if (b < 0x80) {
      out += String.fromCharCode(b);
      i += 1;
    } else if (b < 0xe0) {
      out += String.fromCharCode(((b & 0x1f) << 6) | (bytes[i + 1] & 0x3f));
      i += 2;
    } else if (b < 0xf0) {
      out += String.fromCharCode(
        ((b & 0x0f) << 12) | ((bytes[i + 1] & 0x3f) << 6) | (bytes[i + 2] & 0x3f)
      );
      i += 3;
    } else {
      var cp =
        ((b & 0x07) << 18) |
        ((bytes[i + 1] & 0x3f) << 12) |
        ((bytes[i + 2] & 0x3f) << 6) |
        (bytes[i + 3] & 0x3f);
      out += String.fromCodePoint(cp);
      i += 4;
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Sec-MS-GEC v2 令牌生成（移植 generate_sec_ms_gec_v2）
// ---------------------------------------------------------------------------

// 返回 [cs64Hex(16 大写), digestHex(64 大写)]。
function tokenHash(dataBytes) {
  var digest = customSha256Digest(dataBytes);
  var cs = cs64Digest(dataBytes, digest);
  return [
    (wordToHexLE(cs[0]) + wordToHexLE(cs[1])).toUpperCase(),
    bytesToHex(digest).toUpperCase(),
  ];
}

function generateSecMsGecV2(unixSeconds) {
  var ticks = unixSeconds + WIN_EPOCH;
  ticks -= ticks % 300; // 向下取整到 300 秒
  ticks *= 1e7; // 秒 → 100ns（Windows 文件时间单位）
  var strToHash = ticks.toFixed(0) + TRUSTED_CLIENT_TOKEN;
  var parts = tokenHash(asciiBytes(strToHash));
  return parts[0] + "-" + parts[1];
}

// ---------------------------------------------------------------------------
// 标准 SHA-256（仅用于自测压缩核心，见 tests/；令牌不使用它）
// ---------------------------------------------------------------------------

function standardSha256Hex(bytes) {
  var state = SHA256_INITIAL.slice();
  var bitLength = bytes.length * 8;
  var padded = bytes.slice();
  padded.push(0x80);
  while (padded.length % 64 !== 56) padded.push(0);
  var lb = [];
  var tmp = bitLength;
  for (var i = 7; i >= 0; i--) {
    lb[i] = tmp % 256;
    tmp = Math.floor(tmp / 256);
  }
  padded = padded.concat(lb);
  for (var offset = 0; offset < padded.length; offset += 64) {
    var words = [];
    for (i = 0; i < 16; i++) {
      var o = offset + i * 4;
      words.push(
        u32(
          (padded[o] << 24) |
            (padded[o + 1] << 16) |
            (padded[o + 2] << 8) |
            padded[o + 3]
        )
      );
    }
    expandSchedule(words, 16);
    var working = sha256Rounds(state, words, 0);
    for (var j = 0; j < 8; j++) state[j] = u32(state[j] + working[j]);
  }
  var out = [];
  for (i = 0; i < 8; i++) {
    out.push(
      (state[i] >>> 24) & 0xff,
      (state[i] >>> 16) & 0xff,
      (state[i] >>> 8) & 0xff,
      state[i] & 0xff
    );
  }
  return bytesToHex(out);
}

// ---------------------------------------------------------------------------
// 协议帧拼装（移植 protocol.py / communicate.py）
// ---------------------------------------------------------------------------

var DAY_NAMES = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
var MONTH_NAMES = [
  "Jan", "Feb", "Mar", "Apr", "May", "Jun",
  "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

function pad2(n) {
  return (n < 10 ? "0" : "") + n;
}

// JavaScript 风格 GMT 日期串（与 Python strftime 的格式逐字一致）。
function dateToString(date) {
  return (
    DAY_NAMES[date.getUTCDay()] +
    " " +
    MONTH_NAMES[date.getUTCMonth()] +
    " " +
    pad2(date.getUTCDate()) +
    " " +
    date.getUTCFullYear() +
    " " +
    pad2(date.getUTCHours()) +
    ":" +
    pad2(date.getUTCMinutes()) +
    ":" +
    pad2(date.getUTCSeconds()) +
    " GMT+0000 (Coordinated Universal Time)"
  );
}

function randomHex(byteCount, uppercase) {
  var hex = "";
  for (var i = 0; i < byteCount; i++) {
    var s = Math.floor(Math.random() * 256).toString(16);
    if (s.length < 2) s = "0" + s;
    hex += s;
  }
  return uppercase ? hex.toUpperCase() : hex;
}

// speech.config 帧（注意：这里的时间戳 *不带* 尾随 Z）。
function buildConfigFrame(dateStr) {
  return (
    "X-Timestamp:" + dateStr + "\r\n" +
    "Content-Type:application/json; charset=utf-8\r\n" +
    "Path:speech.config\r\n\r\n" +
    '{"context":{"synthesis":{"audio":{"metadataoptions":{' +
    '"sentenceBoundaryEnabled":"true","wordBoundaryEnabled":"false"},' +
    '"outputFormat":"' + OUTPUT_FORMAT + '"}}}}' +
    "\r\n"
  );
}

// SSML 中正文的 XML 转义（与 Python xml.sax.saxutils.escape 默认行为一致：
// 只转义 & < >，正文里引号无需转义）。
function escapeXml(text) {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

// 从音色名推导 xml:lang（如 zh-CN-XiaoxiaoNeural → zh-CN）。
function voiceLang(voice) {
  var m = /^([a-z]{2,3}-[A-Za-z]{2,})/.exec(voice);
  return m ? m[1] : "en-US";
}

function buildSsml(voice, rate, pitch, escapedText) {
  return (
    "<speak version='1.0' xmlns='http://www.w3.org/2001/10/synthesis' xml:lang='" +
    voiceLang(voice) +
    "'><voice name='" +
    voice +
    "'><prosody pitch='" +
    pitch +
    "' rate='" +
    rate +
    "' volume='+0%'>" +
    escapedText +
    "</prosody></voice></speak>"
  );
}

// ssml 帧（注意：这里的时间戳 *带* 尾随 Z —— 微软服务端的既有行为，
// edge-tts 源码注释称之为 "Microsoft Edge bug"，必须照抄）。
function buildSsmlFrame(requestId, dateStr, ssml) {
  return (
    "X-RequestId:" + requestId + "\r\n" +
    "Content-Type:application/ssml+xml\r\n" +
    "X-Timestamp:" + dateStr + "Z\r\n" +
    "Path:ssml\r\n\r\n" +
    ssml
  );
}

// ---------------------------------------------------------------------------
// 文本预处理（移植 text.py）
// ---------------------------------------------------------------------------

// 服务端不支持的控制字符替换为空格（保留 \t \n \r）。
function removeIncompatibleCharacters(text) {
  var out = "";
  for (var i = 0; i < text.length; i++) {
    var code = text.charCodeAt(i);
    if ((code >= 0 && code <= 8) || code === 11 || code === 12 || (code >= 14 && code <= 31)) {
      out += " ";
    } else {
      out += text[i];
    }
  }
  return out;
}

var SENTENCE_ENDERS = "。！？.!?；;…";

// 把文本切成每块 UTF-8 字节数 ≤ maxBytes 的片段，
// 切点优先选换行，其次句末标点，其次空格，最后才硬切（不切坏多字节字符）。
function splitText(text, maxBytes) {
  var chunks = [];
  var rest = text;
  while (utf8ByteLength(rest) > maxBytes) {
    // 先算出 maxBytes 内能容纳的最大字符数（按码点走，不切代理对）
    var byteCount = 0;
    var charCount = 0;
    while (charCount < rest.length) {
      var cp = rest.codePointAt(charCount);
      var cpBytes = cp < 0x80 ? 1 : cp < 0x800 ? 2 : cp < 0x10000 ? 3 : 4;
      if (byteCount + cpBytes > maxBytes) break;
      byteCount += cpBytes;
      charCount += cp > 0xffff ? 2 : 1;
    }
    if (charCount === 0) charCount = 1; // 兜底：至少前进一个字符
    var cut = -1;
    var window = rest.slice(0, charCount);
    var nl = window.lastIndexOf("\n");
    if (nl > 0) {
      cut = nl + 1;
    } else {
      var i;
      for (i = window.length - 1; i > 0; i--) {
        if (SENTENCE_ENDERS.indexOf(window[i]) >= 0) {
          cut = i + 1;
          break;
        }
      }
      if (cut < 0) {
        var sp = window.lastIndexOf(" ");
        if (sp > 0) cut = sp + 1;
      }
      if (cut < 0) cut = charCount;
    }
    chunks.push(rest.slice(0, cut));
    rest = rest.slice(cut);
  }
  if (rest.length > 0) chunks.push(rest);
  return chunks;
}

// ---------------------------------------------------------------------------
// 帧解析
// ---------------------------------------------------------------------------

// 解析二进制音频帧（纯函数，供单测）：
// 布局 = [2 字节大端帧头长度 N][帧头文本（以 \r\n 结尾）][音频字节]。
// 返回 { headers, path, contentType, audio }（audio 为字节数组）。
function parseBinaryFrameBytes(bytes) {
  if (bytes.length < 2) throw new Error("binary frame too short");
  var headerLength = (bytes[0] << 8) | bytes[1];
  if (headerLength + 2 > bytes.length) throw new Error("header length exceeds frame");
  var headerText = utf8Decode(bytes.slice(2, 2 + headerLength));
  var headers = {};
  var lines = headerText.split("\r\n");
  for (var i = 0; i < lines.length; i++) {
    var idx = lines[i].indexOf(":");
    if (idx > 0) headers[lines[i].slice(0, idx)] = lines[i].slice(idx + 1);
  }
  return {
    headers: headers,
    path: headers["Path"] || null,
    contentType: headers["Content-Type"] || null,
    audio: bytes.slice(2 + headerLength),
  };
}

// 解析文本帧的 Path（turn.start / response / audio.metadata / turn.end）。
function parseTextFramePath(text) {
  var end = text.indexOf("\r\n\r\n");
  var head = end >= 0 ? text.slice(0, end) : text;
  var lines = head.split("\r\n");
  for (var i = 0; i < lines.length; i++) {
    if (lines[i].indexOf("Path:") === 0) return lines[i].slice(5);
  }
  return null;
}

// ---------------------------------------------------------------------------
// WebSocket 合成（一块文本 = 一条连接，与 edge-tts 行为一致）
// ---------------------------------------------------------------------------

var CHROMIUM_MAJOR = CHROMIUM_FULL_VERSION.split(".")[0];

function makeWssHeaders() {
  return {
    Pragma: "no-cache",
    "Cache-Control": "no-cache",
    Origin: "chrome-extension://jdiccldimpdaibmpdkjnbmckianbfold",
    "Accept-Language": "en-US",
    "User-Agent":
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
      "(KHTML, like Gecko) Chrome/" + CHROMIUM_MAJOR + ".0.0.0 Safari/537.36 " +
      "Edg/" + CHROMIUM_MAJOR + ".0.0.0",
    Cookie: "muid=" + randomHex(16, true) + ";",
  };
}

// 合成一小块文本：成功回调 onSuccess(音频 $data 数组)，
// 失败回调 onError({type, message})。
// 未收到任何音频就断开/出错时，换新令牌自动重试一次
//（对应 edge-tts 收到 403 后校正时钟再重试的策略；
//  Bob 的错误对象拿不到服务端 Date，只能重签令牌，
//  因此请确保系统时钟准确）。
// v1.0.1 起带自诊断：全程帧轨迹（发了什么、服务端回了什么）会拼进
// 最终错误信息里，定位「连接通了但没音频」类问题时不用猜。
function synthesizeChunk(chunkText, options, onSuccess, onError) {
  var attempts = 0;
  var finished = false;
  var trace = [];

  function tr(msg) {
    trace.push(msg);
    try {
      $log.info("[edge-tts] " + msg);
    } catch (e) {}
  }

  function traceText() {
    var s = trace.join(" | ");
    return s.length > 900 ? s.slice(0, 900) + "…" : s;
  }

  function fail(type, message) {
    if (finished) return;
    finished = true;
    onError({ type: type, message: message + " || 轨迹: " + traceText() });
  }

  function attempt() {
    attempts++;
    var audioParts = [];
    var gotAudio = false;
    var settled = false;
    var connectId = randomHex(16, false);
    var gec = generateSecMsGecV2(Date.now() / 1000);
    var url =
      WSS_BASE_URL +
      "&ConnectionId=" + connectId +
      "&Sec-MS-GEC=" + gec +
      "&Sec-MS-GEC-Version=" + SEC_MS_GEC_VERSION;
    var socket;
    try {
      socket = $websocket.new({
        url: url,
        header: makeWssHeaders(),
        timeoutInterval: 30,
      });
    } catch (e) {
      fail("network", "无法创建 WebSocket 连接：" + e);
      return;
    }
    tr(
      "尝试" + attempts + " 连接已创建 voice=" + options.voice +
      " rate=" + options.rate + " pitch=" + options.pitch +
      " 文本=" + chunkText.slice(0, 30)
    );

    function settleError(type, message) {
      if (settled || finished) return;
      settled = true;
      try {
        socket.close({});
      } catch (e) {}
      if (!gotAudio && attempts < 2) {
        tr("无音频失败，重试: " + message);
        attempt();
      } else {
        fail(type, message);
      }
    }

    socket.listenOpen(function (s) {
      var now = new Date();
      var configFrame = buildConfigFrame(dateToString(now));
      var ssml = buildSsml(
        options.voice,
        options.rate,
        options.pitch,
        escapeXml(chunkText)
      );
      var ssmlFrame = buildSsmlFrame(connectId, dateToString(now), ssml);
      s.sendString(configFrame);
      s.sendString(ssmlFrame);
      tr("已发送 config(" + configFrame.length + "B) + ssml(" + ssmlFrame.length + "B)");
    });

    socket.listenReceiveString(function (s, str) {
      var path = parseTextFramePath(str);
      var sep = str.indexOf("\r\n\r\n");
      var body = sep >= 0 ? str.slice(sep + 4) : "";
      tr("文本帧 Path=" + path + (body ? " body=" + body.slice(0, 300) : ""));
      if (path !== "turn.end") return; // 其余文本帧只记录不处理
      if (settled || finished) return;
      if (audioParts.length === 0) {
        settleError("api", "合成结束但未收到任何音频数据");
        return;
      }
      settled = true;
      finished = true;
      try {
        s.close({});
      } catch (e) {}
      onSuccess(audioParts);
    });

    socket.listenReceiveData(function (s, data) {
      if (settled || finished) return;
      try {
        // 注意：Bob 经 $websocket 递进来的 $data 对象 .length 是 undefined
        //（v1.0.1 实测踩坑），不能直接用；先转成普通字节数组再解析，
        // 之后所有长度都取数组的 length。
        var bytes = data.toByteArray();
        if (!bytes || bytes.length < 2) {
          settleError("api", "收到过短的二进制帧");
          return;
        }
        var parsed = parseBinaryFrameBytes(bytes);
        tr(
          "二进制帧 Path=" + parsed.path + " CT=" + parsed.contentType +
          " 总长=" + bytes.length + " 音频=" + parsed.audio.length
        );
        if (parsed.path !== "audio") {
          settleError("api", "收到 Path 不是 audio 的二进制帧");
          return;
        }
        if (parsed.contentType === undefined || parsed.contentType === null) {
          if (parsed.audio.length === 0) return; // 流结束标记帧，忽略
          settleError("api", "二进制帧无 Content-Type 却带有数据");
          return;
        }
        if (parsed.contentType !== "audio/mpeg") {
          settleError("api", "意外的 Content-Type：" + parsed.contentType);
          return;
        }
        if (parsed.audio.length === 0) {
          settleError("api", "音频帧为空");
          return;
        }
        gotAudio = true;
        audioParts.push($data.fromByteArray(parsed.audio));
      } catch (e) {
        settleError("api", "解析二进制帧异常：" + (e && e.message ? e.message : e));
      }
    });

    socket.listenError(function (s, error) {
      tr("WS错误: " + (error && error.message ? error.message : "未知"));
      settleError(
        "network",
        "WebSocket 错误：" +
          (error && error.message ? error.message : "连接失败")
      );
    });

    socket.listenClose(function (s, code, reason) {
      tr("WS关闭 code=" + code + " reason=" + (reason || ""));
      if (settled || finished) return;
      if (gotAudio) {
        settled = true;
        fail("api", "连接在合成完成前关闭，音频不完整");
      } else {
        settleError(
          "network",
          "连接在收到音频前关闭" + (reason ? "：" + reason : "")
        );
      }
    });

    socket.open();
  }

  attempt();
}

// 顺序合成全部文本块并把音频拼成一个 $data（MP3 帧可直接拼接）。
function synthesizeAll(chunks, options, onSuccess, onError) {
  var allParts = [];
  var index = 0;
  function next() {
    if (index >= chunks.length) {
      if (allParts.length === 0) {
        onError({ type: "api", message: "未收到任何音频数据" });
        return;
      }
      var merged = $data.fromData(allParts[0]);
      for (var i = 1; i < allParts.length; i++) merged.appendData(allParts[i]);
      onSuccess(merged);
      return;
    }
    var chunk = chunks[index];
    index++;
    synthesizeChunk(
      chunk,
      options,
      function (parts) {
        for (var i = 0; i < parts.length; i++) allParts.push(parts[i]);
        next();
      },
      onError
    );
  }
  next();
}

// ---------------------------------------------------------------------------
// Bob 插件入口
// ---------------------------------------------------------------------------

function pickVoice(customVoice, voiceEn, voiceZh, lang) {
  if (customVoice) return customVoice;
  if (lang && /^en/.test(lang)) return voiceEn || "en-US-JennyNeural";
  return voiceZh || DEFAULT_VOICE;
}

// 语速跟音色走同一条分流：英文音色配英文语速，其余配中文语速。
// 判断依据是最终选中的音色名（en- 开头即英文路线），这样自定义音色
// 也能自动配上对应语速。分开的原因（Ethan）：中文读慢了难受，
// 英文读快了难受，一个全局语速必然顾此失彼。
function pickRate(voice, rateEn, rateZh) {
  return /^en[-_]/.test(voice || "") ? rateEn || "-25%" : rateZh || "+0%";
}

function readOptions(lang) {
  var custom = "";
  try {
    custom = ($option.customVoice || "").trim();
  } catch (e) {}
  var voiceEn = "";
  var voiceZh = "";
  try {
    voiceEn = $option.voiceEn || "";
  } catch (e) {}
  try {
    voiceZh = $option.voiceZh || "";
  } catch (e) {}
  // 按语言分流（Ethan 定稿）：英文走英文音色，其余（中文、中英混排、
  // 日文等）一律走中文音色兜底——晓晓能读英文（至多带口音），
  // 英文音色读中文则直接报错，所以兜底只能往中文这边倒。
  // 自定义音色非空时覆盖一切分流。
  var voice = pickVoice(custom, voiceEn, voiceZh, lang);
  var rateZh = "";
  var rateEn = "";
  try {
    rateZh = $option.rateZh || "";
  } catch (e) {}
  try {
    rateEn = $option.rateEn || "";
  } catch (e) {}
  var rate = pickRate(voice, rateEn, rateZh);
  if (!/^[+-]\d+(\.\d+)?%$/.test(rate)) rate = "+0%";
  var pitch = ($option.pitch || "").trim() || "+0Hz";
  if (!/^[+-]?\d+(\.\d+)?Hz$/.test(pitch)) pitch = "+0Hz";
  return { voice: voice, rate: rate, pitch: pitch };
}

function supportLanguages() {
  return [
    "zh-Hans", "zh-Hant", "yue", "en", "ja", "ko", "fr", "de", "es", "it",
    "pt", "ru", "ar", "hi", "th", "vi", "id", "ms", "nl", "pl", "tr", "uk",
    "sv", "da", "fi", "nb", "el", "cs", "ro", "hu", "bg", "hr", "sk", "sl",
    "et", "lv", "lt", "fa", "ur", "bn", "ta", "te", "ml", "mr", "gu", "kn",
    "pa", "my", "km", "lo", "ka", "kk", "uz", "az", "he", "fil",
  ];
}

function pluginTimeoutInterval() {
  return 120; // 长文本分块顺序合成，给足时间
}

function tts(query, completion) {
  var text = removeIncompatibleCharacters((query && query.text) || "");
  if (!text.trim()) {
    completion({ error: { type: "param", message: "朗读文本为空" } });
    return;
  }
  var options = readOptions(query && query.lang);
  var chunks = splitText(text, MAX_CHUNK_BYTES);
  synthesizeAll(
    chunks,
    options,
    function (merged) {
      completion({ result: { type: "base64", value: merged.toBase64() } });
    },
    function (err) {
      completion({
        error: {
          type: err.type || "unknown",
          message: err.message || "语音合成失败",
        },
      });
    }
  );
}

// 验证按钮：真实合成一句“你好”（无 lang，走中文兜底音色），通了才算通过。
function pluginValidate(completion) {
  var options = readOptions(null);
  synthesizeAll(
    ["你好"],
    options,
    function () {
      completion({ result: true });
    },
    function (err) {
      completion({
        result: false,
        error: {
          type: err.type || "network",
          message: err.message || "验证失败",
        },
      });
    }
  );
}

// 仅供 node 单测导出（Bob 的 JavaScriptCore 里没有 process/node，不会触发）。
if (
  typeof module !== "undefined" &&
  typeof process !== "undefined" &&
  process.versions &&
  process.versions.node
) {
  module.exports = {
    generateSecMsGecV2: generateSecMsGecV2,
    tokenHash: tokenHash,
    customSha256Digest: customSha256Digest,
    cs64Digest: cs64Digest,
    standardSha256Hex: standardSha256Hex,
    utf8Bytes: utf8Bytes,
    asciiBytes: asciiBytes,
    bytesToHex: bytesToHex,
    escapeXml: escapeXml,
    buildSsml: buildSsml,
    buildConfigFrame: buildConfigFrame,
    buildSsmlFrame: buildSsmlFrame,
    dateToString: dateToString,
    splitText: splitText,
    removeIncompatibleCharacters: removeIncompatibleCharacters,
    parseBinaryFrameBytes: parseBinaryFrameBytes,
    parseTextFramePath: parseTextFramePath,
    pickVoice: pickVoice,
    pickRate: pickRate,
  };
}
