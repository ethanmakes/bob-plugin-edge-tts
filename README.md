# bob-plugin-edge-tts

给 macOS 翻译软件 [Bob](https://bobtranslate.com) 用的语音合成（TTS）插件，音源是微软 Edge TTS 免费朗读通道（即 Edge 浏览器「大声朗读」背后的服务）。不需要 Azure 密钥，不需要注册，联网即可用。

## 功能特点

- **免密钥**：走 Edge 免费通道，没有 API Key，也没有账号概念。
- **跟进现行协议**：实现了微软现行的 Sec-MS-GEC v2 令牌（不少同类插件还停在旧令牌上，已经用不了了）。
- **按语言自动分流音色与语速**：英文文本走英文音色（默认 Jenny，语速 -25%，适合听发音），中文、中英混排及其他语言走中文音色兜底（默认晓晓，语速 +0%）。不用手动切来切去。
- **长文本自动处理**：长段落按句末切分、逐块合成再拼接成一整段返回，不会截断。
- **自定义音色**：预置之外，可填任意 Edge 音色名覆盖。
- 输出 MP3（24kHz / 48kbps / 单声道），要求 Bob ≥ 1.8.0。

## 安装

1. 到本仓库的 [Releases](../../releases) 页面下载最新版的 `bob-edge-tts.bobplugin`。
2. 双击该文件，或把它拖进 Bob 的「偏好设置 → 插件」页面，完成安装。
3. 打开 Bob「偏好设置 → 翻译 → 服务」，把**语音合成**服务选为「Edge TTS 语音合成」并启用。
4. 建议点一次插件的「验证」按钮：它会真实合成一句「你好」，通过说明网络与令牌都正常。

之后在 Bob 里对任意文本点朗读按钮即可播放。

## 设置项

| 选项 | 类型 | 默认 | 说明 |
|---|---|---|---|
| 中文音色（兜底） | 下拉 | 晓晓 | 中文、中英混排及其他语言都走这个音色。中文音色能读英文（至多带口音），英文音色读中文会直接报错，所以兜底放在中文这边。 |
| 英文音色 | 下拉 | Jenny | 纯英文文本走这个音色。Jenny 是播音级标准美式发音；Aria 更生活化；Guy / Christopher 是男声。 |
| 自定义音色（覆盖） | 文本 | 空 | 填任意 Edge 音色名（如 `zh-CN-XiaohanNeural`、`ja-JP-NanamiNeural`）后，所有语言都以它为准，覆盖上方两个下拉；留空则按语言自动分流。语速按音色名自动配对（`en-` 开头用英文语速，其余用中文语速）。 |
| 中文语速 | 下拉 | +0% | 中文音色（含兜底路线）的语速，-50% ~ +100% 共 8 档。 |
| 英文语速 | 下拉 | -25% | 英文音色的语速。-25% 时弱读连读都还在，又听得清；-50% 非常慢，慎用。 |
| 音调 | 文本 | +0Hz | 中英文共用。格式如 `+5Hz`、`-2Hz`；格式不对自动回落 `+0Hz`。 |

### 预置音色

| 用途 | 音色 | 值 |
|---|---|---|
| 中文 | 晓晓（女声） | `zh-CN-XiaoxiaoNeural` |
| 中文 | 云希（男声） | `zh-CN-YunxiNeural` |
| 中文 | 云健（男声） | `zh-CN-YunjianNeural` |
| 中文 | 晓伊（女声） | `zh-CN-XiaoyiNeural` |
| 中文 | 云扬（男声） | `zh-CN-YunyangNeural` |
| 中文 | 晓辰（男声） | `zh-CN-XiaochenNeural` |
| 英文 | Jenny（美式女声） | `en-US-JennyNeural` |
| 英文 | Aria（美式女声） | `en-US-AriaNeural` |
| 英文 | Guy（美式男声） | `en-US-GuyNeural` |
| 英文 | Christopher（美式男声） | `en-US-ChristopherNeural` |

Edge 全量音色有数百个，预置只放常用的；其余（比如日文 Nanami `ja-JP-NanamiNeural`、Keita `ja-JP-KeitaNeural`）用「自定义音色」填全名即可，音色名可在 edge-tts 项目的 voices 列表里查。

## 已知限制

- **需联网**，且需要能直连微软 `speech.platform.bing.com`。
- Edge 免费通道**没有 SLA**：微软随时可能调整协议或限流。若某天突然全部报错，多半是服务端变更，需要跟着上游 edge-tts 更新本插件的令牌实现。
- **系统时钟要准**：令牌带时间成分，时钟偏差过大（超过几分钟）会被服务端拒绝（403）。请开系统自动同步时间。
- 音频是 Edge 朗读通道的固定规格（24kHz / 48kbps / 单声道 MP3），够听清，不适合做音频素材留存。

## 实现说明与致谢

- 协议与令牌实现移植自开源项目 [rany2/edge-tts](https://github.com/rany2/edge-tts) 7.4.2 的现行实现（`drm.py` / `protocol.py` / `communicate.py` / `text.py`），按 Bob 插件文档对接到 `$websocket` / `$data` / `$option` API。现行 Sec-MS-GEC v2 令牌的摘要不是标准 SHA-256，而是被混淆的定制摘要加一个 CS64 校验和；`main.js` 中为逐行移植，并已用原 Python 实现生成的参考向量逐字验证一致（见 `tests/`，`node tests/test.js` 可复跑）。
- 代码里包含一个随 Edge 浏览器公开分发的客户端标识常量（`TRUSTED_CLIENT_TOKEN`，所有 Edge TTS 开源客户端内置同一值），这不是任何人的密钥；本插件不涉及用户凭据。
- Bob 的插件体系本身参考了 JSBox 的设计，此处一并致谢。

## 文件

- `main.js` / `info.json` — 插件源码（跑在 Bob 的 JavaScriptCore 环境里，无构建步骤；打包就是把这两个文件 zip 后改名为 `.bobplugin`）
- `tests/` — 纯逻辑单测与 Python 原版参考向量
- `LICENSE` — GPL-3.0

## 许可证

GPL-3.0，见 [LICENSE](LICENSE)。
