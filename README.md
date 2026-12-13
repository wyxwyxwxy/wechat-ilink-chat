# WeChat iLink Chat · 网页版微信（Cloudflare Worker 版）

> 复刻自 [zynsync/Zyn-iLink-ChatBox](https://github.com/zynsync/Zyn-iLink-ChatBox)（Apache 2.0），感谢原作者 ZynSync。
> 本项目将其 Python 本地脚本重构为 **Cloudflare Worker 单文件架构**：前端 SPA + iLink API 代理 + KV 存储，全球边缘部署。

## ✨ 功能

- 🔐 **扫码连接微信**：基于微信官方 iLink（智联）接口，扫码即连
- 🟢 **一键微信授权登录**：微信内打开可直接唤起授权流程
- 💬 **实时收发消息**：轮询推送，文本消息双向收发
- 🤖 **AI 自动回复**：任意 OpenAI 兼容 API，自定义模型与人设
- 📱 **响应式界面**：桌面双栏、手机单栏，暗色玻璃拟态设计
- 🔒 **数据自持**：会话与消息只存自己的 Cloudflare KV，7 天自动过期

## ⚠️ 使用须知

- 连接后需**等微信好友先给你发一条消息**，拿到会话凭证（context_token）后才能回复对方——这是 iLink 协议本身的限制
- 仅供学习交流，请勿用于骚扰、营销等违规用途

## 🚀 部署

```bash
npm install -g wrangler
wrangler login
wrangler deploy
```

部署后在 Cloudflare Dashboard → Workers → ilink-chat → Settings → Domains & Routes 绑定自定义域名即可。

### 前置资源

`wrangler.toml` 已引用 KV 命名空间 `ilink-chat-kv`。新账户部署时先创建：

```bash
wrangler kv namespace create KV
```

并把输出的 `id` 填回 `wrangler.toml`。

## 📁 结构

```
src/
├── worker.js    # Worker 主程序（API + 前端 SPA，单文件）
├── qr.js        # qrcode-generator 1.4.4（MIT）ESM 封装
└── qrasset.js   # 上述库的 base64 内嵌版（用于 /qr.js 静态下发）
```

## 🔄 与原项目的差异

| | 原项目 | 本项目 |
|---|---|---|
| 运行形态 | Python 本地进程 | Cloudflare Worker（无服务器） |
| 消息推送 | 本地线程长轮询 | 浏览器 → Worker 短轮询（25s 长等待） |
| 存储 | 本地 JSON 文件 | Cloudflare KV |
| 媒体消息 | 下载/转码/缓存 | 识别类型并标注（暂不下载） |
| 密码系统 | 多用户+验证码 | 单用户会话（Cookie） |

## 📜 协议

Apache 2.0（继承原项目）
