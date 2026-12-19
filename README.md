# SCNet Lite Agent2API Provider

国家超算互联网（SCNet）的 Agent2API 原生 WASM 提供商插件。支持 Web Cookie、短信验证码、API Key 三种登录方式，提供模型目录、分模型免费额度、每日签到与会话自动续期。

> 这是独立社区插件，不代表 SCNet / 曙光官方，也不代表 Agent2API 官方。当前版本 `verified: true`：已使用真实 SCNet 账号 Cookie 完成 Web Cookie 登录、API Key 登录、模型目录、免费额度、签到状态与流式对话验证；短信验证码登录仍需真实手机号验收。

## 功能

- **Web Cookie 登录**：粘贴浏览器中的 SCNet Cookie 或 Token，自动换取模型 API Key；支持额度与签到。
- **短信验证码登录**：使用 SCNet 桌面客户端短信接口，走 Agent2API 原生 `login.sms.v1` 流程；支持额度与签到。
- **API Key 登录**：直接粘贴 `sk-…`，适合只需要对话与模型目录的场景；无平台会话，因此不提供额度与签到。
- **模型目录**：从 SCNet 模型接口读取实时目录，带静态兜底；免费额度通过 `usage.query` 的分模型窗口提供。
- **分模型免费额度**：读取 SCNet 免费额度统计，按模型聚合套餐，返回 `windows` / `quotaSources` / `totalLeft`，可用于 Agent2API 的额度圆环与限制器。
- **每日签到**：领取客户端活动券，幂等处理已领取项。
- **会话续期**：平台会话失效时通过 Cookie/Token 刷新，并通过账号 CAS 写回；API Key 账号直接使用所填 Key。
- **流式对话**：转发 OpenAI 兼容接口，支持 SSE 与非流式；自行解压 gzip / deflate / brotli；转发 usage 帧。
- **错误分类**：区分鉴权、额度、限流与瞬时错误，供宿主决策。

## 限制

- 不提供账号密码登录、本机客户端凭据导入、设备活动券、生图/改图。
- API Key 账号没有平台会话，无法查询额度或签到。
- 已开始向客户端输出后的 SSE 中途断流不会透明重放，避免重复文本；输出前的中断会按错误分类重试。
- 插件不读取本机文件系统；所有凭据只保存在 Agent2API 的账号 secret 中。

## 安装

### 从 GitHub 安装

在 Agent2API 中打开 **插件 → 更多操作 → 从 GitHub 仓库安装沙箱插件**，输入：

```text
BandieraRosa/scnet-lite-agent2api
```

或下载 Release 中的 `scnet-lite-agent2api-0.1.3-wasm32-unknown-unknown.zip`，通过 **从文件安装** 导入。

### 从源码构建

需要 Rust 与 `wasm32-unknown-unknown` 目标：

```bash
rustup target add wasm32-unknown-unknown
./build.sh
```

产物位于 `dist/scnet-lite-agent2api-0.1.3-wasm32-unknown-unknown.zip`。

## 使用

1. 安装插件后，在 **添加账号 → SCNet Lite** 选择登录方式。
2. Web Cookie 登录：浏览器登录 `https://www.scnet.cn`，按 F12 → Network 复制任意请求的完整 Cookie（或其中的 `Token` 值）粘贴。
3. 登录后到 **模型测试** 验证模型目录与对话；到账号/额度页查看免费额度。
4. 如需从旧的 `magpie-scnet-plus` 脚本插件迁移：先停用旧脚本插件，再安装本插件并重新添加账号；provider id 仍为 `scnet`，DSH 路由可保留。

## 权限

- 网络：`https://www.scnet.cn`、`https://api.scnet.cn`
- 能力：HTTP、账号 CAS/身份、模型目录、流式对话、登录表单、短信登录、签到、时钟/随机数/状态/锁/错误分类
- 不申请本机文件、设备指纹或桌面客户端读取能力。

## 许可与归属

- 本插件按 **AGPL-3.0-only** 发行，详见 [LICENSE](LICENSE)。
- 使用 [ProvidersPlugin/Agent2Providers](https://github.com/ProvidersPlugin/Agent2Providers) 的 `agent2api-wasm-sdk`（AGPL-3.0-only）。
- 部分协议实现参考并改编自 [1720609125/scnet-agent2api](https://github.com/1720609125/scnet-agent2api)（AGPL-3.0-only），已增加 Web Cookie 登录并调整为 Web Cookie / 短信 / API Key 三种方式；详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
- SCNet、超算互联网及相关标识归其权利人所有。

## 发布

- 包 ID：`scnet-lite-agent2api`
- Provider ID：`scnet`
- 版本：`0.1.3`
- Release 资产：`scnet-lite-agent2api-0.1.3-wasm32-unknown-unknown.zip`
- GitHub Topic：`agent2api-plugin`
