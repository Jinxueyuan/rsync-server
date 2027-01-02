# 实时文件同步系统接口与通信协议规范（v1）

本文档定义 **Rust Cloudflare Worker 服务端**、**Web 容量看板** 与 **KMP + Compose Multiplatform 终端** 之间的统一 REST API 与 WebSocket 实时通信协议。所有文件同步相关接口均强制执行零知识端到端加密（Zero-Knowledge E2EE）。

---

## 1. 协议总览与通用约定

### 1.1 传输与编码规范

- **传输层**：全部接口强制使用 HTTPS（TLS 1.2+）与 WSS。
- **路径前缀**：所有 REST 与 WebSocket 接口统一挂载在 `/api/v1` 下（`https://<host>/api/v1/...` 与 `wss://<host>/api/v1/...`）。
- **内容类型**：除 R2 密文块二进制接口（`application/octet-stream`）外，请求与响应体均为 `application/json; charset=utf-8`。服务端不强制校验请求 `Content-Type`，密文块上传也不要求 `Content-Length`；客户端仍应按约定发送。
- **路由宽容度**：路径中重复斜杠与尾随斜杠可接受；路径存在但 method 不匹配返回 `404 not_found`（不是 405）。未知 JSON 字段被忽略。`204`/`304` 响应无 body。
- **时间戳**：所有时间字段均固定为 UTC **Unix 毫秒整数**（`int64`）。
- **主键 ID 格式**：所有实体主键统一采用带固定前缀的 **ULID**（26 位 Crockford Base32）：
  - 用户：`usr_<ULID>`
  - 会话：`ses_<ULID>`
  - 设备：`dev_<ULID>`
  - 空间：`vlt_<ULID>`
  - 文件：`fil_<ULID>`
  - 版本：`ver_<ULID>`

### 1.2 双端鉴权约定

| 客户端类型 | Access Token 载体 | Refresh Token 载体 | CSRF 防护 |
| --- | --- | --- | --- |
| **Web 看板** | Cookie `access_token`（`HttpOnly; Secure; SameSite=Lax; Path=/api/v1`） | Cookie `refresh_token`（`HttpOnly; Secure; SameSite=Lax; Path=/api/v1/auth`） | 所有非 GET 请求强制校验 `Origin` 等于服务域名 |
| **KMP 终端** | HTTP 请求头 `Authorization: Bearer <access_token>` | 请求体 JSON 字段 `refresh_token`（仅限 `/auth/refresh` 与 `/auth/logout`） | 无 Cookie，天然免疫 CSRF |

- **Origin/CSRF 规则**（scheme、host、port 全部比对）：`register`/`login` 携带 `Origin` 时必须与服务 origin 完全相同；Cookie 鉴权的非 GET 请求、以及携带 Cookie 的 `logout`/`refresh`，必须携带同 origin 的 `Origin`，缺失或不匹配返回 `403 forbidden`。
- **Web session 权限范围**：`platform == "web"` 的会话只能使用 auth 接口、dashboard 以及 `PATCH`/`DELETE /vaults/:vaultId`。同步数据面端点（创建 Vault、`key-envelope`、`sync-token`、blobs 上传/下载/missing、`commits`、`changes`、`versions`、`deleted`、`restore`、`history/purge`、`history/purge-status`、WebSocket）对 Web session 一律返回 `403 forbidden`，必须由 KMP 终端（`android`/`windows`）调用。
- **令牌有效期**：Access Token 900 秒；Refresh Token 与 session 为 30 天**绝对过期**，刷新轮换不延长到期时间，到期后必须重新登录。

### 1.3 端到端加密（E2EE）线缆格式约束

1. **零明文原则**：服务端拒绝接收明文文件路径与未加密密钥。所有 `encrypted_path`、`encrypted_meta`、`wrapped_vault_key` 均固定为无填充 `base64url` 编码的 AEAD 密文。
2. **算法固定值**：
   - 主密钥派生：`Argon2id`，推荐参数 `m_kib = 65536`、`t = 3`、`p = 1`、32 字节随机盐；服务端接受范围为 `m_kib` 16384..262144、`t` 2..5、`p` 1..4 且 `m_kib*t` ≤524288，超出返回 `400 bad_request`。
   - 子密钥派生（**HKDF-Expand-only，已部署线缆格式，不得更改**）：不做 HKDF-Extract、无 salt，`PRK := VaultKey`（32 字节 CSPRNG，本身均匀随机）；输出 32 字节等于 HashLen，每把子密钥一轮：`ContentKey = HMAC-SHA256(PRK, UTF8("sync.v1.content") || 0x01)`，`PathKey = HMAC-SHA256(PRK, UTF8("sync.v1.path") || 0x01)`，`PathMacKey = HMAC-SHA256(PRK, UTF8("sync.v1.path_mac") || 0x01)`。与 recovery KEK 的完整 HKDF（Extract+Expand，见 §1.3 第 8 点）不同。
   - 认证加密：`XChaCha20-Poly1305`（24 字节 CSPRNG Nonce + 16 字节 Tag）。
3. **密文块二进制格式**：`[version(1B)=0x01 | nonce(24B) | ciphertext | poly1305_tag(16B)]`，明文固定按 **2 MiB（2,097,152 字节）** 切块。服务端上传时校验首字节 `version == 0x01` 且总长度在 41..2,097,193 字节之间，不满足返回 `400 bad_request`。
4. **CAS 哈希与字节数口径**：协议中全部 `sha256` 均为完整密文块字节流的 SHA-256（小写 64 位十六进制）；`ciphertext_bytes` 为密文块总字节数。
5. **AAD 绑定规则**：
   - 内容块 AAD：`UTF8("sync.v1.chunk:") || UTF8(vault_id) || 0x00 || UTF8(file_id) || 0x00 || uint32_be(chunk_index)`
   - 路径密文 AAD：`UTF8("sync.v1.path:") || UTF8(vault_id) || 0x00 || UTF8(file_id)`；`encrypted_path`/`encrypted_meta` 线缆格式为 PathKey 加密的 `[0x01 | nonce(24) | ciphertext | tag(16)]` 后无填充 base64url，明文分别为规范化路径 UTF-8 与 meta JSON UTF-8
   - 元数据密文 AAD：`UTF8("sync.v1.meta:") || UTF8(vault_id) || 0x00 || UTF8(file_id)`
   - VaultKey 封装 AAD（`key_version >= 2` 强制）：`UTF8("sync.v1.vault-key-wrap:") || UTF8(vault_id) || 0x00 || UTF8(user_id) || 0x00 || uint64_be(key_version)`；Recovery Key 封装 AAD：`UTF8("sync.v1.recovery-key-wrap:") || UTF8(vault_id) || 0x00 || UTF8(user_id) || 0x00 || uint64_be(key_version)`。`key_version == 1` 的存量信封无 AAD（历史兼容）。`key_version` 是整信封 CAS 修订号（每次轮换 +1，范围 1..1000），不表示 VaultKey 更换；真 VaultKey 轮换（换钥重加密）尚未实现。
   - carried-wrap 例外：每次轮换只 fresh-wrap 持有秘密的一侧，另一侧逐字携带（carried），其 AAD 可保留旧 `key_version`，recovery carried wrap 甚至可为空 AAD；解封依次试当前版本递减至 2 的 AAD（recovery 侧另接受空 AAD，passphrase 侧不接受）。跨 vault/user 调包仍被 AEAD 发现；整信封回滚靠客户端本地单调 `key_version` pin 拦截，新设备无 pin 时信任首个信封。AAD 中 `user_id` 为 auth 响应 `user.id`，`vault_id` 由服务端分配。
6. **信封字段编码**：`kdf_salt` 32B、`wrapped_vault_key` 48B（32B 密文+16B tag）、`wrap_nonce` 24B，recovery 两字段同为 48/24B 且同有同无；全部无填充 base64url，**无** `0x01||nonce||` 前缀，nonce 为独立字段。
7. **Recovery Key 展示编码与 KEK**：`payload = 0x01 || rawKey(32B) || checksum(2B)`，`checksum = SHA-256(UTF8("sync.v1.recovery-key-checksum:") || 0x01 || rawKey)[0..2)`；展示为 Base32-RFC4648(payload) 共 56 字符、每 4 字符连字符分组。`KEK = HKDF-SHA256 完整 RFC 5869(IKM=rawKey, salt=32 字节全零, info=UTF8("sync.v1.recovery-kek"), L=32)`，与子密钥 Expand-only 明确区分；recovery wrap 为 `XChaCha20-Poly1305(KEK, VaultKey, recovery AAD, 24B nonce)`。
8. **路径盲索引**：明文路径经 UTF-8 NFC 规范化、正斜杠 `/` 分隔、去除首尾 `/` 后计算 `path_hash = hex_lower(HMAC-SHA256(PathMacKey, normalized_path))`。
9. **加密扩展元数据（`encrypted_meta`）**：必填字段，加密前的明文 JSON 固定为：
   ```json
   {
     "client_mtime_ms": 1798598400000,
     "plain_size_bytes": 4820,
     "chunk_plain_hashes": ["e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"]
   }
   ```
   `chunk_plain_hashes[i] = hex_lower(SHA256(chunk_i 明文))`，与 `chunks` 等长同序；空文件为空数组且 `chunks=[]`。建议在明文 JSON 中额外包含单调递增的 `"revision": <int64>`（或使用 `encrypted_meta` AAD 绑定版本号），以便客户端检测服务端元数据回滚攻击。

### 1.4 统一错误响应体与全局错误码

所有 `4xx` 与 `5xx` 响应固定返回如下结构：

```json
{
  "error": {
    "code": "stale_revision",
    "message": "expected base_revision 12, but remote is at 13",
    "details": {
      "current_revision": 13,
      "current_cursor": 482
    }
  }
}
```

| HTTP 状态码 | 错误码（`code`） | 触发条件与客户端确定性处理动作 |
| --- | --- | --- |
| `400` | `bad_request` | 字段缺失、参数越界、密文编码非法、哈希非 64 位小写十六进制 |
| `401` | `unauthorized` | 未携带凭证或 Access Token 已过期，客户端调用 `/api/v1/auth/refresh`；**例外**：登录失败也返回此码，此时不应触发 refresh，应提示凭据错误 |
| `401` | `session_revoked` | Refresh Token 已过期/被吊销，或普通请求对应的 session 已吊销/过期；客户端清除本地登录态并跳转登录页 |
| `403` | `forbidden` | Turnstile 校验失败或 `Origin` 校验不通过（scheme/host/port 须与服务一致）；他人 Vault 与不存在的 Vault 同样返回 `404`，不泄露存在性 |
| `403` | `email_not_verified` | 启用邮箱验证且账号未验证时登录（密码校验通过后才报）；客户端提示查收验证邮件 |
| `403` | `account_disabled` | 管理员禁用账号后任何已鉴权请求/登录/refresh |
| `403` | `registration_closed` | 服务端关闭开放注册或邮箱不在 `ALLOWED_EMAILS` 白名单内 |
| `403` | `step_up_required` | `PUT /vaults/:vaultId/key-envelope`、`POST /vaults/:vaultId/history/purge` 与 `DELETE /vaults/:vaultId` 要求近期密码二次验证（JWT `step_up_at` ≤ 600 秒；`refresh` 签发的 access token 不含 `step_up_at`）；客户端须引导用户输入密码调 `POST /api/v1/auth/step-up` 获取新令牌后重试 |
| `404` | `not_found` | Vault、文件、历史版本或密文块不存在 |
| `409` | `stale_revision` | 提交或恢复时 `base_revision` / `expected_revision` 落后；客户端拉取 `/changes` 并在本地解密执行三方合并与冲突副本处理 |
| `409` | `path_conflict` | commit upsert 或 restore 时 `path_hash` 命中其他活跃文件；`details` 含 `path_hash` 与 `conflicting_file_id`。restore 场景客户端在本地解密重命名并携带 `override_encrypted_path` 与 `override_path_hash` 重新提交 |
| `409` | `conflict` | 通用冲突：并发重复刷新（见 2.3）、密文块正在被 GC 回收时上传；客户端稍后重试 |
| `409` | `email_conflict` | 注册邮箱已存在 |
| `409` | `name_conflict` | 同一用户下 Vault 名已存在（创建或 PATCH 改名） |
| `409` | `missing_blobs` | `commit` 引用的密文块不存在或正在被 GC 回收（claim 中）；客户端依据 `details.missing` 列表补传后重试提交 |
| `410` | `cursor_expired` | `after_cursor` 早于 changelog 180 天保留窗口；客户端全量重同步 |
| `410` | `vault_deleted` | Vault 已删除（协调器墓碑）；客户端停止对该 Vault 的一切同步 |
| `413` | `quota_exceeded` | 账号总密文占用超出 `quota_bytes`；客户端暂停上传并提示用户清理历史版本（预留双重计数窗口可能误报，见 4.2，可稍后重试） |
| `429` | `rate_limited` | 触发接口限流；客户端严格按响应头 `Retry-After`（秒）等待后重试 |
| `500` | `internal_error` | 服务端内部错误（数据库、R2/DO 故障、密钥未配置等）；客户端退避重试，不要据此清除登录态 |

`details` 字段可选，多数错误不携带。携带时形状固定：`stale_revision` 为 `{current_revision, current_cursor}`；`path_conflict` 为 `{path_hash, conflicting_file_id}`；`missing_blobs` 为 `{missing: [hash...]}`；`quota_exceeded` 为 `{quota_bytes, used_bytes}`；`rate_limited` 为 `{retry_after}`（秒，同时有 `Retry-After` 响应头）。

服务端硬性限流（D1 固定窗口，窗口按 epoch 对齐，成功请求也计数，字段校验失败不计数；IPv6 按 /64 前缀分桶）：登录同一 IP 60 次/10 分钟（Turnstile 校验前计数，防放大）、同一 IP+邮箱 20 次/10 分钟、同一邮箱全局 100 次/小时；注册同一 IP 20 次/小时（Turnstile 前计数）；refresh 同一 IP 60 次/10 分钟；密码重置 `reset-password` 同一 IP 20 次/小时；管理端点 `/api/v1/admin/*` 同一 IP 60 次/10 分钟。所有 JSON 与错误响应统一携带 `Cache-Control: no-store`。
请求体上限逐端点：普通 JSON 256KiB；可选体接口（refresh/logout 等）16KiB；`commits` 16MiB；DO 接口（`blobs/missing`、`restore`、`history/purge` 等）64KiB。密码 ≥12 字符且 ≤1024 字节；chunk 引用上限为**每个 mutation** ≤8192（且序列化 `chunks_json` ≤600,000 字节）；单块 ≤2,097,193 字节；`encrypted_path` ≤8192 字符、`encrypted_meta` ≤65536 字符；`ciphertext_bytes` 必须严格等于所引用分块的真实密文总字节数（含重复分块）。超限或字节数不匹配返回 `400 bad_request`。

---

## 2. 认证与会话接口（Auth API）

### 2.1 用户注册

- **端点**：`POST /api/v1/auth/register`
- **鉴权**：公开（强制校验 Cloudflare Turnstile）

**请求体**：
```json
{
  "email": "user@example.com",
  "password": "LoginPassword123!",
  "turnstile_token": "0.xxx...",
  "device_id": "dev_01J...",
  "device_name": "Chrome on Windows",
  "platform": "web"
}
```
> 约束：`email` 大小写不敏感（服务端统一小写存储与比对），已存在返回 `409 email_conflict`。`password` 最小长度 12 字符、最大 1024 字节，仅用于账号认证，服务端使用 Web Crypto `PBKDF2-SHA256`（600,000 次迭代，按 Workers WebCrypto 上限以 100,000 次为一轮链式派生，存量哈希在登录成功时透明升级）存储，绝不参与 E2EE 密钥派生。`device_id` 必须为 `dev_<ULID>`；`device_name` 去除首尾空白后长度 1..128；`platform` 仅允许 `android`、`windows`、`web`，为登录时自报字段：`web` 会话被禁止访问数据面只是 cookie 会话隔离（防 XSS/CSRF 借用已签发的 web 会话），不是客户端身份证明，持有账号凭据者声明 `windows` 即可获得数据面权限；`device_id` 同理为账号内自报标识。Turnstile：token 缺失/为空返回 `400 bad_request`，校验失败返回 `403 forbidden`，服务端 secret 未配置返回 `500 internal_error`。

**响应（`201 Created`）**：
```json
{
  "user": {
    "id": "usr_01J...",
    "email": "user@example.com",
    "quota_bytes": 10737418240
  },
  "session_id": "ses_01J...",
  "access_token": "eyJhbGciOi...",
  "access_expires_in": 900,
  "refresh_token": "rt_..."
}
```
> 约束：当 `platform == "web"` 时，服务端通过 `Set-Cookie` 写入 `access_token` 与 `refresh_token`，响应体中 `access_token` 与 `refresh_token` 字段固定返回 `null`。

### 2.2 用户登录

- **端点**：`POST /api/v1/auth/login`
- **鉴权**：公开（强制校验 Cloudflare Turnstile）
- **请求体与响应（`200 OK`）**：结构与 `2.1` 完全一致。凭据错误（邮箱不存在或密码不对）统一返回 `401 unauthorized`，客户端不要据此触发 refresh。

### 2.3 刷新令牌（强制轮换）

- **端点**：`POST /api/v1/auth/refresh`
- **请求体**：KMP 终端传入 `{"refresh_token": "rt_..."}`；Web 端发送空对象 `{}`（服务端从 Cookie 读取）。
- **响应（`200 OK`）**：
```json
{
  "session_id": "ses_01J...",
  "access_token": "eyJhbGciOi...",
  "access_expires_in": 900,
  "refresh_token": "rt_new..."
}
```
> 约束：刷新成功后旧 `refresh_token` 立即失效；若服务端检测到已轮换的旧令牌被重放，吊销该 `session_id` 并返回 `401 session_revoked`。
> 并发例外：两个并发刷新使用同一令牌时只有一个成功；输家（包括轮换后 3 秒宽限窗口内才开始处理的重复请求）返回 `409 conflict` 且不吊销会话，客户端应改用最新令牌重试，不要把 409 当作登录失效。客户端仍应做单飞（single-flight）刷新，避免无谓并发。
> 有效期：refresh/session 30 天绝对过期，轮换不延长。Web 端刷新响应中 `access_token` 与 `refresh_token` 同样为 `null`（经 Cookie 下发）。缺失 refresh token 返回 `401 session_revoked`。

### 2.4 退出登录与设备会话管理

- `POST /api/v1/auth/logout`：吊销当前会话并清除 Cookie，返回 `204 No Content`。携带 Cookie 时必须通过同源 Origin 校验（见 1.2）。
- `GET /api/v1/auth/sessions`：返回当前用户未吊销且未过期的会话，按 `last_active_at` 倒序，最多 100 条（无分页）。`last_active_at` 只在登录与 refresh 时更新：
```json
{
  "sessions": [
    {
      "id": "ses_01J...",
      "device_id": "dev_01J...",
      "device_name": "Pixel 9 Pro",
      "platform": "android",
      "last_active_at": 1798598400000,
      "created_at": 1798000000000,
      "is_current": false,
      "security_event": null
    }
  ]
}
```
- `DELETE /api/v1/auth/sessions/:sessionId`：远程吊销指定设备会话（使其无法再刷新令牌并立即以 `4401` 断开该会话的活跃 WebSocket），返回 `204 No Content`。
- `POST /api/v1/auth/step-up`（需有效登录态，Web Cookie 须携带同源 `Origin`）：请求体 `{"password": "..."}`，重新校验账号登录密码（IP 30 次/10 分钟、用户 15 次/10 分钟限流）。校验通过后签发携带当前 `step_up_at` 的新 access token（有效期 600 秒内可用于密钥信封轮换、历史清理与删库），返回 `200 {"access_token": "..." | null, "access_expires_in": 900, "step_up_expires_in": 600}`（Web 会话体中为 `null` 并刷新 `HttpOnly` `access_token` Cookie）；密码错误返回 `401 unauthorized`。

---

### 2.5 公开配置、健康检查与管理端点

- **`GET /api/v1/config`**（无需鉴权）：返回 `{"turnstile_site_key": "<site key>" | null, "email_verification_enabled": bool, "registration_enabled": bool}`。部署者把 site key 配在 Worker var `TURNSTILE_SITE_KEY`（公开值），客户端运行时拉取渲染 Turnstile widget。`turnstile_site_key: null` 只表示部署者未配 var，**不等于** Turnstile 已关闭（服务端仍强制校验，本地 bypass 部署接受占位 token）；客户端不应长期缓存 config，登录/注册前拉取。
- **`GET /api/v1/health`**（无需鉴权）：`{status, db, version}`，D1 不可达时 `503`。
- **管理端点**（部署者 `ADMIN_TOKEN` secret 启用，须 ≥32 字节，未配置或长度不足返回 `404`，`Authorization: Bearer <ADMIN_TOKEN>`，带 60 次/10 分钟 IP 限流）：`GET /api/v1/admin/stats`、`GET /api/v1/admin/users`、`PATCH /api/v1/admin/users/:userId`（`{quota_bytes, disabled}`，禁用吊销全部 session 并阻止 login/refresh，登录返回 `403 account_disabled`）、`GET /api/v1/admin/export?after_user_id=<usr_...>&limit=1..500`（D1 元数据分页 JSON，默认 `limit=100`，返回 `{exported_at, has_more, next_after_user_id, users, vaults, sessions}`，不含 R2 密文块）。

### 2.6 邮箱验证与密码重置（部署者配置邮件后启用）

部署者配置 `BREVO_API_KEY` 或 `RESEND_API_KEY` 与 `EMAIL_FROM`（secret/vars）后启用；未配置时注册直接可用、忘记密码接口恒返回通用成功（不发送邮件），保持自托管零配置。注册访问控制可通过 `ALLOW_REGISTRATION` 与 `ALLOWED_EMAILS` 配置（受限时返回 `403 registration_closed`）。token 为 32 字节随机值，服务端只存 SHA-256 哈希，一次性消费。若注册时验证邮件投递失败，服务端自动回滚未验证账号。

- **注册**：启用邮件时 `POST /api/v1/auth/register` 返回 `201 {"status":"verification_required"}`（非错误码，不签发 session，客户端不得存 token），验证邮件链接为 `{origin}/verify-email?token=...`（24 小时有效）。未验证账号登录返回 `403 email_not_verified`（密码校验通过后才报）。
- **`POST /api/v1/auth/verify-email`** `{token}` → `200 {"status":"verified"}`（IP 30 次/小时限流）；无效/过期/已用 `400`。
- **`POST /api/v1/auth/resend-verification`** `{email}` → 恒 `200 {"status":"ok"}`（IP 10 次/小时、邮箱 5 次/小时限流），不泄露账号存在性。
- **`POST /api/v1/auth/forgot-password`** `{email, turnstile_token}` → 恒 `200 {"status":"ok"}`，重置链接 `{origin}/reset-password?token=...`（1 小时有效）。
- **`POST /api/v1/auth/reset-password`** `{token, password}` → `200 {"status":"password_reset"}`，自动补写 `email_verified_at`（通过收件箱链接已证明邮箱归属），同时吊销该用户全部 session 并批量断开其 WebSocket。重置的是登录密码，不影响 E2EE 主口令与 VaultKey。
- **refresh 重放标记**：检测到已轮换 refresh token 重放并吊销 session 时，服务端立即以 `4401` 断开该 session 在各 Vault 的活跃 WebSocket，并将该 session 的 `security_event` 置为 `refresh_replay_revoked`，`GET /auth/sessions` 返回该字段供客户端提示异常。

---

## 3. Vault、密钥信封与看板统计接口

### 3.1 获取分 Vault 容量看板汇总（直读 D1）

响应带 `ETag`（payload 哈希）；客户端轮询时携带 `If-None-Match` 做**精确匹配**，无变化时服务端返回 `304` 无 body。`vaults` 数组最多返回 200 个 Vault，但 `total_*` 汇总覆盖该用户全部 Vault。每个 Vault 含 `created_at` 字段；`last_synced_at` 未同步过时为 `null`。

- **端点**：`GET /api/v1/dashboard/vaults`
- **鉴权**：必需

**响应（`200 OK`）**：
```json
{
  "total_used_bytes": 1610612736,
  "total_current_bytes": 1207959552,
  "total_history_bytes": 385875968,
  "total_reclaiming_bytes": 16777216,
  "quota_bytes": 10737418240,
  "vaults": [
    {
      "id": "vlt_01J...",
      "name": "工作文档",
      "key_version": 1,
      "used_bytes": 1073741824,
      "current_bytes": 805306368,
      "history_bytes": 251658240,
      "reclaiming_bytes": 16777216,
      "file_count": 412,
      "version_count": 1286,
      "retention_days": 30,
      "max_versions": 30,
      "last_synced_at": 1798598400000,
      "created_at": 1798000000000
    }
  ]
}
```

### 3.2 创建加密 Vault（仅由 KMP 终端调用）

- **端点**：`POST /api/v1/vaults`
- **鉴权**：必需（强制携带完整 `key_envelope`）；Web session 返回 `403`（见 1.2）。`key_envelope` 约束：`kdf_salt` 解码后恰 32 字节、`wrapped_vault_key` 恰 48 字节、`wrap_nonce` 恰 24 字节、`key_version` 1..1000、Argon2 参数范围见 1.3。Vault 名同用户下唯一，冲突返回 `409 name_conflict`。

**请求体**：
```json
{
  "name": "个人笔记",
  "retention_days": 30,
  "max_versions": 30,
  "key_envelope": {
    "kdf_algorithm": "argon2id",
    "kdf_salt": "base64url_32_bytes...",
    "kdf_params": {
      "m_kib": 65536,
      "t": 3,
      "p": 1
    },
    "wrapped_vault_key": "base64url_ciphertext_with_tag...",
    "wrap_nonce": "base64url_24_bytes...",
    "key_version": 1,
    "recovery_wrapped_vault_key": "base64url_ciphertext_with_tag...",
    "recovery_wrap_nonce": "base64url_24_bytes..."
  }
}
```
> `recovery_wrapped_vault_key`/`recovery_wrap_nonce` 为可选字段：创建 Vault 时客户端用 Recovery Key 封装同一 VaultKey 后一并提交（两者同有或同无，分别解码 48/24 字节），丢主口令时凭 Recovery Key 解封。未提交时响应不含这两字段。

**密钥轮换**：`PUT /api/v1/vaults/:vaultId/key-envelope`（仅 KMP 终端，要求 `step_up_required`），请求体 `{expected_key_version, key_envelope, allow_clear_recovery?: false}`，整信封替换：若当前已存 recovery 信封，省略 recovery 字段默认返回 `400 bad_request`（防止客户端误清空恢复密钥），必须显式传 `allow_clear_recovery: true` 才允许清除；保留恢复密钥时须 fresh-wrap 或逐字携带。要求 `key_envelope.key_version == expected_key_version + 1`，否则 `400 bad_request`；CAS 不匹配（当前版本 ≠ expected）返回 `409 conflict`。成功返回 `200` 与新信封。`POST /vaults` 服务端接受 `key_version` 1..1000 任意值，但因 `vault_id` 服务端分配、创建时算不出 AAD，协议创建序列固定为：POST v1 信封（含 recovery、空 AAD）→ GET 核验 recovery 落库逐字一致 → PUT CAS 升 v2（fresh AAD 封装）。轮换场景：改主口令（同 VaultKey 换 MasterKey 重新封装）、登记/更换 Recovery Key；真 VaultKey 更换与双钥过渡尚未实现。`key_version >= 2` 的 fresh 封装必须使用 §1.3 的 AAD 绑定（carried 例外见 §1.3）。

**响应（`201 Created`）**：返回新建的 Vault 元数据对象（含 `id` 与 `created_at`）。

### 3.3 获取 Vault 密钥信封

- **端点**：`GET /api/v1/vaults/:vaultId/key-envelope`
- **鉴权**：必需（仅 KMP 终端用于新设备解锁，Web session 返回 `403`）

**响应（`200 OK`）**：
```json
{
  "vault_id": "vlt_01J...",
  "key_envelope": {
    "kdf_algorithm": "argon2id",
    "kdf_salt": "base64url_32_bytes...",
    "kdf_params": {
      "m_kib": 65536,
      "t": 3,
      "p": 1
    },
    "wrapped_vault_key": "base64url_ciphertext_with_tag...",
    "wrap_nonce": "base64url_24_bytes...",
    "key_version": 1
  }
}
```

### 3.4 更新、删除 Vault 与签发同步令牌

- `PATCH /api/v1/vaults/:vaultId`：修改 `name`、`retention_days`（范围 `1..3650`）、`max_versions`（范围 `1..1000`），返回 `200 OK`。
- `DELETE /api/v1/vaults/:vaultId`：要求近期密码二次验证（`step_up_required`，`step_up_at` ≤600 秒，需调 `POST /api/v1/auth/step-up`）。服务端先通知 DO 写入墓碑、断开所有连接（close code `1000`）并启动后台分批清理 R2 密文块，确认 DO 落盘后再在 D1 标记 `deleted_at` 并清理配额预留，返回 `202 Accepted`（DO 不可达时 fail-closed 返回 `500`）。
- `POST /api/v1/vaults/:vaultId/sync-token`：签发短期 WebSocket 同步令牌：
```json
{
  "vault_id": "vlt_01J...",
  "sync_token": "eyJhbGciOi...",
  "expires_in": 120,
  "socket_auth_seconds": 900,
  "ws_url": "wss://sync.example.com/api/v1/vaults/vlt_01J.../ws"
}
```
> `expires_in` 默认 120 秒，服务端 env 覆盖时钳制在 30..3600；`socket_auth_seconds` 默认 900，钳制在 60..86400。`ws_url` 的 scheme 随请求协议（HTTPS 请求为 `wss://`）。Web session 调用本接口返回 `403`。

---

## 4. 文件同步与 CAS 密文块传输接口

### 4.1 批量查询远端缺失密文块

- **端点**：`POST /api/v1/vaults/:vaultId/blobs/missing`
- **鉴权**：必需
- **限制**：`hashes` 数组长度固定 `1..200`。注意：查询不续期未引用 blob 的 GC 宽限（见 4.2），只有重新上传才重置。

**请求体**：
```json
{
  "hashes": [
    "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
  ]
}
```

**响应（`200 OK`）**：
```json
{
  "missing": [
    "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
  ]
}
```

### 4.2 流式上传单个密文块（直写 R2）

- **端点**：`PUT /api/v1/vaults/:vaultId/blobs/:ciphertextSha256`
- **鉴权**：必需
- **请求头**：
  - `Content-Type: application/octet-stream`
  - `Content-Length: <bytes>`（单块上限固定 `2,097,193` 字节，即 2 MiB 明文 + 41 字节加密头尾封装）
- **服务端行为**：校验密文块格式（`version == 0x01`、长度 41..2,097,193 字节）与请求体 `sha256 == ciphertextSha256`（不一致返回 `400 bad_request` 且不落盘），将请求体写入 R2 对象 `vaults/{vaultId}/{ciphertextSha256}`，并在 DO 中登记块存在（若已存在则幂等返回 `200 OK` 且跳过配额校验；块正在被 GC 回收时返回 `409 conflict`，客户端稍后重试）。
- **配额预留**：新块上传先原子预留配额（并发上传不会超卖）。DO 统计回写 D1 时立即清理已结清预留（兜底 TTL 300 秒），避免批量上传期间长时间双重计数。
- **未引用宽限（重要）**：新登记且从未被版本引用的在途上传 blob（`ever_referenced = 0`）享有 **1800 秒（30 分钟）** 上传宽限，避免大文件慢速分块上传中途被 GC 误删；曾被引用但被清理/覆盖后归零的历史孤儿块（`ever_referenced = 1`）适用 **120 秒** 宽限期。超时未 commit 的块被回收后，commit 返回 `missing_blobs`，客户端按 `details.missing` 补传再重试即可。
- **响应（`201 Created` / `200 OK`）**：
```json
{
  "hash": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
  "size_bytes": 2097193
}
```

### 4.3 流式下载单个密文块（直读 R2）

- **端点**：`GET /api/v1/vaults/:vaultId/blobs/:ciphertextSha256`
- **鉴权**：必需
- **服务端行为**：在 DO 登记 180 秒下载租约（防止并发 GC 误删），直接从 R2 流式返回密文块字节流，响应头携带 `Cache-Control: private, immutable, max-age=31536000`。
- **客户端行为**：接收完成后校验 SHA-256 等于路径参数，再用 `ContentKey` 与对应 AAD 执行 `XChaCha20-Poly1305` 解密。

### 4.4 提交密文元数据变更（乐观锁 Commit）

- **端点**：`POST /api/v1/vaults/:vaultId/commits`
- **鉴权**：必需
- **限制**：`mutations` 数组长度固定 `1..50`，请求体上限 16MiB；每个 mutation 的 `chunks` ≤8192（且序列化 `chunks_json` ≤600,000 字节），`ciphertext_bytes` 必须严格等于所引用分块的真实密文总字节数（含重复引用，不一致返回 `400 bad_request`）。新建文件时 `base_revision` 必须传 `0`，否则返回 `400 bad_request`；对已删除文件重复发送 `delete` 返回 `409 conflict`。请求体 `device_id` 必须与登录 session 的 device 一致，否则返回 `403 forbidden`。
- **原子性与幂等性**：同一 commit 内重复 `file_id` 的 mutation 按顺序生效（后者看到前者的 revision）；任一 mutation 失败则整个事务回滚，不产生部分提交。客户端可携带可选 `idempotency_key`（1..128 字符，按 `device_id` 隔离，保留 10 分钟），网络超时重试携带相同 key 与相同 `mutations` 时服务端直接返回原提交结果，避免误触发 `409 stale_revision`；若复用相同 key 但 `mutations` 载荷不同，服务端校验请求哈希不匹配并返回 `409 conflict`。

**请求体**：
```json
{
  "device_id": "dev_01J...",
  "idempotency_key": "01J...optional-client-retry-key",
  "mutations": [
    {
      "op": "upsert",
      "file_id": "fil_01J...",
      "base_revision": 4,
      "encrypted_path": "base64url_aead_path...",
      "path_hash": "a1b2c3d4e5f6...",
      "encrypted_meta": "base64url_aead_meta...",
      "ciphertext_bytes": 4912,
      "chunks": ["9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"]
    },
    {
      "op": "delete",
      "file_id": "fil_01K...",
      "base_revision": 2
    }
  ]
}
```

**响应（`200 OK`）**：
```json
{
  "cursor": 483,
  "results": [
    {
      "file_id": "fil_01J...",
      "version_id": "ver_01J5",
      "revision": 5,
      "status": "committed"
    },
    {
      "file_id": "fil_01K...",
      "version_id": "ver_01K3",
      "revision": 3,
      "status": "deleted"
    }
  ]
}
```
> 副作用：事务提交成功后，DO **先**向该 Vault 其他设备在线 WebSocket 连接广播 `cursor_advanced`（按 `device_id` 排除，同设备所有连接都不收），**再**返回 HTTP `200`；并置 `vault_meta.stats_dirty = 1`，统计回写 D1 为 5 秒防抖 + 30 秒最大等待。
> 语义细节：upsert 撞其他活跃文件的 `path_hash` 返回 `409 path_conflict`（details 含 `path_hash`/`conflicting_file_id`）。对已删除文件再次 delete 会再生成一个墓碑版本并推进 revision/cursor；对已删除文件 upsert 直接复活（无需走 restore）。引用正在被 GC 回收（claim 中）的 blob 返回 `409 missing_blobs`。
>
> **版本合并（Coalescing）**：upsert 时若当前版本非墓碑、由同一 `device_id` 创建、且距上一版本创建时间 ≤300 秒，则被取代的版本行被删除，只保留最新版本；持续在窗口内编辑会链式合并。中间版本不可恢复，`versions` 列表中 revision 会跳号。跨设备编辑或间隔超过 300 秒不合并。

### 4.5 拉取增量游标变更日志

- **端点**：`GET /api/v1/vaults/:vaultId/changes?after_cursor=<int64>&limit=<1..200>`
- **鉴权**：必需（默认 `limit = 100`）

**响应（`200 OK`）**：
```json
{
  "latest_cursor": 483,
  "has_more": false,
  "changes": [
    {
      "cursor": 483,
      "op": "upsert",
      "file_id": "fil_01J...",
      "version_id": "ver_01J5",
      "revision": 5,
      "encrypted_path": "base64url_aead_path...",
      "path_hash": "a1b2c3d4e5f6...",
      "encrypted_meta": "base64url_aead_meta...",
      "ciphertext_bytes": 4912,
      "chunks": ["9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"],
      "deleted_at": null,
      "updated_at": 1798598412000
    }
  ]
}
```
> `op` 枚举为 `upsert` / `delete` / `restore`。`delete` 载荷为删除前文件快照（`encrypted_path`/`path_hash`/`encrypted_meta`/`ciphertext_bytes` 为删除前的值），`chunks` 固定为 `[]`，`deleted_at` 为删除变更时间。
> `latest_cursor` 返回服务端真实最新游标：若客户端 `after_cursor` 大于它，说明游标超前（Vault 重建等分叉场景），客户端应做全量重同步。
> changelog 每条带完整元数据快照，保留 180 天；超过保留窗口的条目被删除，`after_cursor` 落后于保留窗口的客户端收到 `410 cursor_expired`，必须全量重同步；全量重同步从 `after_cursor=0` 拉取豁免过期检查、不会返回 `410`，但只返回保留窗口内的条目，窗口外已删文件不会出现，客户端全量重放时对本地多出的文件须保守保留、不得据缺席删除。版本被 purge（含自动保留清理与 `deleted_only`）后，对应 changelog 快照字段在库中置 SQL NULL，changes 响应中 `encrypted_path`/`path_hash`/`encrypted_meta`/`ciphertext_bytes`/`chunks` 均为 null（`chunks` 为 null 而非空数组），只保留 `file_id`/`op`/`revision`/`deleted_at` 供迟到客户端应用变更；同设备 5 分钟合并（coalesce）覆盖旧版本时，被覆盖旧版本的 changelog 快照字段同样置为 SQL NULL。下载租约只对仍被现存版本引用、或仍在宽限期内（在途上传 1800 秒 / 历史孤儿 120 秒）的密文块发放；已 purge 且过宽限期的 hash 不能再租约保活。

### 4.6 分页拉取当前活跃文件全量快照（Snapshot）

- **端点**：`GET /api/v1/vaults/:vaultId/snapshot?after_file_id=<fileId>&limit=<1..200>`
- **鉴权**：必需（仅 KMP 终端，默认 `limit = 100`）
- **用途**：用于新设备首次同步或收到 `410 cursor_expired` 后的全量重同步，直接分页读取 `files` 表当前活跃文件（不含已软删除文件），避免从 `after_cursor=0` 重放全部历史 changelog。客户端在分页期间若发现 `snapshot_cursor` 推进，完成快照拉取后以第一页记录的 `snapshot_cursor` 为起点继续拉取 `/changes` 即可无缝追平。

**响应（`200 OK`）**：
```json
{
  "snapshot_cursor": 483,
  "has_more": false,
  "next_after_file_id": null,
  "files": [
    {
      "file_id": "fil_01J...",
      "version_id": "ver_01J5",
      "revision": 5,
      "encrypted_path": "base64url_aead_path...",
      "path_hash": "a1b2c3d4e5f6...",
      "encrypted_meta": "base64url_aead_meta...",
      "ciphertext_bytes": 4912,
      "chunks": ["9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"],
      "updated_at": 1798598412000
    }
  ]
}
```

---

## 5. 版本历史、恢复与清理接口

### 5.1 分页查询单文件历史版本

- **端点**：`GET /api/v1/vaults/:vaultId/files/:fileId/versions?before_revision=<int64>&limit=<1..100>`
- **鉴权**：必需（默认 `limit = 20`）

**响应（`200 OK`）**：
```json
{
  "file_id": "fil_01J...",
  "current_version_id": "ver_01J5",
  "has_more": true,
  "versions": [
    {
      "version_id": "ver_01J5",
      "revision": 5,
      "encrypted_path": "base64url_aead_path...",
      "encrypted_meta": "base64url_aead_meta...",
      "ciphertext_bytes": 4912,
      "device_id": "dev_01J...",
      "is_deleted": false,
      "is_current": true,
      "created_at": 1798598412000
    }
  ]
}
```
> 因 coalescing（见 4.4），revision 可能跳号，缺失的中间版本不可恢复。

### 5.2 分页查询回收站（已软删除文件）

- **端点**：`GET /api/v1/vaults/:vaultId/deleted?before_deleted_at=<int64>&before_file_id=<fileId>&limit=<1..100>`
- **鉴权**：必需（默认 `limit = 50`）。排序为 `deleted_at DESC, file_id DESC`；翻页时把上一页最后一项的 `deleted_at` 与 `file_id` 分别作为 `before_deleted_at` 与 `before_file_id` 传入（复合游标，避免同毫秒删除漏项）。已删除文件的最后内容版本受清理保护（见 5.4/5.6），回收站条目保持可恢复。

**响应（`200 OK`）**：
```json
{
  "has_more": false,
  "items": [
    {
      "file_id": "fil_01K...",
      "last_content_version_id": "ver_01K2",
      "current_revision": 3,
      "encrypted_path": "base64url_aead_path...",
      "encrypted_meta": "base64url_aead_meta...",
      "ciphertext_bytes": 8192,
      "deleted_at": 1798598412000
    }
  ]
}
```

### 5.3 恢复历史版本或已删除文件

- **端点**：`POST /api/v1/vaults/:vaultId/files/:fileId/restore`
- **鉴权**：必需

**请求体**：
```json
{
  "target_version_id": "ver_01J4",
  "expected_revision": 5,
  "override_encrypted_path": null,
  "override_path_hash": null,
  "device_id": "dev_01J..."
}
```
> 约束：`override_encrypted_path` 与 `override_path_hash` 必须成对提供（同为 null 或同为非空），只给一个返回 `400`。path 冲突检查适用于所有 restore（不限于恢复已删除文件）：目标版本 `path_hash`（或 override 后的）命中其他活跃文件时返回 `409 path_conflict`，客户端在本地解密重命名并重新加密后带 override 重新调用。恢复墓碑版本返回 `400 bad_request`；恢复当前版本本身允许（生成一个内容相同的新版本）。请求体 `device_id` 必须与登录 session 的 device 一致，否则 `403`。

**响应（`200 OK`）**：
```json
{
  "file_id": "fil_01J...",
  "restored_from_version_id": "ver_01J4",
  "new_version_id": "ver_01J6",
  "new_revision": 6,
  "cursor": 484
}
```

### 5.4 版本历史清理与空间预估

- **端点**：`POST /api/v1/vaults/:vaultId/history/purge`
- **鉴权**：必需

**请求体**：
```json
{
  "mode": "older_than_days",
  "days": 30,
  "keep_count": null,
  "file_id": null,
  "version_ids": null,
  "dry_run": true
}
```

| `mode` 取值 | 必填参数 | 清理范围 | 调用方 |
| --- | --- | --- | --- |
| `all_history` | 无 | 清理全 Vault 除当前最新版本外的全部历史版本 | KMP 终端 / Web 看板 |
| `older_than_days` | `days`（1..36500） | 清理早于 `now - days * 86400000` 的非当前历史版本 | KMP 终端 / Web 看板 |
| `keep_latest` | `keep_count`（`>= 0` 整数） | 每个文件仅保留最近 `keep_count` 个历史版本 | KMP 终端 / Web 看板 |
| `deleted_only` | 无 | 彻底清空回收站中全部软删除文件及其所有历史版本 | KMP 终端 / Web 看板 |
| `file_history` | `file_id`（及非空 `version_ids` 数组） | 清理单个文件的指定历史版本；文件不存在返回 `404` | 仅 KMP 终端 |

> `dry_run` 缺省为 `false`：漏传即执行真实清理，预估时必须显式传 `true`。`all_history` / `older_than_days` / `keep_latest`、`file_history` 与自动保留清理（5.6）都不会删除已删除文件的最后内容版本，回收站保持可恢复；只有 `deleted_only` 会彻底清空回收站。同时本接口要求 `step_up_required`（近期密码验证 ≤ 600 秒）。`reclaimable_bytes` 只统计引用计数将归零的 blob 字节。

**响应（`dry_run: true` 返回 `200 OK`；`dry_run: false` 返回 `202 Accepted`）**：
```json
{
  "dry_run": false,
  "deleted_versions": 184,
  "reclaimable_bytes": 1524713390,
  "status": "gc_scheduled"
}
```
> `status`：dry-run 时为 `"dry_run"`（HTTP 200），真实清理时为 `"gc_scheduled"`（HTTP 202）。

### 5.5 查询后台 GC 回收进度

- **端点**：`GET /api/v1/vaults/:vaultId/history/purge-status`
- **鉴权**：必需

**响应（`200 OK`）**：
```json
{
  "pending_orphan_blobs": 42,
  "reclaiming_bytes": 88080384,
  "status": "running"
}
```
> 注：`status` 枚举值固定为 `idle`（无待回收块）与 `running`（存在待回收孤儿块）。统计口径为全部 `ref_count = 0` 的 blob，包含刚上传尚未 commit 的在途块（与 dashboard 的 `reclaiming_bytes` 口径不同）。
> GC 参数：历史孤儿 blob 宽限 120 秒后可回收，从未被引用的在途上传 blob 宽限 1800 秒（30 分钟）后可回收；每批最多删除 100 个，满批时约 1 秒后继续；回收 claim 超过 600 秒未完成视为放弃，可被后续 alarm 重新 claim。purge 后空间释放是异步的，以本接口 `status` 回到 `idle` 为准。

### 5.6 自动保留清理

服务端至多每小时对每个 Vault 执行一次自动清理：非当前版本只要满足「创建时间超过 `retention_days`」**或**「历史排名超过 `max_versions`」任一条件即被删除，即实际保留 `max_versions + 1` 个版本（含当前版本）。已删除文件的最后内容版本受保护不被自动清理。自动清理不产生 changelog、不广播 `cursor_advanced`，客户端下次查询 `versions` 时自然看到结果。

---

## 6. WebSocket 实时协议规范

### 6.1 握手与鉴权

- **连接地址**：`wss://<host>/api/v1/vaults/:vaultId/ws`
- **子协议鉴权头**：`Sec-WebSocket-Protocol: sync.v1, sync.auth.<sync_token>`。必须包含 `sync.v1` 且只能有一个 `sync.auth.*`，否则握手失败。
- **服务端响应**：校验 `sync_token` 签名、有效期（默认 120 秒）与 `vault_id` 一致性后，调用 `state.accept_web_socket(ws)` 并返回选中子协议 `sync.v1`。sync token 带 `jti` 且**握手与 `reauthenticate` 均一次性消费**：同一 token 第二次握手返回 `401`，在 `reauthenticate` 中复用握手令牌或已消费过的续期令牌同样会被拒绝（返回 `session_error` 并以 `4401` 断开）。每次重连或续期均须先调 `/sync-token` 签发新令牌，且新令牌须同 session、同 device。
- **握手失败形态**：返回 HTTP 错误（`400` 子协议不合规、`401` token 无效/过期、`403` session 吊销或 Web session），不是 WebSocket close code；客户端按 HTTP 状态处理，不要等 close 帧。

### 6.2 零唤醒休眠心跳规范

- **心跳周期**：客户端固定每 **30,000 ms（30 秒）** 发送 1 次。
- **字节级精确报文**（禁止修改字段顺序、添加空格与换行）：
  - 客户端发送：`{"type":"heartbeat","requestId":"heartbeat"}`
  - 边缘自动回复：`{"type":"heartbeat_ack","requestId":"heartbeat"}`
- **超时判定**：发送后 **10,000 ms（10 秒）** 未收到回复，客户端立即主动关闭连接并进入退避重连流程。

### 6.3 业务控制帧与推送帧

| 方向 | `type` | 完整 JSON 载荷 | 协议行为 |
| --- | --- | --- | --- |
| C → S | `hello` | `{"type":"hello","requestId":"r1","clientVersion":"1.0.0","lastKnownCursor":480}` | 建连后发送的首个业务帧；服务端收到前拒绝其他业务帧 |
| S → C | `hello_ack` | `{"type":"hello_ack","requestId":"r1","cursor":483,"reauthenticateAfterMs":840000}` | 返回当前最新 `cursor` 与下次续期倒计时，`reauthenticateAfterMs = (socket_auth_seconds - 60) * 1000`（默认 840,000 ms） |
| C → S | `reauthenticate` | `{"type":"reauthenticate","requestId":"r2","token":"eyJ..."}` | 倒计时到期前先调 REST `/sync-token` 获取新令牌再走本帧续期；新 token 必须与原连接同 session、同 device，否则以 `4401` 关闭 |
| S → C | `reauthenticated` | `{"type":"reauthenticated","requestId":"r2","reauthenticateAfterMs":840000}` | 续期成功，连接鉴权有效期延长 `socket_auth_seconds`（默认 900 秒） |
| S → C | `cursor_advanced` | `{"type":"cursor_advanced","cursor":484}` | DO 提交或恢复成功后向同 Vault 其他**设备**在线连接广播（按 `device_id` 排除，同设备所有连接不收），客户端立即拉取 `/changes` |
| S → C | `session_error` | `{"type":"session_error","code":"unauthorized","message":"token expired"}` | 见下方错误语义 |

**鉴权到期（服务端强制）**：连接鉴权有效期为 `socket_auth_seconds`（默认 900，钳制 60..86400）。到期后除 `reauthenticate` 外的任何消息都会收到 `session_error`（`code: "unauthorized"`）并以 close code `4401` 关闭；广播时发现的过期连接同样被关闭。心跳自动回复不受影响，但不能代替续期。
**`session_error` 语义**：非法 JSON 或未发送 `hello` 就发送业务帧 → `code: "bad_request"` 并以 `1008` 关闭；鉴权过期/reauth 失败 → `code: "unauthorized"` 并以 `4401` 关闭；未知消息 `type` → `code: "bad_request"` 但**不断开**连接。

### 6.4 Close Code 与指数退避重连

| Close Code | 含义 | 客户端确定性策略 |
| --- | --- | --- |
| `1000` | Vault 被删除，服务端主动关闭；或客户端主动关闭 | 不再为该 Vault 重连 |
| `1008` | 协议违规：非法 JSON、未 hello 先发业务帧 | 修复客户端帧顺序后再重连 |
| `4401` | 连接鉴权过期或 reauthenticate 失败（token 无效/异 session/异 device） | 调用 `/sync-token` 获取新令牌并重连；若同时 refresh 返回 `401 session_revoked`，停止重连并跳转登录页 |
| 其他断连码 | 网络抖动 / 边缘节点轮换 | 按 `1s → 2s → 4s → 8s → 16s → 30s` 指数退避重连，30 秒为抖动前上限，叠加 ±20% 随机抖动后实际最长约 36 秒 |

---

## 7. 端到端实时同步完整时序

```mermaid
sequenceDiagram
    participant Win as "Windows 终端 (持 VaultKey)"
    participant GW as "Rust Worker 网关"
    participant R2 as "R2 对象存储 (纯密文)"
    participant DO as "SyncCoordinator (DO)"
    participant And as "Android 终端 (持 VaultKey)"

    Win->>Win: "WatchService 捕获修改 + 400ms 防抖 + 2MiB 切块 + XChaCha20-Poly1305 加密"
    Win->>GW: "POST /api/v1/vaults/:id/blobs/missing"
    GW->>DO: "RPC 查询 blobs 表"
    DO-->>Win: "返回缺失密文块哈希列表"
    Win->>GW: "PUT /api/v1/vaults/:id/blobs/:ciphertextSha256"
    GW->>R2: "ReadableStream 流式写入密文对象"
    R2-->>Win: "201 Created"
    Win->>GW: "POST /api/v1/vaults/:id/commits (encrypted_path + path_hash + base_revision)"
    GW->>DO: "单事务写 file_versions + ref_count++ + cursor++ + 调度统计回写 (5s 防抖/30s 上限)"
    DO-->>And: "WS 推送 cursor_advanced (先广播)"
    DO-->>Win: "200 OK (新 cursor 与 revision)"
    And->>GW: "GET /api/v1/vaults/:id/changes?after_cursor=..."
    GW-->>And: "返回加密元数据与密文块哈希列表"
    And->>GW: "GET /api/v1/vaults/:id/blobs/:ciphertextSha256"
    GW->>R2: "登记 180s 下载租约 + 流式读取密文块"
    R2-->>And: "返回密文块字节流"
    And->>And: "校验密文 SHA-256 + AEAD 解密 + 500ms 写入抑制原子落盘 + 更新 last_cursor"
```

> 时序约束：上传完成的 blob 须在 120 秒宽限内被 commit 引用（见 4.2）；commit 先广播 `cursor_advanced` 再返回 200，提交方同设备连接不会收到自己的广播。

---

## 8. 内部接口（非客户端协议）

以下路由仅供 Worker 网关与 Durable Object 之间内部调用，客户端不得直接调用，网关也不透传：`POST /vaults/:vaultId/_internal/vault-delete`（删 Vault 通知）、`POST /vaults/:vaultId/blobs/:hash/register`（上传后登记）、`POST /vaults/:vaultId/blobs/:hash/lease`（下载租约登记，TTL 1..3600 秒、缺省 180）。