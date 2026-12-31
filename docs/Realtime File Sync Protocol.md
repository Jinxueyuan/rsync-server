# 实时文件同步系统接口与通信协议规范（v1）

本文档定义 **Rust Cloudflare Worker 服务端**、**Web 容量看板** 与 **KMP + Compose Multiplatform 终端** 之间的统一 REST API 与 WebSocket 实时通信协议。所有文件同步相关接口均强制执行零知识端到端加密（Zero-Knowledge E2EE）。

---

## 1. 协议总览与通用约定

### 1.1 传输与编码规范

- **传输层**：全部接口强制使用 HTTPS（TLS 1.2+）与 WSS。
- **路径前缀**：所有 REST 与 WebSocket 接口统一挂载在 `/api/v1` 下（`https://<host>/api/v1/...` 与 `wss://<host>/api/v1/...`）。
- **内容类型**：除 R2 密文块二进制接口（`application/octet-stream`）外，所有请求与响应体均固定为 `application/json; charset=utf-8`。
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

### 1.3 端到端加密（E2EE）线缆格式约束

1. **零明文原则**：服务端拒绝接收明文文件路径与未加密密钥。所有 `encrypted_path`、`encrypted_meta`、`wrapped_vault_key` 均固定为无填充 `base64url` 编码的 AEAD 密文。
2. **算法固定值**：
   - 主密钥派生：`Argon2id`（`m_kib = 65536`、`t = 3`、`p = 1`、32 字节随机盐）。
   - 子密钥派生：`HKDF-SHA256`（`ContentKey`、`PathKey`、`PathMacKey`）。
   - 认证加密：`XChaCha20-Poly1305`（24 字节 CSPRNG Nonce + 16 字节 Tag）。
3. **密文块二进制格式**：`[version(1B)=0x01 | nonce(24B) | ciphertext | poly1305_tag(16B)]`，明文固定按 **2 MiB（2,097,152 字节）** 切块。
4. **CAS 哈希与字节数口径**：协议中全部 `sha256` 均为完整密文块字节流的 SHA-256（小写 64 位十六进制）；`ciphertext_bytes` 为密文块总字节数。
5. **AAD 绑定规则**：
   - 内容块 AAD：`UTF8("sync.v1.chunk:") || UTF8(vault_id) || 0x00 || UTF8(file_id) || 0x00 || uint32_be(chunk_index)`
   - 路径密文 AAD：`UTF8("sync.v1.path:") || UTF8(vault_id) || 0x00 || UTF8(file_id)`
   - 元数据密文 AAD：`UTF8("sync.v1.meta:") || UTF8(vault_id) || 0x00 || UTF8(file_id)`
6. **路径盲索引**：明文路径经 UTF-8 NFC 规范化、正斜杠 `/` 分隔、去除首尾 `/` 后计算 `path_hash = hex_lower(HMAC-SHA256(PathMacKey, normalized_path))`。
7. **加密扩展元数据（`encrypted_meta`）**：必填字段，加密前的明文 JSON 固定为：
   ```json
   {
     "client_mtime_ms": 1798598400000,
     "plain_size_bytes": 4820,
     "chunk_plain_hashes": ["e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"]
   }
   ```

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
| `401` | `unauthorized` | 未携带凭证或 Access Token 已过期；客户端立即调用 `/api/v1/auth/refresh` |
| `401` | `session_revoked` | Refresh Token 已过期或被远程吊销；客户端清除本地登录态并跳转登录页 |
| `403` | `forbidden` | 无目标 Vault 权限、Turnstile 校验失败或 `Origin` 校验不通过 |
| `404` | `not_found` | Vault、文件、历史版本或密文块不存在 |
| `409` | `stale_revision` | 提交或恢复时 `base_revision` / `expected_revision` 落后；客户端拉取 `/changes` 并在本地解密执行三方合并与冲突副本处理 |
| `409` | `path_conflict` | 恢复已删除文件时 `path_hash` 命中活跃文件；客户端在本地解密重命名并携带 `override_encrypted_path` 与 `override_path_hash` 重新提交 |
| `409` | `conflict` | 通用冲突：并发重复刷新（见 2.3）、Vault 名或邮箱已存在、密文块正在被 GC 回收；客户端按具体场景重试或提示用户 |
| `409` | `missing_blobs` | `commit` 引用的密文块尚未落盘 R2；客户端依据 `details.missing` 列表补传缺失块后重试提交 |
| `413` | `quota_exceeded` | 账号总密文占用超出 `quota_bytes`；客户端暂停上传并提示用户清理历史版本 |
| `429` | `rate_limited` | 触发接口限流；客户端严格按响应头 `Retry-After`（秒）等待后重试 |

服务端硬性限流（D1 固定窗口，Turnstile 通过后计数）：登录同一 IP+邮箱 20 次/10 分钟、同一 IP 60 次/10 分钟；注册同一 IP 20 次/小时。请求体上限：JSON 256KiB（可选体接口 16KiB）、密码 ≤1024 字节、单次 commit ≤65536 个 chunk 引用、单块 ≤2MiB；超限返回 `400 bad_request`。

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
> 约束：`password` 最小长度 12 位，仅用于账号认证，服务端使用 Web Crypto `PBKDF2-SHA256`（100,000 次迭代）存储，绝不参与 E2EE 密钥派生。`platform` 仅允许 `android`、`windows`、`web`。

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
- **请求体与响应（`200 OK`）**：结构与 `2.1` 完全一致。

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

### 2.4 退出登录与设备会话管理

- `POST /api/v1/auth/logout`：吊销当前会话并清除 Cookie，返回 `204 No Content`。
- `GET /api/v1/auth/sessions`：返回当前用户全部未吊销会话列表：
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
      "is_current": false
    }
  ]
}
```
- `DELETE /api/v1/auth/sessions/:sessionId`：远程吊销指定设备会话（使其无法再刷新令牌与续期 WebSocket），返回 `204 No Content`。

---

## 3. Vault、密钥信封与看板统计接口

### 3.1 获取分 Vault 容量看板汇总（直读 D1）

响应带 `ETag`（payload 哈希）；客户端轮询时携带 `If-None-Match`，无变化时服务端返回 `304` 无 body。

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
      "last_synced_at": 1798598400000
    }
  ]
}
```

### 3.2 创建加密 Vault（仅由 KMP 终端调用）

- **端点**：`POST /api/v1/vaults`
- **鉴权**：必需（强制携带完整 `key_envelope`）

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
    "key_version": 1
  }
}
```

**响应（`201 Created`）**：返回新建的 Vault 元数据对象（含 `id` 与 `created_at`）。

### 3.3 获取 Vault 密钥信封

- **端点**：`GET /api/v1/vaults/:vaultId/key-envelope`
- **鉴权**：必需（仅 KMP 终端用于新设备解锁）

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
- `DELETE /api/v1/vaults/:vaultId`：在 D1 标记 `deleted_at`，通知 DO 断开所有连接并启动后台分批清理 R2 密文块，返回 `202 Accepted`。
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

---

## 4. 文件同步与 CAS 密文块传输接口

### 4.1 批量查询远端缺失密文块

- **端点**：`POST /api/v1/vaults/:vaultId/blobs/missing`
- **鉴权**：必需
- **限制**：`hashes` 数组长度固定 `1..200`。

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
- **服务端行为**：先校验账号未超配额（原子预留，并发上传不会超卖），校验请求体 `sha256 == ciphertextSha256`（不一致返回 `400 bad_request` 且不落盘），将请求体写入 R2 对象 `vaults/{vaultId}/{ciphertextSha256}`，并在 DO 中登记块存在（若已存在则幂等返回 `200 OK`；块正在被 GC 回收时返回 `409 conflict`，客户端稍后重试）。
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
- **限制**：`mutations` 数组长度固定 `1..50`。新建文件时 `base_revision` 固定传 `0`。

**请求体**：
```json
{
  "device_id": "dev_01J...",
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
> 副作用：事务提交成功后，DO 立即向该 Vault 其他在线 WebSocket 连接广播 `cursor_advanced`，并置 `vault_meta.stats_dirty = 1` 调度 5 秒防抖回写 D1。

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

### 5.2 分页查询回收站（已软删除文件）

- **端点**：`GET /api/v1/vaults/:vaultId/deleted?before_deleted_at=<int64>&limit=<1..100>`
- **鉴权**：必需（默认 `limit = 50`）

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
> 约束：当恢复已删除文件命中活跃文件 `path_hash` 冲突时，服务端返回 `409 path_conflict`；客户端在本地解密重命名并重新加密后，填入非空的 `override_encrypted_path` 与 `override_path_hash` 重新调用本接口。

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
| `all_history` | 无 | 清理全 Vault 除当前最新版本外的全部历史版本 | Web 看板 / KMP 终端 |
| `older_than_days` | `days`（正整数） | 清理早于 `now - days * 86400000` 的非当前历史版本 | Web 看板 / KMP 终端 |
| `keep_latest` | `keep_count`（`>= 0` 整数） | 每个文件仅保留最近 `keep_count` 个历史版本 | Web 看板 / KMP 终端 |
| `deleted_only` | 无 | 彻底清空回收站中全部软删除文件及其所有历史版本 | Web 看板 / KMP 终端 |
| `file_history` | `file_id`（及非空 `version_ids` 数组） | 清理单个文件的指定历史版本 | 仅 KMP 终端 |

**响应（`dry_run: true` 返回 `200 OK`；`dry_run: false` 返回 `202 Accepted`）**：
```json
{
  "dry_run": false,
  "deleted_versions": 184,
  "reclaimable_bytes": 1524713390,
  "status": "gc_scheduled"
}
```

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
> 注：`status` 枚举值固定为 `idle`（无待回收块）与 `running`（存在待回收孤儿块）。

---

## 6. WebSocket 实时协议规范

### 6.1 握手与鉴权

- **连接地址**：`wss://<host>/api/v1/vaults/:vaultId/ws`
- **子协议鉴权头**：`Sec-WebSocket-Protocol: sync.v1, sync.auth.<sync_token>`
- **服务端响应**：校验 `sync_token` 签名、有效期（120 秒）与 `vault_id` 一致性后，调用 `state.accept_web_socket(ws)` 并返回选中子协议 `sync.v1`。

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
| S → C | `hello_ack` | `{"type":"hello_ack","requestId":"r1","cursor":483,"reauthenticateAfterMs":840000}` | 返回当前最新 `cursor` 与下次续期倒计时（固定提前 60 秒即 840,000 ms） |
| C → S | `reauthenticate` | `{"type":"reauthenticate","requestId":"r2","token":"eyJ..."}` | 倒计时到期前先调 REST `/sync-token` 获取新令牌再走本帧续期 |
| S → C | `reauthenticated` | `{"type":"reauthenticated","requestId":"r2","reauthenticateAfterMs":840000}` | 续期成功，延长当前连接鉴权有效期 900 秒 |
| S → C | `cursor_advanced` | `{"type":"cursor_advanced","cursor":484}` | DO 提交或恢复成功后向同 Vault 其他在线终端广播，客户端立即拉取 `/changes` |
| S → C | `session_error` | `{"type":"session_error","code":"unauthorized","message":"token expired"}` | 服务端推送异常错误后关闭连接 |

### 6.4 Close Code 与指数退避重连

| Close Code | 含义 | 客户端确定性策略 |
| --- | --- | --- |
| `1000` / `1001` | 客户端主动关闭 / 切入后台 | 停止重连，应用回到前台后重新建立连接 |
| `1012` | 服务端更新或要求刷新同步凭证 | 立即调用 `/sync-token` 获取新令牌并重连 |
| `4401` / `4403` | 鉴权失效 / 会话已被吊销 | 调用 `/auth/refresh`；若刷新返回 `401 session_revoked`，停止重连并跳转登录页 |
| 其他断连码 | 网络抖动 / 边缘节点轮换 | 按 `1s → 2s → 4s → 8s → 16s → 30s`（上限 30 秒，叠加 ±20% 随机抖动）指数退避重连 |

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
    GW->>DO: "单事务写 file_versions + ref_count++ + cursor++ + 调度 5s 回写 D1"
    DO-->>Win: "200 OK (新 cursor 与 revision)"
    DO-->>And: "WS 推送 cursor_advanced"
    And->>GW: "GET /api/v1/vaults/:id/changes?after_cursor=..."
    GW-->>And: "返回加密元数据与密文块哈希列表"
    And->>GW: "GET /api/v1/vaults/:id/blobs/:ciphertextSha256"
    GW->>R2: "登记 180s 下载租约 + 流式读取密文块"
    R2-->>And: "返回密文块字节流"
    And->>And: "校验密文 SHA-256 + AEAD 解密 + 500ms 写入抑制原子落盘 + 更新 last_cursor"
```