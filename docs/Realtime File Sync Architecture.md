# 实时文件同步系统完整技术方案

> 技术栈：**Rust on Cloudflare Workers（workers-rs）+ SQLite Durable Objects + Cloudflare D1 + Cloudflare R2 + Workers Static Assets + Vite / React + Kotlin Multiplatform / Compose Multiplatform**

---

## 1. 系统定位与核心架构原则

本系统为面向个人与小团队的跨设备实时文件同步平台，覆盖 **Android**、**Windows** 终端与 **Web 容量看板**，满足以下确定性设计目标：

- **全量端到端加密（Zero-Knowledge E2EE）**：所有文件内容、文件路径、扩展元数据与 Vault 密钥均在终端本地完成加密后上传。服务端（Workers、D1、Durable Objects、R2）全程不接触明文内容、明文路径与用户主密钥。
- **秒级实时同步**：终端监测到本地文件变更后立即执行增量分块加密上传，同 Vault 内其他在线终端通过 WebSocket 推送在秒级完成增量拉取与本地解密落盘。
- **完整版本历史、恢复与清理**：支持不可变版本历史追溯、回收站恢复、多粒度历史清理、`dry_run` 空间预估以及后台分批异步物理回收。
- **零口令 Web 容量看板**：浏览器仅承担账号注册、登录、设备会话管理、分 Vault 容量统计展示与批量历史清理，全程不输入、不存储 E2EE 主口令，不在线预览文件明文。
- **Cloudflare 免费额度适配**：通过 WebSocket 休眠（Hibernation）、边缘自动心跳应答、跨版本密文块去重与 D1 汇总表，确保 5 台设备 24 小时在线时的日常资源消耗全部控制在免费配额的 2% 以内。

### 核心架构原则

1. **双密钥严格隔离**：账号登录密码（用于认证服务端 API）与 E2EE 主口令（用于派生 Vault 解密密钥）完全独立，互不派生。
2. **控制面与数据面分离**：文件密文元数据、版本号、单调递增游标与 WebSocket 推送由 SQLite 版 Durable Object（DO）承担；密文分块流式读写直连 `Worker ↔ R2`，不经过 DO 内存，杜绝大文件传输拖高 DO 运行时长（GB-s）。
3. **零唤醒保活**：WebSocket 心跳使用固定字节串，由 Cloudflare 边缘自动回复，不唤醒休眠中的 DO。
4. **看板零扫描**：Web 看板直读 D1 `vaults` 汇总表，禁止遍历 `R2.list()`，禁止在看板查询时唤醒 DO。
5. **Append-Only 版本模型**：所有文件更新、删除与恢复操作均追加新的 `file_versions` 记录并递增 `cursor`，禁止倒退 `revision`，确保多端增量同步状态机严格单调一致。

---

## 2. 总体架构与技术栈

```mermaid
flowchart LR
    KMP["KMP + CMP 终端 (Android / Windows 本地加解密)"] -->|"HTTPS + WSS (全密文)"| GW["Rust Worker 网关 (workers-rs)"]
    WEB["Web 浏览器 (注册 / 登录 / 容量看板)"] -->|"Static Assets (免费无限)"| GW
    GW -->|"认证 / 密钥信封 / 看板汇总"| D1["Cloudflare D1 (全局 SQLite)"]
    GW -->|"WSS / RPC (按 Vault ID 路由)"| DO["Durable Object (SyncCoordinator)"]
    GW -->|"密文块流式读写 (CAS)"| R2["Cloudflare R2 (对象存储)"]
    DO -.->|"alarm() 5s 防抖回写容量"| D1
    DO -.->|"alarm() 批量删除孤儿块"| R2
```

### 确定性技术栈清单

| 模块 | 选定技术栈 | 职责说明 |
| --- | --- | --- |
| **服务端网关与 API** | Rust + `workers-rs`（`worker` crate）+ `serde` | 编译为 `wasm32-unknown-unknown` 部署在 Cloudflare Workers，负责路由、鉴权、D1 查询、R2 流式代理与 DO 调度 |
| **实时同步协调器** | SQLite-backed Durable Objects（`SyncCoordinator`） | 每个 Vault 独占 1 个 DO 实例与独立 SQLite 数据库，负责密文元数据事务、游标递增、WebSocket Hibernation 推送与 GC |
| **全局元数据与看板库** | Cloudflare D1 | 存储用户账号、可吊销设备会话、Vault 密钥信封及各 DO 异步回写的容量统计汇总 |
| **密文块对象存储** | Cloudflare R2 | 按密文块 SHA-256 哈希（`ciphertext_sha256`）存储加密分块，免费额度 10 GB 存储、零出站流量费 |
| **Web 看板前端** | Vite 6 + React 19 + TypeScript + Tailwind CSS | 构建产物输出至 Workers Static Assets 同域托管，静态页面请求免费且不计入每日 Worker 请求配额 |
| **跨平台终端** | Kotlin Multiplatform + Compose Multiplatform 1.13+ + Material 3 | Android 与 Windows（Desktop JVM）共享业务状态机、加密层、网络层与 UI 组件 |
| **终端网络与本地库** | Ktor Client（Android: OkHttp / Windows: CIO）+ `kotlinx.serialization` + Room KMP + Koin | 维护 1 条 WebSocket 连接与最多 4 路并发块传输队列，本地 Room KMP 持久化三方同步快照 |
| **终端加密库** | `ionspin/kotlin-multiplatform-libsodium` 等 | 提供 `Argon2id`、`XChaCha20-Poly1305`、`HMAC-SHA256`、`SHA-256`（子密钥派生为 HMAC 一轮 Expand-only，recovery KEK 为完整 HKDF） |

---

## 3. 端到端加密（E2EE）密码学规范

### 3.1 密钥层级与派生规则

1. **主口令与恢复密钥**：用户在 KMP 终端创建首个 Vault 时设置独立 E2EE 主口令，终端同时生成 256-bit 随机 Recovery Key（以 Base32 分组展示供用户离线备份）。服务端不具备重置或恢复 E2EE 密钥的能力。
2. **MasterKey 派生**：终端使用 **Argon2id** 默认参数（`m_kib = 65536`、`t = 3`、`p = 1`、32 字节 CSPRNG `kdf_salt`）从主口令派生 32 字节 `MasterKey`；服务端接受范围更宽（m 16384..262144、t 2..5、p 1..4、m*t≤524288），客户端解封时按信封内参数执行并应做上限防护，三套范围不要混为一谈。
3. **VaultKey 封装**：每个 Vault 在终端本地生成独立的 32 字节 CSPRNG `VaultKey`，使用 `XChaCha20-Poly1305`（24 字节随机 `wrap_nonce`，密钥为 `MasterKey`）封装为 `wrapped_vault_key` 存入 D1；同时用 Recovery Key 封装同一 VaultKey 为 `recovery_wrapped_vault_key`（可选）。`key_version >= 2` 时封装 AAD 绑定 `vault_id || user_id || key_version`（见协议 §1.3），跨 vault/user 调包会被发现；carried wrap 可保留旧版本 AAD（recovery 可为空 AAD），整信封回滚靠客户端本地 pin。信封轮换经 `PUT /vaults/:vaultId/key-envelope` 以 CAS 更新（`key_version` 为信封修订号、每次 +1，不换 VaultKey）；VaultKey 泄露时换新钥与双钥过渡**尚未实现**。新设备登录后拉取密钥信封并在本地输入主口令解封 `VaultKey`，AEAD Tag 校验失败即判定口令错误或信封被篡改。
4. **子密钥隔离派生（HKDF-SHA256）**：终端从 `VaultKey` 派生三把专用子密钥：
   - **HKDF-Expand-only（已部署线缆格式）**：不做 Extract、无 salt，`PRK := VaultKey`；输出 32 字节等于 HashLen，每把子密钥一轮 `HMAC-SHA256(PRK, info || 0x01)`。与 recovery KEK 的完整 HKDF 不同。
   - `ContentKey`（info=`sync.v1.content`）：加密文件内容分块。
   - `PathKey`（info=`sync.v1.path`）：加密文件路径与文件扩展元数据。
   - `PathMacKey`（info=`sync.v1.path_mac`）：计算路径盲索引 `path_hash`。

### 3.2 分块加密、路径规范化与防篡改绑定

- **切块规则**：所有非空文件按固定 **2 MiB（2,097,152 字节）** 定长切块，末块为剩余字节；0 字节空文件不产生 R2 对象，`chunks` 为空数组 `[]`。
- **块加密与 CAS 键**：每个明文块使用 `XChaCha20-Poly1305`（密钥 `ContentKey`，24 字节 CSPRNG Nonce）加密，二进制封装格式固定为：
  `[version(1B) = 0x01 | nonce(24B) | ciphertext | poly1305_tag(16B)]`
  对该完整字节流计算 SHA-256（小写 64 位十六进制）作为 `ciphertext_sha256` 及 R2 存储键 `vaults/{vault_id}/{ciphertext_sha256}`。
- **跨版本去重机制**：随机 Nonce 保证最高语义安全（IND-CPA），隐藏不同文件间的内容相关性；同一文件再次修改时，客户端比对本地块明文哈希，未变动的分块直接复用上一版本的 `ciphertext_sha256`，完整保留跨版本零拷贝去重能力。
- **AAD 关联数据强制绑定**：
  - 内容块 AAD：`UTF8("sync.v1.chunk:") || UTF8(vault_id) || 0x00 || UTF8(file_id) || 0x00 || uint32_be(chunk_index)`
  - 路径密文 AAD：`UTF8("sync.v1.path:") || UTF8(vault_id) || 0x00 || UTF8(file_id)`
  - 元数据密文 AAD：`UTF8("sync.v1.meta:") || UTF8(vault_id) || 0x00 || UTF8(file_id)`
- **路径规范化与盲索引**：明文路径经 UTF-8 NFC 规范化、统一使用 `/` 分隔、去除首尾 `/` 且禁止 `.`、`..` 与空路径段后：
  - `encrypted_path` = `base64url_nopad(0x01 || nonce(24B) || AEAD_Encrypt(PathKey, nonce, path_utf8, path_aad))`
  - `path_hash` = `hex_lower(HMAC-SHA256(PathMacKey, normalized_path_utf8))`
- **加密扩展元数据（`encrypted_meta`）**：必填字段，明文为固定 JSON `{"client_mtime_ms": <int64>, "plain_size_bytes": <int64>, "chunk_plain_hashes": ["<sha256>", ...]}`，使用 `PathKey` 与元数据 AAD 加密为 `base64url_nopad` 字符串。

---

## 4. 服务端架构（Rust + Cloudflare Workers）

### 4.1 单 Worker 部署配置（`wrangler.jsonc`）

```jsonc
{
  "$schema": "node_modules/wrangler/config-schema.json",
  "name": "rsync-server",
  "main": "build/worker/shim.mjs",
  "compatibility_date": "2026-04-14",
  "build": {
    "command": "cargo install -q worker-build --locked --version 0.10.0 && worker-build --release"
  },
  "assets": {
    "directory": "./public",
    "binding": "ASSETS",
    "not_found_handling": "single-page-application",
    "run_worker_first": ["/api/*"]
  },
  "d1_databases": [
    {
      "binding": "DB",
      "database_name": "sync-db",
      "migrations_dir": "migrations"
    }
  ],
  "r2_buckets": [
    {
      "binding": "BLOBS",
      "bucket_name": "sync-blobs"
    }
  ],
  "durable_objects": {
    "bindings": [
      {
        "name": "SYNC_COORDINATOR",
        "class_name": "SyncCoordinator"
      }
    ]
  },
  "migrations": [
    {
      "tag": "v1",
      "new_sqlite_classes": ["SyncCoordinator"]
    }
  ],
  "vars": {
    "SYNC_TOKEN_TTL_SECONDS": "120",
    "SOCKET_AUTH_SECONDS": "900",
    "DEFAULT_RETENTION_DAYS": "30",
    "DEFAULT_MAX_VERSIONS_PER_FILE": "30"
  }
}
```

### 4.2 D1 全局数据库表结构

```sql
-- 1. 用户表（主键前缀 usr_）
CREATE TABLE users (
  id              TEXT PRIMARY KEY,
  email           TEXT NOT NULL UNIQUE,
  password_hash   TEXT NOT NULL,          -- pbkdf2_sha256$100000$<salt_b64u>$<hash_b64u>
  quota_bytes     INTEGER NOT NULL DEFAULT 10737418240, -- 10 GiB
  created_at      INTEGER NOT NULL,
  updated_at      INTEGER NOT NULL
);

-- 2. 设备会话表（主键前缀 ses_）
CREATE TABLE sessions (
  id                  TEXT PRIMARY KEY,
  user_id             TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_id           TEXT NOT NULL,      -- 客户端持久化设备标识，前缀 dev_
  device_name         TEXT NOT NULL,
  platform            TEXT NOT NULL CHECK (platform IN ('android', 'windows', 'web')),
  refresh_token_hash  TEXT NOT NULL UNIQUE, -- SHA-256(refresh_token)
  expires_at          INTEGER NOT NULL,   -- 30 天有效期
  last_active_at      INTEGER NOT NULL,
  revoked_at          INTEGER,
  created_at          INTEGER NOT NULL
);
CREATE INDEX idx_sessions_user ON sessions(user_id);

-- 3. Vault、密钥信封与看板容量汇总表（主键前缀 vlt_）
CREATE TABLE vaults (
  id                  TEXT PRIMARY KEY,
  user_id             TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name                TEXT NOT NULL,
  kdf_algorithm       TEXT NOT NULL CHECK (kdf_algorithm = 'argon2id'),
  kdf_salt            TEXT NOT NULL,      -- base64url 32B 随机盐
  kdf_params_json     TEXT NOT NULL,      -- {"m_kib":65536,"t":3,"p":1}
  wrapped_vault_key   TEXT NOT NULL,      -- base64url 密文信封
  recovery_wrapped_key TEXT,  -- 可空，与 recovery_wrap_nonce 同有同无
  recovery_wrap_nonce TEXT,
  wrap_nonce          TEXT NOT NULL,      -- base64url 24B Nonce
  key_version         INTEGER NOT NULL DEFAULT 1,
  used_bytes          INTEGER NOT NULL DEFAULT 0, -- R2 实际密文总占用
  current_bytes       INTEGER NOT NULL DEFAULT 0, -- 当前最新版本唯一块占用
  history_bytes       INTEGER NOT NULL DEFAULT 0, -- 历史版本与回收站额外唯一块占用
  reclaiming_bytes    INTEGER NOT NULL DEFAULT 0, -- 已解引用、等待 alarm() 删除的块大小
  file_count          INTEGER NOT NULL DEFAULT 0,
  version_count       INTEGER NOT NULL DEFAULT 0,
  retention_days      INTEGER NOT NULL DEFAULT 30,
  max_versions        INTEGER NOT NULL DEFAULT 30,
  last_synced_at      INTEGER,
  deleted_at          INTEGER,
  created_at          INTEGER NOT NULL
);
CREATE INDEX idx_vaults_user ON vaults(user_id) WHERE deleted_at IS NULL;
```

### 4.3 SQLite Durable Object（`SyncCoordinator`）表结构

每个 Vault 路由至唯一 DO 实例（`namespace.id_from_name(vault_id)`）：

```sql
-- 1. 文件当前视图（主键前缀 fil_）
CREATE TABLE files (
  file_id             TEXT PRIMARY KEY,
  encrypted_path      TEXT NOT NULL,
  path_hash           TEXT NOT NULL,
  encrypted_meta      TEXT NOT NULL,
  current_version_id  TEXT NOT NULL,
  revision            INTEGER NOT NULL,
  ciphertext_bytes    INTEGER NOT NULL,
  deleted_at          INTEGER,            -- 非空表示已进入回收站
  updated_at          INTEGER NOT NULL
);
CREATE UNIQUE INDEX idx_files_active_path ON files(path_hash) WHERE deleted_at IS NULL;

-- 2. 不可变加密版本历史（主键前缀 ver_）
CREATE TABLE file_versions (
  version_id          TEXT PRIMARY KEY,
  file_id             TEXT NOT NULL,
  revision            INTEGER NOT NULL,
  encrypted_path      TEXT NOT NULL,
  path_hash           TEXT NOT NULL,
  encrypted_meta      TEXT NOT NULL,
  ciphertext_bytes    INTEGER NOT NULL,
  chunks_json         TEXT NOT NULL,      -- ["<ciphertext_sha256>", ...]
  device_id           TEXT NOT NULL,
  is_deleted          INTEGER NOT NULL DEFAULT 0,
  created_at          INTEGER NOT NULL
);
CREATE INDEX idx_versions_file ON file_versions(file_id, revision DESC);
CREATE INDEX idx_versions_created ON file_versions(created_at);

-- 3. R2 密文块引用计数与 GC 状态
CREATE TABLE blobs (
  hash                TEXT PRIMARY KEY,   -- ciphertext_sha256
  size_bytes          INTEGER NOT NULL,
  ref_count           INTEGER NOT NULL,
  orphaned_at         INTEGER,            -- ref_count = 0 时的毫秒时间戳
  deleting_at         INTEGER,            -- GC claim 锁时间戳
  ever_referenced     INTEGER NOT NULL DEFAULT 1, -- 0=在途上传(30min宽限), 1=曾被引用(120s宽限)
  created_at          INTEGER NOT NULL
);
CREATE INDEX idx_blobs_orphaned ON blobs(orphaned_at) WHERE ref_count = 0;

-- 4. 增量同步游标日志（附带元数据快照，purge 后置 NULL）
CREATE TABLE changelog (
  cursor              INTEGER PRIMARY KEY AUTOINCREMENT,
  file_id             TEXT NOT NULL,
  version_id          TEXT NOT NULL,
  op                  TEXT NOT NULL CHECK (op IN ('upsert', 'delete', 'restore')),
  revision            INTEGER NOT NULL,
  encrypted_path      TEXT,
  path_hash           TEXT,
  encrypted_meta      TEXT,
  ciphertext_bytes    INTEGER,
  chunks_json         TEXT,
  deleted_at          INTEGER,
  created_at          INTEGER NOT NULL
);
CREATE INDEX idx_changelog_version ON changelog(version_id);
CREATE INDEX idx_changelog_file ON changelog(file_id);

-- 4b. Commit 幂等键缓存（10 分钟 TTL，键格式为 "<device_id>:<key>"）
CREATE TABLE commit_idempotency (
  idempotency_key     TEXT PRIMARY KEY,
  response_json       TEXT NOT NULL,
  created_at          INTEGER NOT NULL
);
CREATE INDEX idx_commit_idempotency_created ON commit_idempotency(created_at);

-- 5. 下载租约表（固定 180 秒 TTL）
CREATE TABLE download_leases (
  hash                TEXT NOT NULL,
  expires_at          INTEGER NOT NULL
);
CREATE INDEX idx_leases_hash ON download_leases(hash);

-- 6. Vault 实时统计与 D1 同步状态（单行表）
CREATE TABLE vault_meta (
  id                  INTEGER PRIMARY KEY CHECK (id = 1),
  used_bytes          INTEGER NOT NULL DEFAULT 0,
  current_bytes       INTEGER NOT NULL DEFAULT 0,
  history_bytes       INTEGER NOT NULL DEFAULT 0,
  reclaiming_bytes    INTEGER NOT NULL DEFAULT 0,
  file_count          INTEGER NOT NULL DEFAULT 0,
  version_count       INTEGER NOT NULL DEFAULT 0,
  stats_dirty         INTEGER NOT NULL DEFAULT 0,
  last_synced_at      INTEGER
);
```

### 4.4 认证安全与 Workers Free 运行时约束落实

- **账号密码哈希**：登录密码通过 `web-sys` 调用 Workers 原生 **Web Crypto API（`PBKDF2-SHA256`，600,000 次迭代，按 Workers WebCrypto 单次 100,000 次上限分 6 轮链式派生，16 字节随机盐）** 计算与校验，存量 100,000 次哈希在登录时透明升级。
- **双端鉴权令牌**：
  - Access Token：HS256 JWT，有效期 **900 秒**。
  - Refresh Token：32 字节 CSPRNG 随机数，SHA-256 哈希后存 D1，有效期 **30 天**，每次刷新强制轮换并作废旧令牌。
  - Web 端使用 `HttpOnly; Secure; SameSite=Lax` Cookie 传输并校验 `Origin` 头；KMP 终端使用 `Authorization: Bearer <access_token>` 请求头。
- **防刷校验**：注册与登录接口强制校验 **Cloudflare Turnstile** Token。
- **分块传输**：单块上限约 2 MiB。上传时 Worker 全量缓冲单块并校验 `sha256(bytes) == hash` 与格式版本字节后写入 R2（内存占用以单块为界）；下载使用 `ReadableStream` 从 R2 流式转发。

---

## 5. 版本历史、恢复与两阶段异步清理机制

### 5.1 写入合并（Coalescing）与自动保留策略

- **写入合并**：同一 `device_id` 在 **300 秒（5 分钟）** 内连续提交同一 `file_id` 的更新时，DO 直接用新版本覆盖上一条中间版本并释放其独有块引用计数，避免高频保存造成 R2 空间膨胀。
- **自动保留策略**：每个 Vault 默认保留 **30 天** 且单文件最多保留 **30 个历史版本**；超期历史由 DO `alarm()` 自动触发剪枝。

### 5.2 Append-Only 版本恢复与回收站恢复

1. 客户端提交 `POST /api/v1/vaults/:vaultId/files/:fileId/restore`，携带 `target_version_id` 与 `expected_revision`。
2. DO 在单个 SQLite 事务中校验 `expected_revision` 等于当前 `files.revision`，读取目标版本的 `chunks_json`，对涉及的全部块执行 `ref_count = ref_count + 1`（**0 次 R2 读写**）。
3. DO 插入全新的 `file_versions`（`revision = current + 1`），更新 `files.current_version_id` 并清空 `deleted_at`，追加 `changelog` 递增 `cursor`，随后通过 WebSocket 广播 `cursor_advanced`。
4. **回收站路径冲突处理**：若恢复已删除文件时目标 `path_hash` 已被活跃文件占用，服务端返回 `409 path_conflict`。KMP 终端在本地解密原路径、生成新文件名并重新加密，通过 `override_encrypted_path` 与 `override_path_hash` 再次提交恢复。

### 5.3 两阶段异步清理流程

为满足 Workers Free 单请求 10 ms CPU 与 50 次子请求上限，所有历史清理均按两阶段执行：

1. **五种确定性清理模式**：
   - `all_history`：清理全 Vault 除当前版本外的所有历史版本。
   - `older_than_days`：清理早于 `now - days * 86400000` 的非当前历史版本。
   - `keep_latest`：每个文件保留最近 `keep_count` 个历史版本，清理其余旧版本。
   - `deleted_only`：彻底清空回收站中所有软删除文件及其全部历史版本。
   - `file_history`：由 KMP 终端发起，按 `file_id` 与 `version_ids` 清理单个文件的指定历史版本。
2. **安全保护红线**：
   - 除 `deleted_only` 模式外，所有清理 SQL 强制附加条件 `version_id != files.current_version_id`。
   - `blobs.ref_count` 归零后记录 `orphaned_at = now`：曾被引用的历史孤儿块（`ever_referenced = 1`）须满足 `now - orphaned_at >= 120000`（**120 秒宽限期**），从未被引用的在途上传块（`ever_referenced = 0`）须满足 `now - orphaned_at >= 1800000`（**30 分钟宽限期**），且 `download_leases` 中无未过期租约，才允许执行 R2 物理删除。
3. **`dry_run: true` 空间预估**：统计待删版本数，以及移除这些版本后 `ref_count` 将归零的唯一密文块总字节数，返回精确可释放空间。
4. **阶段一（HTTP 同步解引用）**：`dry_run: false` 时，DO 在单事务内删除命中 `file_versions`、扣减 `blobs.ref_count`、标记 `orphaned_at`、累加 `reclaiming_bytes`，并立即设置 `ctx.storage.set_alarm(now + 1000)`，返回 `202 Accepted`。
5. **阶段二（DO `alarm()` 分批删 R2）**：每次 `alarm()` 唤醒取出最多 **100 个** 满足宽限期与无租约条件的孤儿块，调用 R2 **批量删除 `bucket.delete(keys)`**（消耗 1 次子请求），成功后删除对应 `blobs` 行并扣减 `used_bytes` 与 `reclaiming_bytes`。若仍有剩余孤儿块，固定在 **2 秒**后续设下一次 `alarm()`；全部清完后触发 D1 统计回写。

---

## 6. Web 看板设计（Workers Static Assets）

Web 端使用 **Vite 6 + React 19 + TypeScript + Tailwind CSS** 构建，产物置于 `public` 由 Workers Static Assets 同域托管，全程零 E2EE 口令接触：

1. **注册与登录页（`/register`、`/login`）**：邮箱 + 登录密码 + Cloudflare Turnstile，通过后种下 `HttpOnly` Cookie。
2. **分 Vault 容量看板页（`/dashboard`）**：
   - **总容量水位条**：汇总全部 Vault 的 `used_bytes` 对比 10 GiB 配额，达到 **80%** 显示黄色预警，达到 **95%** 显示红色告警。
   - **分 Vault 统计卡片**：展示 Vault 名称、三段式占比条（**当前文件占用 `current_bytes`** + **历史版本占用 `history_bytes`** + **回收中 `reclaiming_bytes`**）、文件数、版本数与最后同步时间。
   - **空间治理操作**：修改保留策略（`retention_days` / `max_versions`）、一键清理历史（先调 `dry_run: true` 展示预计释放字节数，确认后发起异步清理并轮询回收状态）、删除 Vault。
   - **新建 Vault 边界**：新建加密 Vault 统一由 KMP 终端在本地生成 `VaultKey` 与密钥信封后创建，Web 看板不创建未加密空空间。
3. **设备会话管理页（`/settings/sessions`）**：展示全部已登录设备（平台、设备名、最近活跃时间），支持一键吊销 Refresh Token。

> **看板零扫描回写机制**：DO 在每次写入、恢复、清理或 GC 完成后设置 `vault_meta.stats_dirty = 1` 并挂起固定 **5 秒** 防抖的 `alarm()`，到期后批量将最新统计 `UPDATE` 到 D1 `vaults` 表；看板请求 `/api/v1/dashboard/vaults` 时仅执行 **1 条 D1 `SELECT`**，0 次唤醒 DO、0 次调用 R2。

---

## 7. 终端架构（KMP + Compose Multiplatform）

### 7.1 共享层模块（`client/shared/src/commonMain`）

- **UI 适配**：Compose Multiplatform 1.13+ + Material 3；Android 采用底部导航栏（`NavigationBar`），Windows 采用左侧导航栏（`NavigationRail`）。
- **加密引擎**：基于 `ionspin/kotlin-multiplatform-libsodium` 实现 Argon2id、HKDF-SHA256、XChaCha20-Poly1305、HMAC-SHA256 与 SHA-256。
- **网络传输层**：Ktor Client + `kotlinx.serialization`，维护 **1 条 WebSocket 实时通道** 与 **最多 4 路并发 HTTP 分块上传/下载队列**。
- **本地数据库**：Room KMP 维护 3 张核心表：`local_sync_state`（记录 `file_id`、明文路径、`revision`、本地 mtime、明文与密文块哈希映射）、`pending_transfers`（断点续传队列）与 `vault_cursors`（记录 `last_cursor`）。

### 7.2 三方同步状态机与本地冲突处理

客户端对比 **本地磁盘状态**、**Room `local_sync_state` 快照** 与 **远端解密后的增量变更** 三棵树：

| 本地 vs 快照 | 远端 vs 快照 | 确定性动作 |
| --- | --- | --- |
| 未变 | 更新 / 删除 | 下载缺失密文块、校验哈希与 AAD 解密后，经写入抑制器原子落盘（或删除本地文件） |
| 更新 / 删除 | 未变 | 固定 2 MiB 切块、仅对变动块生成新 Nonce 加密、查缺失块并流式上传 R2，提交 `commit` |
| 更新 | 更新（或返回 `409 stale_revision`） | 客户端下载并解密远端最新版与共同祖先版：纯文本/Markdown 文件在本地执行三方合并（Three-way merge），无行级重叠则自动合并并加密提交；二进制文件或存在重叠冲突行时，将本地版本保存为 `<stem>.conflict-<device_id>-<YYYYMMDD-HHmmss><ext>` 并加密上传，原路径落盘远端最新版 |

### 7.3 写入抑制防回环流程

1. 将解密后的远端文件完整写入 Vault 根目录下的隐藏临时目录 `.sync-tmp/<ulid>`。
2. 将目标规范化路径写入内存集合 `suppressedPaths`。
3. 执行原子重命名（atomic rename）覆盖目标文件，并同步更新 Room `local_sync_state` 中的新 `mtime`、`revision` 与块哈希。
4. 延迟固定 **500 ms** 后从 `suppressedPaths` 移除目标路径；文件监听层对命中 `suppressedPaths` 以及内容哈希与 `local_sync_state` 一致的事件直接丢弃。

### 7.4 平台桥接实现（`expect / actual`）

| 抽象接口 | Windows（`desktopMain` / JVM） | Android（`androidMain`） |
| --- | --- | --- |
| `FileWatcher` | `java.nio.file.WatchService` 递归监听目录树 + **400 ms** 防抖合并 + 启动全量 `mtime + size` 扫描 | 授权目录使用递归 `FileObserver` 监听 + 切回前台触发差量扫描 + `WorkManager` 固定 **15 分钟** 周期后台补同步 |
| `SecureVaultStore` | Windows DPAPI / Credential Manager（加密存储 Refresh Token 与已解封 `VaultKey`） | Android Keystore + EncryptedSharedPreferences（绑定设备锁屏/生物识别保护 `VaultKey`） |
| `HttpEngineFactory` | `Ktor CIO` 引擎 | `Ktor OkHttp` 引擎 |
| `NetworkMonitor` | Socket 可达性探活 + WS 30 秒心跳超时触发重连 | `ConnectivityManager.NetworkCallback` 监听 Wi-Fi/蜂窝切换并立即重连 WS |
| **安装包构建** | Compose Desktop `packageMsi`（内置裁剪 JRE） | 标准签名的 Android APK 与 AAB |

---

## 8. Cloudflare 免费额度核算（5 台设备 24 小时挂机）

按 5 台终端全天在线、每 30 秒边缘代答休眠心跳、每 14 分钟续期 1 次令牌核算（UTC 00:00 每日重置）：

| Cloudflare 服务 | 免费额度上限 | 5 台设备日常挂机消耗/天 | 额度占比 |
| --- | --- | --- | --- |
| **Workers 请求数** | 100,000 次/天 | 515 次（令牌续期，静态看板不计入） | **0.52%** |
| **Durable Objects 请求数** | 100,000 次/天 | 1,750 次（含心跳按 20:1 折算的最保守上界） | **1.75%** |
| **Durable Objects 运行时长** | 13,000 GB-s/天 | 129 GB-s（心跳 0 GB-s，续期按 1 秒高估） | **0.99%** |
| **D1 / DO SQLite 读写** | 500 万行读 / 10 万行写/天 | 约 2,000 行读 / 600 行写 | **< 0.6%** |
| **R2 对象存储** | 10 GiB 存储 / 100 万写 / 1,000 万读/月 | 挂机期 0 次（仅随实际文件同步变动） | 需绑卡启用，靠看板与清理控在 10 GiB 内 |

---

## 9. Monorepo 目录结构与三阶段落地计划

```text
realtime-sync/
├── docs/
│   ├── realtime-file-sync-architecture.md   # 完整技术架构方案
│   └── realtime-file-sync-protocol.md       # REST + WebSocket 通信协议规范
├── server/                                  # Rust Cloudflare Worker (workers-rs)
│   ├── Cargo.toml
│   ├── wrangler.jsonc
│   ├── migrations/                          # D1 SQL 迁移脚本
│   └── src/
│       ├── lib.rs                           # Worker 入口、路由与静态资源回退
│       ├── auth/                            # Web Crypto PBKDF2 / HS256 JWT / Cookie & Bearer
│       ├── dashboard/                       # D1 看板汇总、Vault 密钥信封与会话管理
│       ├── blobs/                           # R2 密文块流式上传与下载代理
│       └── coordinator/                     # SQLite DO: 游标同步 / WS 休眠 / 版本历史 / 两阶段 GC
├── web/                                     # Vite 6 + React 19 + TS 看板（产物输出至 public）
└── client/                                  # KMP + Compose Multiplatform 工程
    ├── shared/                              # commonMain: libsodium E2EE / 三方状态机 / Ktor / Room KMP
    └── composeApp/                          # androidMain / desktopMain UI 与 expect/actual 桥接
```

### 落地里程碑

1. **M1（服务端底座 + 密钥信封 + Web 看板）**：完成 `server/` 工程与 D1 迁移，落地账号注册/登录/刷新、Vault 密钥信封接口、R2 密文块流式读写、DO 游标提交与 5 秒防抖回写 D1，部署 `web/` 看板上线。
2. **M2（E2EE 引擎 + 实时推送 + Windows 终端）**：在 DO 启用 WebSocket Hibernation 与自动心跳应答，在 `client/shared` 完成 Argon2id + XChaCha20-Poly1305 引擎、三方同步状态机与写入抑制防回环，打通 Windows 实时同步。
3. **M3（版本历史恢复与异步清理 + Android 终端）**：落地版本历史查询、Append-Only 恢复、回收站路径冲突客户端重命名、`dry_run` 空间预估与 DO `alarm()` 批量 R2 清理，完成 Android 文件监听、Keystore 集成与 `WorkManager` 后台同步。
