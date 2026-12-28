# 部署参数与 Stage 0 验证清单

本目录是**部署面文档**：一个实例需要哪些参数、按什么顺序安装、装完怎么证明它是通的。
设计理由不写在这里（进 PR 描述）；这里只写**可执行的操作与判据**。

> 当前状态：Stage 0 骨架。下面的参数表与检查清单是**目标形态**，compose 落地后逐条打勾。

## 0. 产物：静态 musl，且带自写引擎

部署跑的是 `just release` / `python3 deploy/build-musl.py` 产出的**静态 musl 二进制**，
不是宿主 `cargo build` 的 GNU 产物。

2026-11-27 的切换回滚根因就在这一层：`/opt/ayane/ayane-bin` 要求 `GLIBC_2.39`（宿主 2.35），
且整份二进制里 `AYANE_MAIL_ENABLED` 零命中——它既不是这台机器能跑的，也不是这个仓的当前 master。
两者都从文件名上看不出来，所以车道本身会验：

| 检查 | 判据 | 不通过时 |
|---|---|---|
| 静态链接 | `ldd <bin>` 输出 `statically linked` / `not a dynamic executable` | 退出 1 |
| 含自写引擎 | 二进制里出现 `AYANE_MAIL_ENABLED` | 退出 1 |
| 出自本次构建 | `<bin> --version` 的 banner 里出现 `x86_64-unknown-linux-musl` | 退出 1 |

```bash
# 构建 + 验证（打印 sha256，写同名 .sha256 副本）
python3 deploy/build-musl.py
# 构建 + 验证 + 原子安装到部署路径
python3 deploy/build-musl.py --install-to /opt/ayane/ayane-bin
```

静态化的语义代价：musl 的 DNS 解析不走 NSS，也**不读系统证书库**——本仓的 TLS 走
`rustls` + `webpki-roots`（证书根内嵌在二进制里），所以两者都不需要宿主提供，这正是选它的原因。
`AYANE_MAIL_DKIM_KEY_*` 这类凭据仍由单元的环境（`EnvironmentFile`；多行 PEM 走 `_FILE` 伴生变量，见 1.1）提供，与静态化无关。

`--version` 是切换时的第一条命令：它不读环境、不开 store、不绑端口，直接回答「这是哪个目标的哪个版本」。

## 1. 参数表

**部署参数已迁配置文件**（2026-11-30 家族裁决）：`ayane.listen` / `ayane.log` / `ayane.state_dir` /
`ayane.compose_file` / `ayane.network_region` / `ayane.mail_*` 出自 `CELESTIA_CONFIG` 指向的 TOML
（示例见 `deploy/config/ayane.toml.example`），下表的**对应环境变量名已退役**。凭据、TLS 路径与
`RUST_LOG` 仍走环境变量 / `.env`（0600），真实值不进仓库，示例一律占位符。

| 参数 | 示例 | 说明 |
|---|---|---|
| `AYANE_DOMAIN` | `example.com` | 主邮件域；多域用逗号分隔 |
| `AYANE_HOSTNAME` | `mail.example.com` | 公网主机名，证书与 MX 指向它 |
| config `ayane.listen` | `127.0.0.1:3023` | 控制面 HTTP 监听（仅回环，前门由反向代理终结） |
| `AYANE_DATABASE_URL` | `postgres://ayane:<password>@db:5432/ayane` | 控制面唯一权威库 |
| `AYANE_DB_PASSWORD` | `<password>` | 首次初始化用；之后只从 `.env` 读 |
| `AYANE_CERT_MODE` | `volume` / `upload` / `acme` | `volume`：挂载既有证书；`upload`：手工上传；`acme`：内置申请 |
| `AYANE_CERT_PATH` | `/etc/ayane/tls/fullchain.pem` | `volume` / `upload` 模式的证书路径 |
| `AYANE_CERT_KEY_PATH` | `/etc/ayane/tls/privkey.pem` | 私钥路径（600） |
| `AYANE_ACME_EMAIL` | `ops@example.com` | `acme` 模式的账户邮箱 |
| `AYANE_RELAY_HOST` | `smtp.relay.example:587` | **尚未接线**：设了也不改变行为，邮件面一律按 MX 直投（`AYANE_MAIL_OUTBOUND=1`）；走中继需要 PTR 或一条自己的 25 出口。与 `admin.net.traffic` 的 `outbound[].relay` 字段无关（见 1.3） |
| `AYANE_RELAY_USER` / `AYANE_RELAY_PASSWORD` | `<user>` / `<password>` | 中继凭据 |
| `AYANE_BOOTSTRAP_ADMIN` | `admin@example.com` | 空实例首登账号（注册默认关闭，首登即管理员） |
| `AYANE_QUARANTINE_ADDRESS` | `quarantine@example.com` | 隔离区收件地址 |
| config `ayane.log` | `ayane=info` | `tracing` 过滤串 |

### 1.1 邮件面（同进程，默认关闭）

`ayane serve` 一旦打开邮件段就在**本进程**里同时跑控制面与邮件面（SMTP 监听、投递消费、出站），
不再需要 Postfix/Dovecot 容器。默认关闭：不设 `AYANE_MAIL_ENABLED` 时进程行为与打开前逐字节一致
（不绑端口、不开 spool、不起任何任务）。

| 参数 | 默认 | 说明 |
|---|---|---|
| `AYANE_MAIL_ENABLED` | `0` | `1` 打开邮件面；打开后 `AYANE_MAIL_LISTENERS` 与 `AYANE_MAIL_HOSTNAME` 为必填 |
| `AYANE_MAIL_HOSTNAME` | `localhost` | 问候语 / `Received:` / DMARC `authserv-id` 的名；`localhost` 会被拒绝启动 |
| `AYANE_MAIL_LISTENERS` | 空 | **分号**分隔的 `role@addr[,cert=PATH][,key=PATH]`；role = `inbound` / `submission` / `submissions-tls`（后两个必须带 `cert=` 与 `key=`）。例：`inbound@0.0.0.0:25;submission@0.0.0.0:587,cert=/etc/ayane/tls/fullchain.pem,key=/etc/ayane/tls/privkey.pem`。条目里用 `,`、条目之间用 `;`——`cert=`/`key=` 是条目自己的选项，不是另起一个监听器 |
| `AYANE_MAIL_SPOOL_ROOT` | `$AYANE_STATE_DIR/spool` | 待投递队列根；**不可**与 `mail_root` 相同或互为子目录 |
| `AYANE_MAIL_ROOT` | `$AYANE_STATE_DIR/mail` | 落盘 maildir 根（spool 的兄弟目录，块⑤ 保留名教训）。**同一个根既是投递写入口，也是 Webmail 的读取口**：每个账号 `<root>/<domain>/<local>/Maildir/{new,cur,tmp}`，子文件夹 `<Name>` = `.<Name>/{new,cur,tmp}`。没有 IMAP 服务器，也不再需要任何「IMAP 端点」参数 |
| `AYANE_MAIL_STATE` | `$AYANE_STATE_DIR/desired-state.json` | 投递消费与 DKIM 签名读取的路由快照；**由 `admin.apply` 写入**。设成别的路径会在启动期被拒（degraded，cause `state_path`）：消费端读的文件必须就是 apply 写的那个 |
| `AYANE_MAIL_MAX_MESSAGE_SIZE` | `26214400` | `SIZE` 上限（字节） |
| `AYANE_MAIL_MAX_HEADER_BYTES` | `1048576` | 头段上限（超限 `552 5.3.4`） |
| `AYANE_MAIL_PER_IP_LIMIT` | `8` | 单 IP 并发连接数 |
| `AYANE_MAIL_RETRY_MAX_AGE_SECONDS` | `432000` | 重试地平线（RFC 5321 §4.5.4.1 = 5 天） |
| `AYANE_MAIL_RETRY_MAX_ATTEMPTS` | `0` | 尝试上限，`0` = 用策略默认 |
| `AYANE_MAIL_QUOTA_BYTES` | `0` | 单信箱配额，`0` = 不限 |
| `AYANE_MAIL_DELIVERY_INTERVAL_SECONDS` | `30` | 空闲时投递轮询上限 |
| `AYANE_MAIL_OUTBOUND` | `0` | `1` = 域外收件人经 MX 直投（需 25 出站与 PTR） |
| `AYANE_MAIL_SMTP_PORT` | `25` | 出站连接端口 |
| `AYANE_MAIL_DKIM_KEY_ENV` | 空 | 每个域的签名私钥所在环境变量模板，如 `AYANE_DKIM_KEY_{domain}`（域名的点写成 `_`）。变量的值可以是 PEM 本身，也可以经同名 `_FILE` 伴生变量（`AYANE_DKIM_KEY_example_com_FILE=/path/to/key.pem`）指向文件；两者都设时内联值优先。**变量名必须带 `MAIL_`**：`AYANE_DKIM_KEY_ENV` 不是任何代码读的名字，设了等于没设（启动日志 `dkim=false`） |
| `AYANE_MAIL_RSPAMD_URL` | 空 | 内容扫描端点，如 `http://127.0.0.1:11333/checkv2`（明文 http，normal worker；rspamd 4.x 的扁平 schema 端点——`/scan` 在 4.x 回按消息键嵌套的形态，解析器两种都读，但默认端点取扁平）。**空 = 功能完全关闭**：不装配客户端、零行为变化。写错（非 `http://host[:port][/path]`）= 进程拒绝启动 |
| `AYANE_MAIL_RSPAMD_TIMEOUT_MS` | `5000` | 扫描总超时（毫秒）。扫描器自己的任务超时是 8s，这里要比它先放弃 |
| `AYANE_MAIL_RSPAMD_PASSWORD` | 空 | 仅打 controller（11334）时需要（`Password:` 头）；normal worker 默认无鉴权，不设 |
| `AYANE_MAIL_REQUIRE_START` | `0` | `1` = 邮件面起不来就让进程退出（否则 degraded + 控制面继续服务） |

启动顺序因此是：起控制面（邮件段同时绑定）→ 建域/建账号 → `admin.apply`（写 `desired-state.json`
与各渲染表）→ 收信。**投递消费按 `AYANE_MAIL_STATE` 路由**：首次 apply 之前它读不到快照，会把这一轮
记为跳过（日志 `the state snapshot cannot be used`），队列里的信件不会丢，apply 之后自动投递。

**首次部署带 `AYANE_MAIL_OUTBOUND=1` 不会再卡住**：DKIM 签名器从 `desired-state.json` 读每个域的
selector，而这份快照由 `admin.apply` 写、`apply` 需要一个跑起来的进程。所以快照**不存在或不可解析**
时 `signers()` 记一条 `warn!`、给出空签名集、服务照常起（监听器绑上、投递照跑），域外邮件**不签名照投**
——与「某域配了 selector 但环境里没有它的密钥」是同一条既有规则。代价是：签名器只在**启动**时装配，
apply 之后要**重启一次**才会开始签名（日志里那条 warn 就是触发点）。

**DKIM selector 有 RPC 写入通道**：`admin.domain.dkim.put {domain, selector}`（admin 会话）。
写回 `state.domains[i].dkim`，走与 `admin.state.put` 同一把锁与同一份校验（selector 作为 DNS 左半
被判，非法值带域名被拒；`selector: ""` = 这个域不签名）。私钥**不进 state**：仍由模板指名的那个变量
（如 `AYANE_DKIM_KEY_{domain}`，点写成 `_`）从进程环境读取。写完要重启进程，见上一条。

**私钥走文件还是内联**：systemd 的 `EnvironmentFile=` **不解释** `\n` 转义，多行 PEM 放不进去；
unit 里的 `Environment="NAME=…\n…"` 会转义，但私钥就此落在 unit 文本里。所以推荐 `_FILE` 伴生变量——
`Environment=AYANE_DKIM_KEY_example_com_FILE=/etc/ayane/dkim/example.com.key`，文件 0600，由服务读。
`_FILE` 指向的路径读不到、或文件为空时各有一条**带路径**的 `warn!`，该域照常不签名照投（不中断投递）。
selector 写进了 state、但两处都没有密钥时，启动日志是 `a DKIM selector is configured but its key is not
in the environment`——签名是否真的装配，看这条告警在不在，别只看 `dkim=true`（那个字段只表示模板设没设）。

**25 端口不广告 AUTH**：`inbound` 角色的 EHLO 能力表里从来没有 AUTH；而 AUTH 在**任何非 TLS 连接**
上一律不出现在 EHLO 里（与「submission 无 TLS 不广告 AUTH」同一条规则）。非 TLS 上真发 `AUTH …` 仍答
`538 Encryption required`——广告里没有，端口上也不需要靠它挡。

分进程形态仍然可用：`ayane-smtpd --serve` / `--deliver` 读同一份 `desired-state.json` 与同一个 spool。
**该形态没有计数器**：`admin.net.traffic` 显示为空（「没有对端」与「没有计数表」是同一张空表），
所以同进程未开启邮件段时它同样是空的——这是计数的所在，不是故障。

**分进程形态的日志过滤仍读 `AYANE_LOG`**（不回落到配置文件）：`ayane-smtpd` 不装配置 store，所以
`ayane.toml` 里的 `[ayane] log = …` 只作用于 `ayane serve` 进程；要让分进程也换过滤，就同时设
`AYANE_LOG`。这是该形态的固有边界（它不该被要求存在 `CELESTIA_CONFIG`），二进制自身的文档字符串
也这么写。

分进程形态的 submission 监听器要真校验凭据，需带 `--password-hashes <apply 渲染的 dovecot passwd>`：
`ayane-smtpd` 已**没有**「放行所有登录」的开关（`--submission-authenticates` 已删除）。不带 hash 文件时，
该监听器**收不进任何邮件**：没有可校验的口令，`AUTH` 一律 `535`，未认证的 `RCPT` 按 RFC 4954 §4 回
`530 5.7.0 Authentication required`——所以它既不转发也不投递，只是占着端口答「先认证」。

### 1.3 `admin.net.traffic` 的 `outbound[].relay` 是**收件域**，不是中继主机

出站传输每次尝试现解析 MX，不保留 host，所以计数器只能按收件域打点；页面「中继」列与右邻「收件域」列
因此显示同一个字符串。这与 `AYANE_RELAY_HOST` 没有关系（那是上面说的、尚未接线的中继参数）。要按 MX 主机
统计，需要在出站传输里新增一路按 host 的记录，目前没有做。

### 1.4 `DATA` 末行与 TLS：半关断只有明文能和 `BDAT` 比

一条消息的最后一行**没有结尾**（客户端在行中间停发、并半关写方向）时，`DATA` 现在按已收字节给出确定答复
（超限 `552 5.2.3`，否则 `250` 或 `554`），与 `BDAT` 的同一批字节同答。但这个形态只存在于**明文**连接：
`rustls` 没有「客户端半关」的原语，TLS 会话里要么继续发（于是这就是一行普通的内容）要么整条连接结束。
所以 submission（587 STARTTLS / 465）上不存在这种「末行 + 半关」的歧义，对偶测试也只能跑在 inbound 明文。

### 1.2 邮件面起不来时

`ayane serve` **不会**因为邮件面配错而整体退出：进程继续提供 API / RPC，`/api/health` 回 `200` 但
`status` 为 `degraded`，并带 `mail.degraded.{cause,retryable,reason}`。cause 取值：
`listeners`（无监听器 / submission 无证书）、`hostname`、`spool`、`roots`、`state`、`state_path`、
`tls`、`outbound`、`bind`（端口被占，唯一 `retryable: true` 的一类）。
部署脚本若要求「邮件面必须起来」，设 `AYANE_MAIL_REQUIRE_START=1`，那时启动失败才让进程退出。

前门反向代理须把浏览器的原始 `Host` 头原样透传给 ayane（Caddy 的 `reverse_proxy` 默认如此；nginx 须显式
`proxy_set_header Host $host;`）——否则 `/api/ws` 的同源校验（比对 `Origin` 与 `Host`）会以 403
拒绝浏览器的每一次 WebSocket 升级；不带 `Origin` 头的非浏览器客户端不受影响。

### 1.5 内容扫描（rspamd）：接线、验证与回滚

引擎经 HTTP `POST /checkv2` 打 **normal worker（11333）**，仅 `inbound` 角色装配（submission 永不扫描）。
判定语义：`reject`/`discard` → `554 5.7.1`；`soft reject`/`greylist` → `451 4.3.2`；
`add header`/`rewrite subject`/`quarantine`/`no action` → 加 `X-Spam-Status` 照收。
**扫描器不可达/超时/5xx/坏响应 = fail-open**（照收 + `spam_scan_errors` 计数 + warn 日志），
`451` 只留给扫描器自己的显式动作——扫描器重启不滚成全站重试风暴。

**Step 0 — 摸清 rspamd 现场绑定**（只读；镜像 tag 浮动，且仓内 compose 仍是含退役服务的旧貌，
以现场为准）：

```bash
docker compose -f deploy/prod/docker-compose.yml exec rspamd \
  rspamadm configdump worker | grep -E 'bind_socket|type'
ss -tlnp | grep -E ':1133[234]'
```

normal worker 若绑 unix socket 或容器内不可达，加 `deploy/prod/rspamd/local.d/worker-normal.inc`：

```ini
bind_socket = "0.0.0.0:11333";
count = 2;
```

**Step 1 — 把扫描面发布到宿主回环**（compose 的 rspamd 服务加 ports，本仓已带这两行）：

```yaml
    ports:
      - "127.0.0.1:11333:11333"   # normal worker：扫描专用、默认无鉴权；controller 不发布
```

`docker compose up -d rspamd`。

**Step 2 — 验证扫描面**（不经引擎；GTUBE X 串默认启用）：

```bash
printf 'From: probe@example.com\r\nTo: inbox@example.com\r\nSubject: gtube\r\n\r\nXJS*C4JDBQADN1.NSBN3*2IDNEN*GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X\r\n' > /tmp/gtube.eml
curl -s --data-binary @/tmp/gtube.eml -H 'Pass: all' http://127.0.0.1:11333/checkv2 \
  | jq '{action, score, required_score}'
# 期待 {"action":"reject",...}
```

**Step 3 — 引擎侧接线**：`/opt/ayane/ayane.env`（0600）追加：

```ini
AYANE_MAIL_RSPAMD_URL=http://127.0.0.1:11333/checkv2
# 可选：AYANE_MAIL_RSPAMD_TIMEOUT_MS=5000
# 可选：AYANE_MAIL_RSPAMD_PASSWORD=<only-if-controller>
```

**Step 4 — 重启与验证**：`systemctl restart ayane`；`/api/health` 仍 `status=ok`
（扫描器不在 degraded 面——它是运行期单一增强，故障走 warn + `spam_scan_errors`）。
然后跑 §4 清单第 9 行：GTUBE 信 `nc` 打 25 → 期待 `554 5.7.1`；正常信 → `250` 且 maildir 落盘
带 `X-Spam-Status: No`。

**Step 5 — 回滚锚**（无数据迁移、无状态文件）：

- 引擎侧：删 `AYANE_MAIL_RSPAMD_URL` → `systemctl restart ayane` = 功能关闭，行为回到集成前
  （测试保证零行为变化）；
- 容器侧：撤 compose 的 ports 条目 → `docker compose up -d rspamd`。

顺序自由：先 compose 后 env（推荐，扫描面先活）；env 先行也只是让引擎全部扫描 fail-open 计数。

## 2. 安装顺序

1. 解析域名：`AYANE_HOSTNAME` 的 A/AAAA 与邮件域的 MX 指向本实例入口。
2. 起 PostgreSQL，建库建角色；DSN 写进 `.env`。
3. 不需要任何老引擎容器：`ayane serve` 自带的邮件面既收信也提供 Webmail 的读路径（直接读 maildir）。
4. 起控制面（`ayane serve`，邮件段打开时同一进程即绑定 SMTP 监听）；`/api/health` 返回 `status=ok`。
5. 控制面渲染配置文件并写路由快照（先 diff 再写盘）→ 热替换监听器配置；投递消费随即读到快照。
   **不再有 `docker compose exec … reload`**：邮件面在本进程内，reload = 换 `Arc<ServerConfig>`。
6. 建域、建首个账号、配隔离区与策略。
7. 证书：`volume` / `upload` / `acme` 三选一，`openssl s_client` 验链。
8. 出站：中继凭据实测一封；无中继则确认 PTR 与 25 出站。

## 3. DNS 记录（向导会逐条检查）

| 记录 | 名称 | 期望 |
|---|---|---|
| MX | `@` | `10 mail.example.com.` |
| A/AAAA | `mail` | 实例入口 |
| SPF | `@` | `v=spf1 mx -all`（有中继时按中继要求追加 `include:`） |
| DKIM | `<selector>._domainkey` | rspamd 生成的公钥（1024/2048 位） |
| DMARC | `_dmarc` | `v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com` |
| PTR | 入口 IP | 反解到 `mail.example.com`（直投时必需） |
| MTA-STS | `_mta-sts` + `mta-sts` | 可后置；有证书后加 |
| TLS-RPT | `_smtp._tls` | 可后置 |

## 4. Stage 0 验证清单（逐条留证）

| # | 验证项 | 判据 |
|---|---|---|
| 1 | 入站 25 | 外部主机 `nc -vz <entry> 25` 通，且 `EHLO` 返回 250 |
| 2 | 出站 25 / 中继 | 实发一封到外部邮箱，SPF/DKIM/DMARC 三绿 |
| 3 | 收信到信箱 | 外部 → `@example.com` 落进 `<AYANE_MAIL_ROOT>/<domain>/<local>/Maildir/new/`，且 Webmail 的 `mail.list` 能列出它（id = 文件名） |
| 4 | catch-all + 白/黑名单 | 未知收件人进指定信箱；黑名单拒；白名单外进隔离 |
| 5 | 共享邮箱 ACL | 两个账号可同时打开同一信箱，第三个账号被拒 |
| 6 | 自动转发 / Sieve | 转发规则生效；保留副本开关按预期 |
| 7 | 病毒扫描 | EICAR 测试件被 ClamAV 拦下并进隔离 |
| 8 | 证书 | `volume` / `upload` / `acme` 三模式各验一次链与到期时间 |
| 9 | 内容扫描（设了 `AYANE_MAIL_RSPAMD_URL` 才验） | GTUBE 测试件被 `554 5.7.1` 拒；停 rspamd 容器后同信 `250` 且 `admin.net.traffic` 的 `spam_scan_errors` 上涨（§1.5） |

第 1 项是**立项出口闸**：入口若拿不到公网 25，必须改走「中继收 + 中继发」或「CF Email
Routing 收 + 中继发」，并回写本表。