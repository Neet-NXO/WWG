# 网页控制台用到的接口

网页只用两组接口，都与页面同源：

- `/api/…`：与 NetBird 0.86.0 公开的 OpenAPI 相同，路径、字段、状态码不再重复写在这里。
- `/api/wwg/…`：WWG 自己加的，由本文件定义。

有改动时先改本文件，再改代码。`test/wwg-schema.mjs` 是第二组接口的可执行版本，要一起改。

## 核对服务端是否符合

```
cd web && npm ci && npm run build
WWG_API=http://127.0.0.1:8080 WWG_EMAIL=admin@example.com WWG_PASSWORD=… npm run e2e
```

它用真的浏览器把每个页面的操作做一遍，逐字段核对每次请求和应答，包括即时指标的推送；接口定义里没有的字段也算错。做过的改动最后都会删掉，但只应该用在测试用的服务端上。不给 `WWG_API` 时用自带的模拟服务。NetBird 的接口定义从它的公开仓库下载，按摘要核对。

## 约定

**静态文件**：`web/dist` 编进 `wwg-ctl`。不以 `/api/` 开头、又找不到文件的 `GET` 请求一律返回 `index.html`（状态码 200），页面自己处理路径。`/assets/` 下的文件名带内容摘要，可以发 `Cache-Control: public, max-age=31536000, immutable`；`index.html` 发 `no-cache`。

**响应头**：页面不含内联脚本和内联样式表，不访问其他站点，可以用最严格的策略：

```
Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
```

**登录状态**：`HttpOnly`、`SameSite=Strict` 的 cookie，经 TLS 访问时加 `Secure`。脚本拿不到令牌。

**防跨站**：`GET` 以外的请求都带 `X-WWG: 1`。用 cookie 认证而没有这个头的，返回 403。用 `Authorization: Token …` 的脚本不需要它。

**错误**：与 NetBird 相同，`{"message": "…", "code": 422}`，`code` 与 HTTP 状态码一致。`message` 会显示给用户，请写成能看懂的简体中文，说明哪里不对、怎么改；其他语言由网页翻译，见下一条。会话失效一律返回 401，页面随即跳到登录页。

**语言**：服务端只写简体中文。网页拿原文到 `src/locales/*.json` 的 `server` 一节里找译文，出错的 `message`、操作记录的名称、单点登录和测速失败的原因都这样翻译，没有收录的原样显示。变动的部分在译文里写成 `{0}`、`{1}`；用户起的名字放在中文引号“”里，引号里的内容不会被翻译。新加或改动一句之后，四个语言文件要跟着改。

**单位**：速率 `*_bps` 是比特每秒的整数；`*_ms` 是毫秒，可以有小数；百分比字段是 0–100 的数，可以有小数；字节数是整数；`t` 是 Unix 毫秒。没有数据的字段给 `null`，不要给 0。

**权限**：能看到什么由 `GET /api/users/current` 的 `permissions` 决定。`is_restricted` 为真的用户只能看自己的设备：即时指标和测速接口对其他设备返回 403，总览只统计他自己的设备。`permissions.modules` 的模块名是 `accounts`、`settings`、`peers`、`setup_keys`、`groups`、`policies`、`posture_checks`、`networks`、`routes`、`exit_nodes`、`exit_routes`、`dns`（域名记录和 DNS 设置）、`nameservers`、`users`、`pats`、`events`、`identity_providers`、`remote_jobs`、`notifications`、`event_streaming`、`speedtests`，每个模块下是 `read`、`create`、`update`、`delete`。另有两个 NetBird 没有的字段：

- `view_blocked`：为真时普通用户只看得到自己的设备；为假时还看得到他的设备能访问的设备。
- `features`：服务端已经做好的可选功能，字符串数组。没有列出的，页面不显示入口，免得点进去才发现是 501。名字和对应的页面：

| 名字 | 页面上的内容 |
|---|---|
| `identity_providers` | 设置里的“单点登录”，以及新用户要批准、挑选账号、同步用户组 |
| `remote_jobs` | 设备的“诊断资料” |
| `network_traffic` | “记录”里的流量记录，设备菜单里的“流量记录” |
| `notifications`、`event_streaming` | “对接”里的通知、事件外发，各自独立，一项都没有时不显示“对接” |
| `geo_check`、`certificate_check` | 合规检查的地区、证书 |
| `auto_update`、`metrics_push` | 设置里的自动更新、收集运行指标 |
| `lazy_connection`、`routing_dns` | 设置里的“有流量时才建立线路”“由转发设备解析域名” |
| `delete_account` | 设置里的“删除整个网络” |

**修改**：`PUT` 里省略的可选字段保持原值，`null` 与省略相同；要清空就给 `""` 或 `[]`。两个互斥的字段（例如路由的 `peer` 和 `peer_groups`、`network` 和 `domains`）给了其中一个，另一个随即清空。必填字段缺了返回 422。

**密钥**：对接别的系统用的密钥只写不读。应答里要么不带，要么用 `****` 代替；`PUT` 交回 `****` 表示保持原来的。各接口用哪一种写在各自的一节里。

**时间**：从未发生的时间给 `0001-01-01T00:00:00Z`，页面显示成“从未”。

## 登录

### `POST /api/wwg/login`

```json
{"email": "a@example.com", "password": "…", "code": "123456"}
```

`code` 是两步验证码，没有启用时不传；也接受恢复码。

- 200：设置 cookie，返回当前用户（与 `GET /api/users/current` 相同）。
- 401：`{"message": "…", "code": 401, "totp_required": true}`。只有密码正确而缺少验证码时才带 `totp_required`，页面随即显示验证码输入框。邮箱不存在和密码错误要返回同样的内容，耗时也要相同。
- 429：尝试过于频繁，带 `Retry-After` 秒数。

### `POST /api/wwg/logout`

204，并清掉 cookie。没有登录时也返回 204。

### 首次使用

页面启动时先取 `GET /api/instance`。`setup_required` 为真时显示建立管理员的页面，提交到 `POST /api/setup`（不带 `create_pat`），成功后页面接着调用 `/api/wwg/login`。

`/api/instance` 另给 `"setup_code_required": true`，`POST /api/setup` 多带一个 `setup_code`，就是页面上的“建立码”。从本机打开也要填，因为同一台服务器上的其他用户和隧道内的成员都连得到控制台，不能让他们抢先成为所有者。建立码在服务器上运行 `wwg-ctl web` 查看。它给出的网址是 `/setup#code=XXXXXXXXXX`，页面从 `#` 后面取出来填好，随即从地址栏去掉。

新密码至少 8 个字符，要有数字、大写字母和符号，与 NetBird 相同。

### 邀请用户

没有邮件服务，所以邀请靠链接：页面用 `POST /api/users/invites` 建邀请，把 `invite_token` 拼成 `/invite/{token}` 给管理员复制。`POST /api/users` 建的本地用户，应答的 `password` 字段给一次性显示的初始密码。`POST /api/users/{id}/invite` 返回 412，页面不用它。

### 两步验证

| 接口 | 请求 | 成功时返回 |
|---|---|---|
| `GET /api/wwg/totp` | | `{"enabled": false, "required": false}`；`required` 表示账号设置要求启用 |
| `POST /api/wwg/totp` | `{"password"}` | `{"secret": "BASE32", "uri": "otpauth://…"}`，还没有生效 |
| `POST /api/wwg/totp/confirm` | `{"code"}` | `{"recovery_codes": ["…"]}`，从此生效，恢复码只显示这一次 |
| `POST /api/wwg/totp/disable` | `{"password", "code"}` | 204 |

### 单点登录

- `GET /api/wwg/login/providers`，不需要登录：`[{"id", "type", "name"}]`。页面为每一项显示一个按钮，跳到 `GET /api/wwg/login/oidc/{id}`。没有配置时返回空数组。
- 对方回跳到 `{页面的来源}/api/wwg/login/callback`。添加身份服务的窗口里显示这个网址，要在对方那边登记。
- 登录成功跳到 `/`。没有成功，或者还在等管理员批准时，跳到 `/#sso_error=<百分号编码的说明>`，登录页显示一次就从地址里去掉。
- 改身份服务时，`client_secret` 省略或留空表示不变。保存时控制器会读一次对方的配置，读不到就返回 422 并说明原因。已经有人用它登录过时，签发地址不能改，返回 412。
- 用身份服务登录的用户带 `idp_id`，在这里没有密码：`PUT /api/users/{id}/password` 和 `/api/wwg/totp` 下的接口返回 412，页面不显示这两项。
- 要批准的新用户 `pending_approval` 和 `is_blocked` 同时为真，用 `POST /api/users/{id}/approve` 批准，`DELETE /api/users/{id}/reject` 拒绝。

## 添加和续期设备

管理员用 `POST /api/setup-keys` 建加入密钥。没有这项权限的用户用下面两个接口照看自己的设备：

| 接口 | 说明 |
|---|---|
| `POST /api/wwg/enroll` | 没有请求内容。返回 `{"key", "expires"}`：一次性的加入密钥，一小时内有效，用它加入的设备归当前用户 |
| `POST /api/wwg/peers/{id}/login` | 登录过期的设备重新计时，返回 `Peer`。设备的主人和管理员可以用 |

## 即时指标

用 SSE（`text/event-stream`）推送，浏览器用 `EventSource` 连接，靠 cookie 认证。

- 每秒一个 `tick` 事件。连接后尽快发第一个，不必等满一秒。
- 有人连着才让相关设备上报。最后一个连接断开后 10 秒内停止上报。页面被切到后台时会主动断开。
- 某台设备还没有报上来时，照常发 `tick`，缺的字段给 `null`。
- 连接空闲时每 15 秒发一行注释 `: ping`，免得被中间的代理断开。
- 名称、地址这类不常变的内容不放进来，页面按编号对照 `GET /api/peers`。

### 线路对象 `Link`

一台设备（“本机”）到一个成员（“对端”）的状况。丢包和纠错按方向分开：不带前缀的是**本机收**的方向，由本机统计；`tx_` 开头的是**本机发**的方向，由对端统计，控制器没有对端数据时给 `null`。

| 字段 | 类型 | 说明 |
|---|---|---|
| `peer` | 字符串 | 对端的设备编号 |
| `up` | 布尔 | 现在是否连着。设备之间没有流量就不连接，所以为假不等于连不上 |
| `tx_bps`、`rx_bps` | 整数 | 本机发出、收到的内层速率 |
| `wire_bps` | 整数 | 本机发到线上的速率，含包头、修复包和重传 |
| `loss`、`tx_loss` | 百分比 | 线上丢包：`missed / expected` |
| `after_fec`、`tx_after_fec` | 百分比 | 纠错之后还缺的：`(missed − fixed) / expected` |
| `residual`、`tx_residual` | 百分比 | 重传补回之后最终没到的：`gone / expected` |
| `redundancy` | 百分比 | 本机发出的修复包占源包的比例 |
| `fec` | 布尔 | 本机发送方向现在是否开着纠错 |
| `rtt_ms`、`min_rtt_ms` | 毫秒 | 平滑往返时间、最近的最小往返时间 |
| `mtu` | 整数 | 路径 MTU |
| `kind` | 字符串 | 流量最多的承载种类：`udp`、`tcp`、`tls`、`raw` |
| `carriers` | 整数 | 正在使用的承载条数 |
| `relayed` | 布尔 | 是否经中继 |
| `relay` | 字符串或 null | 中继的名称或地址，例如 `udp://203.0.113.10:4433`；页面只显示主机名 |
| `capacity_mbps` | 数 | 估计的可用速率 |
| `cipher` | 字符串 | 数据加密算法：`aes`、`chacha`，其他的原样显示 |
| `tx_total`、`rx_total` | 整数 | 自连上以来的内层字节数 |

不在线的和没有连着的成员也要列出，`up` 为假，其余给 `null`。`paths` 也只在连着时给。

### `GET /api/wwg/live/peers/{peerId}`

这台设备到每个成员的线路。`?detail={对端编号}` 时，给那一条线路加上 `paths`，最多 8 条：

```
event: tick
data: {"t": 1798292400000, "links": [{"peer": "…", "up": true, "tx_bps": 81250000, …,
       "paths": [{"kind": "udp", "relay": null, "mtu": 1452, "active": true, "dead": false,
                  "rtt_ms": 38.2, "min_ms": 37.6, "mbps": 412.0}]}]}
```

设备离线时发 `{"t": …, "links": null}`，它重新上线后继续发正常内容。

### `GET /api/wwg/live`

全网总览。

```
event: tick
data: {"t": …, "bps": 1840000000, "wire_bps": 1967000000, "loss": 0.8, "residual": 0.0,
       "links_up": 61, "links_relayed": 4,
       "busiest": [Pair, …], "lossy": [Pair, …],
       "peers": {"设备编号": [tx_bps, rx_bps], …}}
```

- `bps`：全网每秒送达的内层流量，每个字节只算一次。`loss`、`residual` 按包数加权平均。
- 刚有人看、设备还没有报上来时，除 `t` 以外的数都给 `null`，页面据此显示“正在等设备上报”，不会先画出一段 0。
- `links_up`、`links_relayed`：连着的线路数和其中经中继的，每对设备只算一条。
- `Pair` 就是 `Link` 再加上 `from`（本机的编号）。每对设备只出现一次，以发得多的一端为 `from`。
- `busiest` 按两个方向的速率之和从大到小，最多 8 条，不含没有流量的。
- `lossy` 是任一方向线上丢包超过 0.2%、且最近 10 秒有流量的线路，从高到低，最多 8 条。
- `peers` 只在 `?peers=1` 时给，设备列表页用它显示每台设备的即时速率。

## 测速

### 测速对象 `SpeedTest`

```json
{
  "id": "…", "from": "设备编号", "to": "设备编号",
  "direction": "both", "seconds": 10,
  "status": "running", "error": null,
  "started_at": "2026-12-26T15:00:00Z", "finished_at": null, "started_by": "用户编号",
  "kind": "udp", "carriers": 4, "relayed": false,
  "idle": {"min": 37.6, "mean": 38.1, "p99": 41.0, "jitter": 0.4},
  "up": {"rate": 941.2, "loss": 1.02, "after_fec": 0.0, "residual": 0.0,
         "repair": 3.1, "rtx": 0.0, "dropped": 0.0,
         "delay": {"min": 38.0, "mean": 44.7, "p99": 61.3, "jitter": 1.8}},
  "down": null,
  "samples": [{"phase": "up", "t": 250, "mbps": 880.1, "rtt_ms": 43.0, "loss": 1.1, "residual": 0.0}]
}
```

- `up` 是 `from` 发给 `to`，`down` 相反。`idle` 和 `delay` 的单位是毫秒，`rate` 是 Mbps，其余是百分比，含义与 `wwg test` 相同。
- `status`：`running`、`done`、`failed`、`canceled`。失败时 `error` 写原因，例如对端设置了 `remote_test=false`、超过测速限额、设备离线。
- `samples` 每 250 毫秒一个，`t` 从这一阶段开始时算起。列表接口不带 `samples`。

### 接口

| 接口 | 说明 |
|---|---|
| `GET /api/wwg/speedtests?peer={编号}` | 最近的在前，最多 200 条；`peer` 可以不传 |
| `POST /api/wwg/speedtests` | `{"from", "to", "direction": "both" / "up" / "down", "seconds": 3–30}`，返回 201 和 `SpeedTest`。同一台设备正在测速时返回 409 |
| `GET /api/wwg/speedtests/{id}` | 带 `samples` |
| `POST /api/wwg/speedtests/{id}/cancel` | 停止，返回 200 和 `SpeedTest` |
| `DELETE /api/wwg/speedtests/{id}` | 删掉一条结果，200。正在进行的返回 409 |
| `GET /api/wwg/speedtests/{id}/live` | SSE，见下 |

过程推送：连接后先补发已有的样本，之后每 250 毫秒一个 `sample`（与 `samples` 的元素相同），`phase` 依次是 `idle`、`up`、`down`。结束时发一个 `end`，内容是完整的 `SpeedTest`，然后服务端关闭连接。连接一个已经结束的测速时，直接发 `end`。

## 出口路由表

`/api/wwg/exit-routes`，`GET`、`POST`；`/api/wwg/exit-routes/{id}`，`GET`、`PUT`、`DELETE`。

```json
{"id": "…", "name": "流媒体走香港", "enabled": true,
 "networks": ["8.8.8.0/24", "2001:4860::/32"],
 "via": "出口编号", "groups": ["使用它的设备组"]}
```

成功时都返回 200：`POST` 和 `PUT` 返回整个对象，`DELETE` 不返回内容。`via` 是 `/api/exit-nodes` 里的编号，或者 `"direct"`（直连，用来从全局出口里排除一部分）。网段重叠时更具体的优先；同样的网段出现两次且设备组有交集时返回 422。只收公网网段，默认路由和内网网段返回 422。

## WWG 设置

### `GET`、`PUT /api/wwg/settings`

```json
{
  "name": "home",
  "fec": "auto",
  "carriers": {"kinds": ["udp", "tcp", "tls"]},
  "addrs": ["udp://203.0.113.10:4433", "tls://[2001:db8::10]:443"],
  "rotate_days": 30,
  "last_rotated": "2026-12-01T00:00:00Z",
  "version": "0.1.0"
}
```

- `name`：网络的名称。
- `fec`：`auto`（线上丢包超过 0.2% 时开）或 `off`。
- `carriers.kinds`：允许的承载种类：`udp`、`tcp`、`tls`、`raw`。
- `addrs`：加入码里写的控制器地址，设备用它连上来。写成 `承载://主机:端口`，IPv6 地址加方括号。
- `rotate_days`：自动更换网络密钥的间隔天数，0 表示不自动更换。
- `last_rotated`、`version` 只读，`PUT` 时忽略。

### `POST /api/wwg/rotate`

立即更换网络密钥，返回新的 settings。设备会自动跟上，不需要重新加入。

## 地区数据库

按地区的合规检查、设备的所在地都靠它。管理员点了才下载，不会自动更新。

### `GET /api/wwg/geo`

所有登录的用户都能取。

```json
{
  "installed": true, "type": "DBIP-City-Lite", "cities": true,
  "built_at": "2026-12-01T00:00:00Z", "size": 131203072,
  "credit": {"text": "IP Geolocation by DB-IP", "url": "https://db-ip.com"},
  "busy": false, "received": 0, "total": null, "error": ""
}
```

- `cities`：有没有城市，还是只到国家。`size` 是占用磁盘的字节数。
- `credit`：数据的许可要求写明的来源，没有要求时给 `null`。页面在显示国家或城市的地方放上这个链接。
- `busy` 为真时，`received`、`total` 是已经收到和一共的字节数，不知道总数时 `total` 给 `null`。页面每 1.5 秒取一次。
- `error`：上一次下载为什么没有成功，成功时给空字符串。

### `POST /api/wwg/geo`

`{"cities": true}` 开始下载，马上返回同样的内容。正在下载时答 409。需要合规检查的 `create` 权限。

没有数据库时，`GET /api/locations/countries`、它下面的 `cities`，以及建立按地区的合规检查，都答 412；只有国家的数据时，列城市和按城市检查答 412。`GET /api/locations/countries` 返回 `[{"country_code": "DE", "country_name": "Germany"}]`。

## 流量记录

`GET /api/events/network-traffic` 与 NetBird 0.86 相同，新的在前。页面不传排序参数。

- 开关、只记录哪些用户组、是否统计流量大小，分别是账号设置里 `extra` 的 `network_traffic_logs_enabled`、`network_traffic_logs_groups`（空数组为全部设备）、`network_traffic_packet_counter_enabled`。不统计大小时，字节数和包数都给 `0`。
- 一条连接由两端各报一次，经转发设备时由发起的设备和转发设备报。`direction` 从报告的设备看：`EGRESS` 是它发起的，`INGRESS` 是别人连进来的。`policy` 只有接收的一端知道，另一端给空字符串。
- 拦截发生在接收的一端，所以只有它的 `num_of_drops` 大于 0。发起的一端不知道结果：没有收到任何回应时，页面显示“已发起”，不写成放行。
- 连接结束后，设备过 20 到 45 秒上报。一直没断的连接每 5 分钟报一次新增的部分，`flow_id` 不变，查询时合成一条。没有流量就不上报，也不为此定时醒来。
- 经出口上网的不记，只记成员之间和写明的内网。保留 7 天，最多约十万条，再多就先丢旧的。设备上的 `wwg status` 会说明正在被记录。这几条写在页面的开关旁边，改了要一起改。
- NetBird 的定义把 `id` 和 `receive_timestamp` 列为必填，却没有说明是什么。这里 `id` 每条不同，`receive_timestamp` 是控制器收到的时间。
- 认不出的一端，`id` 和 `name` 给空字符串，页面显示地址。`user_id` 按发起一方的用户筛选。
- 审计代码是 `wwg.traffic.enable`、`wwg.traffic.disable`、`wwg.traffic.update`。

## 通知和发信服务器

`/api/integrations/notifications/…` 与 NetBird 0.86 相同，另外约定：

- `GET /types` 给出能通知的事件：键是代码，值是简体中文说明，页面按原文找译文。
- 网址方式把事件用 `POST` 发出去，内容是 JSON，格式与下一节的默认格式相同。请求头的值读回来是 `****`。
- `type` 建好以后不能改。
- 应答里的 `last_error` 是最近一次没有送到的原因，一句中文；送到以后就没有这一项。提交时不带它。没有送到的隔一阵再试，三天内都送不到的不再送。
- 网址的主机、端口或协议换了，请求头还是 `****`，答 422，要求重新填写：不然谁能改网址，谁就能把存着的密钥骗出来。
- 停用期间的事不补发。

邮件要有发信服务器才发得出去，NetBird 没有这一项。权限按 `notifications` 模块。

### `GET`、`PUT /api/wwg/mail`

```json
{"host": "smtp.example.com", "port": 465, "security": "tls", "username": "wwg", "from": "wwg@example.com", "password_set": true}
```

`security` 是 `tls`、`starttls`、`none` 之一。`PUT` 不带 `password_set`，可以带 `password`，省略表示保持原来的；换了 `host` 而没有重新填写密码时答 422。`security` 为 `none` 时，除了发给本机，不能带用户名和密码。`host` 为空表示不发邮件。没有设置过时 `GET` 也答 200，`host` 给空字符串。

### `POST /api/wwg/mail/test`

`{"to": "a@example.com"}`，用存好的设置发一封试试，送出后答 200。没有设置时答 412，对方拒绝时答 422 并写明原因。

## 事件外发

`/api/event-streaming` 与 NetBird 0.86 相同，但 `platform` 只有 `generic_http`，发到自己的网址；NetBird 的 `datadog`、`s3`、`firehose` 要用别家的账号，不做，给了答 422。`config` 的键定为 `url`、`headers`（每行一个 `名称: 值`）、`body_template`。

- 每个请求头的值读回来是 `****`。
- 新建时，以及保存一条启用着的时，服务端先发一个测试事件。没有送到就不保存，答 422，例如“测试事件没有送到：对方答了 403。”。停用、删除不发。
- `last_error`、重试和换了主机要重新填写请求头的值，与通知相同。编号是数字，不是数字时答 400。
- 流量记录也会外发，`code` 是 `wwg.traffic`，`meta` 是整条记录。
- 默认内容是 `{"id", "timestamp", "code", "message", "initiator_id", "target_id", "meta", "reference"}`。`body_template` 里可以写 `{{.ID}}`、`{{.Timestamp}}`、`{{.Code}}`、`{{.Message}}`、`{{.InitiatorID}}`、`{{.TargetID}}`、`{{.Meta}}`、`{{.Reference}}`，只做替换，代入的值按 JSON 字符串转义。
- 账号设置 `extra.user_email_mapping_enabled` 打开时，发出去的内容带上用户的邮箱，否则只有编号。

## 诊断资料（远程任务）

发起和列表用 NetBird 的 `/api/peers/{peerId}/jobs`，种类只有 `bundle`。NetBird 把资料传到外面的地址，WWG 只交到控制台，所以 `upload_url` 一律拒绝，另加两个接口：

| 接口 | 说明 |
|---|---|
| `GET /api/wwg/jobs/{upload_key}/bundle` | 下载，`application/zip`，带文件名。要有 `remote_jobs` 的 `create` 权限：里面的东西比页面上看得到的都详细，能发起的人才能下载 |
| `DELETE /api/wwg/jobs/{id}` | 删除。正在进行的答 409 |

- `anonymize_level` 不写或写 `default` 时只换公网地址和网络以外的域名，`strict` 连同内网地址、网卡地址和设备名称。
- `log_file_count` 一份是 1000 行，设备最多取 20 份；页面让人直接选行数。
- `completed_at`、`failed_reason`、`upload_key` 没有值时不出现，不是 `null`。
- 设备不在线、没有运行过 `wwg set remote_jobs=true` 时答 412，正在收集时答 409。`Peer.local_flags.remote_jobs_allowed` 说明设备允许不允许，页面据此写出要运行的命令。
- 控制台最多留 50 份、100 MB、7 天。改这几个数时页面上的说明也要改。

## 没有做成页面的 NetBird 接口

`POST /api/peers/{peerId}/temporary-access`（临时访问）只给 NetBird 网页里的远程桌面和终端用，WWG 没有这两样，服务端答 501。

AI 网关（`/api/agent-network/…`）和反向代理（`/api/reverse-proxies/…`、`/api/events/proxy`）不做，服务端答 501。内置的 SSH 也不做：策略的 `protocol` 不接受 `netbird-ssh`，设备的 `ssh_enabled` 总是 `false`。要登录设备，用系统自己的 SSH，策略放行 TCP 22 端口。

要用第三方服务账号的都不做，服务端答 501：身份同步（`/api/integrations/` 下的 `google-idp`、`azure-idp`、`okta-scim-idp`、`scim-idp`）和设备安全（`/api/integrations/edr/…`、`/api/peers/…/edr/…`）。单点登录的 `type` 只有 `oidc`、`zitadel`、`pocketid`、`adfs`，其余的用通用的 `oidc` 填签发地址。

## NetBird 字段在 WWG 里的取值

| 字段 | 取值 |
|---|---|
| `SetupKeyClear.key` | 完整的加入码。页面分两步显示：先运行 `sudo wwg join --name <名称>`，再按提示粘贴加入码。不拼进命令行，免得本机其他用户从进程列表看到 |
| `AccountSettings.pq_mlkem_mode` | 始终 `strict`，修改请求忽略这一项；页面不提供选项 |
| `Peer.version` | WWG 程序的版本 |
| `Peer.extra_dns_labels` | 只列生效的，不带域名后缀，例如 `db`、`*.app`。页面接上设备自己域名的后缀再显示 |
| `Checks.process_check` | 1 到 32 个程序，每个至少写一个系统里的完整路径，全部在运行才合格。没有写设备那个系统的路径、或者设备不会报告的，算不合格 |
| `Checks.certificate_check` | 1 到 10 份 PEM 文字，每份不超过 8 KB，可以含几张证书，原样存、原样返回。持有其中任何一份签发的客户端证书就合格。服务端按原文认 CA，所以页面保存时不动没有改过的那几份 |
| `Event.activity` | 中文说明，直接显示。`GET /api/events/audit?limit=` 限制条数 |
| `Event.activity_code` | NetBird 的代码，另加 `wwg.exit.route.create` / `update` / `delete`、`wwg.settings.update`、`wwg.key.rotate`、`wwg.speedtest.start`、`wwg.mfa.enable` / `disable`、`wwg.login.fail`、`wwg.peer.leave` / `pending`、`wwg.job.download` / `delete`、`wwg.mail.update`。通知、事件外发的增删改用 NetBird 的 `integration.create` / `update` / `delete` |
| `ExitNode.peers` | 一台设备只能属于一个出口，否则返回 422 |
| `Peer.connection_ip` | 控制器看到的地址；经中继时是中继看到的地址 |
