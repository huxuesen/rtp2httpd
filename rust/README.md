# rtp2httpd-rs（Rust 核心 MVP）

`rtp2httpd` 的 Rust 核心重写，位于 `rust-mvp` 分支的 `rust/` 目录，
与 C 源码（`src/`）并存对照，互不影响。许可证 GPL-2.0，与上游一致。

定位：只做核心转发——组播 RTP/UDP 转 HTTP + 电信/中兴制式 FCC
快速换台。依赖只有 `socket2` + `libc`，无 async 运行时：
每频道一线程（拥有 UDP socket、重排缓冲、FCC 状态机），
每 HTTP 客户端一线程（有界队列，慢客户端丢包计数、不拖垮他人）。

## 已实现

- CLI 兼容子集（见下表），未知参数报错退出，不静默忽略。
- `GET /rtp/<组播IP>:<端口>[?fcc=<IP>:<端口>]`、`GET /udp/<IP>:<端口>`
  转 HTTP TS 流（`Content-Type: video/MP2T`，close 分隔）。
- 组播按 `--upstream-interface-multicast` 指定网卡 join
  （接口 IP 绑定 + 尽力 `SO_BINDTODEVICE`），`--mcast-rejoin-interval`
  定期 rejoin；最后一个客户端断开后 leave。
- RTP 头剥离（含 CSRC、扩展头、padding）；裸 TS 也接受。
- 小窗口乱序重排（默认 64 包 / 200ms 超时跳过，`--reorder-window`、
  `--reorder-timeout-ms` 可调）；同源复用：同一组播组只 join 一份，
  多个 HTTP 客户端共享。
- 电信/中兴/烽火 FCC：FMT 2 请求三连发 → FMT 3 响应（含端点更新、
  重定向 ≤5 次、媒体端口 NAT 打洞空包）→ 单播突发 → FMT 4 同步后
  join 组播 → 首个组播包序号 S 触发 FMT 5 终止（S+2）→ 单播追到
  S-1（或尾部静默 100ms）后按序号无缝交接。信令超时
  （默认 500ms，`--fcc-timeout-ms`）自动降级纯组播，不黑屏等待。
  **注意：FCC 只做了协议实现与编解码单测，尚未在真实线路实测。**
- `GET /status`（路径可配）：JSON，含活跃频道、客户端数、收发字节、
  慢客户端丢弃数、FCC 状态。
- `GET /playlist.m3u`：配置 `--m3u-url`（别名 `--external-m3u`）后
  拉取上游清单，把 `rtp://`/`udp://` 地址改写为本机 `/rtp/` 形式
  （保留 `fcc=` 等查询参数）；未配置返回 404 说明。
- OpenWrt apk 打包骨架（`openwrt/` + CI），包名 `rtp2httpd-rs`，
  与 C 版并存。

## 未实现（明确清单）

- RTSP 转 HTTP、时移回看、catchup、中兴 x-NAT、STUN 穿透
  （`--upstream-interface-rtsp`、`--rtsp-user-agent` 只解析不生效）。
- 华为 FCC（`fcc-type=huawei` 会记日志并降级纯组播）。
- Web 播放器、状态页 HTML（只有 JSON 状态）、EPG、台标。
- DLNA/DMS/DMC、HDHomeRun、SSDP/UPnP、视频截图、LAN 服务。
- HTTP 反代（`/http/`）、HLS、配置文件（INI）读取、LuCI 界面。
- FEC 前向纠错（C 版有）、`MSG_ZEROCOPY`、多 worker 进程模型
  （`--workers` 接受但忽略）。
- 清单拉取只支持 `http://`（无 TLS），无定时更新、无缓存。

## 与 C 版参数对照

| C 版参数 | Rust MVP | 说明 |
|---|---|---|
| `-C` / `--noconfig` | ✅ | 不读配置文件（唯一模式） |
| `--listen <ip> <port>` | ✅ | 也接受 `<ip>:<port>`、`<port>`、可多次 |
| `--upstream-interface` | ✅ | 网卡名或 IPv4 |
| `--upstream-interface-multicast/-fcc` | ✅ | |
| `--upstream-interface-rtsp` | 解析 | RTSP 未实现 |
| `--fcc-listen-port-range` | ✅ | 本地 FCC 端口段，环形扫描 |
| `--mcast-rejoin-interval` | ✅ | 秒，0 关闭 |
| `--maxclients` | ✅ | 默认 32 |
| `--workers` | 解析 | 线程模型不同，忽略 |
| `--udp-rcvbuf-size` | ✅ | |
| `--status-page-path` | ✅ | JSON 而非 HTML |
| `--player-page-path` | 解析 | 播放器未实现 |
| `--rtsp-user-agent` | 解析 | RTSP 未实现 |
| `--external-m3u` | ✅ | 别名 `--m3u-url`，仅 http |
| 其他（`--dlna-*`、`--hdhomerun` 等） | ❌ | 报错退出 |

已知行为差异：FCC 信令超时默认 500ms（C 版 80ms，可用
`--fcc-timeout-ms 80` 对齐）；交接时缓冲的组播包立即刷入重排缓冲
（C 版等下一个组播包到达才刷，靠序号去重，结果等价）；
重排窗口默认 64 包（C 版无 FEC 时 32）。

## 本地构建与测试

```sh
cd rust
cargo test
cargo build --release
./target/release/rtp2httpd-rs --help
```

aarch64 musl 静态二进制与 apk 由 CI 构建
（`.github/workflows/rust-mvp.yml`）：push 到 `rust-mvp` 分支自动
跑测试、构建 x86_64 与 aarch64 二进制并打 apk，产物在
Actions artifact 里。不要在 OpenWrt buildroot 里现编 Rust。

## 光猫上并排测试（5141）

融合层（iptv-v2 l3_fusion：pon0.2802 业务 / pon0.80 组播、DHCP、
omcproxy）与 http_proxy 端口解耦，所以 Rust 版听 5141 与 C 版 5140
并排跑不冲突。注意 **FCC 监听端口段不要与 C 版撞**：C 版用
40000-40100，Rust 版默认配置给 40100-40200。

装 apk（从 CI artifact 下载后传到光猫）：

```sh
apk add --allow-untrusted ./rtp2httpd-rs-*.apk
uci set rtp2httpd-rs.main.disabled='0'
# 按需改监听/上游网卡（默认 listen 5141、组播 pon0.80、FCC pon0.2802）
uci commit rtp2httpd-rs
/etc/init.d/rtp2httpd-rs enable
/etc/init.d/rtp2httpd-rs start
```

或不用 apk，直接跑静态二进制：

```sh
./rtp2httpd-rs -C --listen 192.168.0.1 5141 \
  --upstream-interface pon0.2802 \
  --upstream-interface-fcc pon0.2802 \
  --upstream-interface-multicast pon0.80 \
  --fcc-listen-port-range 40100-40200 \
  --mcast-rejoin-interval 30 \
  --maxclients 32 \
  --udp-rcvbuf-size 1048576 \
  --status-page-path /status
```

验证：浏览器开 `http://192.168.0.1:5141/status`；播放器把清单里
5140 换成 5141 播一个带 `?fcc=124.132.240.66:15970` 的频道，
看换台速度和日志里的 FCC 状态（requested → unicast-active →
mcast-requested → handoff done），与 C 版同频道对比首帧/换台/CPU/内存。

## 两种接法

1. **并排测试**：Rust 版听 5141，C 版 5140 不动，清单地址改端口
   即可对比；出问题停掉 Rust 版即可，零风险。
2. **正式接管**：停掉 C 版实例（`uci set rtp2httpd.iptv_v2.enabled='0'`
   或对应实例停用），Rust 版改听 5140
   （`uci set rtp2httpd-rs.main.listen='192.168.0.1:5140'`），
   清单不用改；FCC 端口段此时可改回 40000-40100。

卸载/回滚：`apk del rtp2httpd-rs`（配置在 `/etc/config/rtp2httpd-rs`，
按 apk 惯例可能保留，手动删即可），C 版不受影响。
