# rtp2httpd-rs（全 Rust 版）

`rtp2httpd` 的 Rust 重写，位于 `rust-mvp` 分支的 `rust/` 目录，
与 C 源码（`src/`）并存对照，互不影响。许可证 GPL-2.0，与上游一致。

定位：功能对等替代 C 版日常使用。依赖只有 `socket2` + `libc`，
无 async 运行时：每频道一线程（拥有 UDP socket、重排缓冲、FCC
状态机），每 HTTP 客户端一线程（有界队列，慢客户端丢包计数、
不拖垮他人；写出合并批量发送，缩略图并行探测不互相拖慢）。

## 已实现

### 核心转发
- `GET /rtp/<组播IP>:<端口>[?fcc=<IP>:<端口>][&fcc-type=huawei][&fec=<端口>]`、
  `GET /udp/<IP>:<端口>` 转 HTTP TS 流。组播 socket **绑组地址**
  过滤（绑 0.0.0.0 会在 omcproxy M2U 环境收到全部频道流量）。
- 同源复用、乱序重排（64 包/200ms，FEC 时 512）、RTP 头剥离、
  裸 TS 接受、定期 rejoin、末客户端断开 leave。
- HEAD 探测只回头不占名额；懒发响应头，无数据 5 秒回 503。

### FCC 快速换台
- 电信/中兴/烽火制式：FMT2 请求三连发 → FMT3 响应（端点更新、
  重定向 ≤5、NAT 打洞）→ 单播突发 → FMT4 同步 join 组播 →
  FMT5 终止 → 序号对齐无缝交接。信令超时默认 80ms（与 C 版一致）
  降级纯组播。**已在山东联通临沂中兴线路实测**（FCC 服务器响应
  不稳定时自动降级，与 C 版行为一致）。
- 华为制式（`fcc-type=huawei`）：FMT5 请求（32B，带本地 IP 与
  信令端口）→ FMT6 响应决策表（无单播/单播/重定向）→ NAT 打洞
  包 → 双 socket（媒体 P / 信令 P+1）单播突发 → FMT8 同步 →
  FMT9 终止交接。协议编解码有单测对照 C 版；**无华为线路实测**。

### RTSP 转 HTTP
- `GET /rtsp/<host>:<port>/<path>` 与播放列表里的 `rtsp://` 源。
- OPTIONS/DESCRIBE/SETUP/PLAY/TEARDOWN、UDP 双端口、TCP
  interleaved 回退、Digest/Basic 鉴权、重定向、keepalive。
- 中兴 x-NAT 穿透（x-NAT header + UDP 身份打洞包）、STUN 映射
  发现（`--rtsp-stun-server` 解析兼容，见差距说明）。
- 时移回看：catchup/playseek 等 query 参数按 C 版规则拼入
  RTSP URL。本地假 RTSP 服务器集成测试覆盖握手+收流；
  临沂中兴回看已实测可播（7 天时移）。
- TCP interleaved 数据面批量收包：游标缓冲免 memmove、64KB
  大读、payload 直写输出缓冲（无逐包分配/队列/重排），首批
  立即下发、稳态 64KB/8ms 合并。OPTIONS+DESCRIBE 流水线
  实测中兴边缘不响应第二个请求，已否决，握手保持顺序四步。

### 播放列表与具名服务
- `--external-m3u <url>`（别名 `--m3u-url`）拉取上游清单，
  `--external-m3u-update-interval` 定时刷新（默认 7200s）；
  配置文件 `[services]` 内嵌清单。https 拉取走系统 curl/wget
  （二进制不带 TLS 栈）。
- 每频道生成具名服务 URL `http://<host>/<分组>/<频道>`
  （重名自动 /2、/3），`/playlist.m3u` 输出改写后清单，
  保留 EXTINF 属性与 EPG `url-tvg` 头。rtp/udp/rtsp/http 源
  及 `http://host:port/rtp/...` 包裹形式都识别。
- `/epg.xml`、`/epg.xml.gz`：按清单 url-tvg 代理 EPG，缓存 1 小时。

### Web 界面
- `/player`（路径可配）、`/status`（路径可配）：原版 web-ui
  React SPA 前端产物内嵌（与 C 版同一套，含 MSE 播放、节目单/
  EPG、catchup；status 含连接列表、流量、日志 SSE、管理操作
  断开客户端/改日志级别/清日志/重载清单）。status 数据由
  Worker 真实指标填充（pool/send 统计为 0，Rust 版无对应池）；
  restart-workers 返回 501（线程模型，重启服务代替）；cast
  API 为空设备桩（castEnabled=false，DMC 未实现）。
  `?format=json` 或 `/api/status` 仍返回原 JSON（兼容不变）。
- `/` 有清单时同播放器页。

### HTTP 反代
- `GET /http/<host>/<path>`、`GET /https/<host>/<path>` 流式反代，
  Range 透传，chunked 解码；HLS 清单自动改写分片 URL 走反代。
  https 上游走系统 curl/wget 缓冲转发（非流式）。

### HDHomeRun / DLNA
- `--hdhomerun`：`/discover.json`、`/lineup.json`、
  `/lineup_status.json`、`/lineup.post`、`/device.xml`、
  `/auto/v<频道号>`，UDP 65001 发现回复（C 版无 UDP 发现，
  本版额外提供；回复不带 BASE_URL tag，见差距）。
- `--dlna-dms`：SSDP 通告/M-SEARCH 响应（239.255.255.250:1900），
  `/dlna/device.xml` 描述、ContentDirectory Browse（分组文件夹）、
  SCPD、control/event 端点（事件订阅只接受不推送）。

### FEC
- 中国 IPTV 头端私有 RS-FEC（PT 97/127，12B FEC 头，k+m 组）：
  解析、组管理、Reed-Solomon 恢复（k=100,m=5 硬编码矩阵与
  C 版一致），混在媒体端口或 `?fec=<端口>` 独立端口都支持，
  恢复包喂回重排缓冲。**无真实 FEC 线路实测**。

### 配置兼容
- CLI 兼容 C 版全部长选项（--listen/--config/--noconfig/
  --maxclients/--workers/--external-m3u/--hdhomerun/--dlna-dms/
  --r2h-token/--hostname/--app-path-prefix 等），未知参数报错。
- INI 配置文件：`[global]` 键值、`[bind]` 监听、`[services]`
  内嵌清单；默认读 `/etc/rtp2httpd.conf`，`-C` 禁用，CLI 覆盖。
- `r2h-token` 鉴权（query 或 X-R2h-Token 头）、CORS 配置、
  XFF 日志、pid-file、video-snapshot（`?snapshot=1` 调 ffmpeg
  截一帧 JPEG，需系统有 ffmpeg）。

## 未实现 / 已知差距（明说）
- LuCI 界面：无（用 uci 配置 + init 脚本）。
- DLNA DMC（投屏控制端）：`--dlna-dmc` 只解析不生效；
  DMS 事件推送、Search、分页简版。
- HDHomeRun UDP 发现回复不带 BASE_URL/LINEUP_URL tag，
  非 80 端口时客户端自动发现可能连不上（手动加 discover.json 可用）。
- https 上游（清单/EPG/反代）靠系统 curl/wget，无则不可用；
  https 反代为缓冲转发非流式。
- RTSP STUN：`--rtsp-stun-server` 解析兼容，穿透以 x-NAT 为主路径。
- 多 worker 进程模型：`--workers` 为 epoll Worker 线程数（非 fork 进程）。
- `MSG_ZEROCOPY`：实测光猫 loopback 64KB 块 zerocopy 224-276MB/s
  反慢于 writev 268-397MB/s（页钉住开销），不做；sendmmsg 对 TCP
  流无收益。access-log 文件输出（只解析）、log-format 定制：无。
- 华为 FCC、FEC、RTSP 回看均无真实线路实测（见各节标注）。

## 构建与测试

```sh
cd rust
cargo test
cargo build --release
./target/release/rtp2httpd-rs --help
```

aarch64 musl 静态二进制与 apk 由 CI 构建
（`.github/workflows/rust-mvp.yml`），arch `aarch64_cortex-a53`。
不要在 OpenWrt buildroot 里现编 Rust。

## OpenWrt 安装（原版替身包）

CI 生成的 apk 文件名带 rust 与北京时间分钟
（如 `rtp2httpd-rust-99.0.2.0-r10-20270102-0930.apk`），
但**包名、二进制、init、UCI 配置与 C 版完全同名**
（包 `rtp2httpd`、`/usr/bin/rtp2httpd`、`/etc/init.d/rtp2httpd`、
`/etc/config/rtp2httpd`，provides `rtp2httpd-any`），
是原版的直接替身：luci-app-rtp2httpd 与 rtl9617c iptv-v2
插件（写 `iptv_v2` 实例并重启服务）无感识别。包版本号用
`99.<Rust版本>-r<修订>` 方案（如 Rust 0.2.0 → `99.0.2.0-r10`）：
99. 前缀保证高于上游 C 版任何可预见版本（3.17.2/3.19.0/4.0.0…），
`apk upgrade` 走固件 feed 不会把本包覆盖回 C 版
（apk-tools 不支持 epoch，故用 99. 前缀）。

```sh
apk add --allow-untrusted ./rtp2httpd-rust-*.apk
```

装完即替换 C 版（旧 `rtp2httpd-rs` 并排包如有先 `apk del`）。
默认配置带禁用的 `iptv_v2` 实例骨架；经 iptv-v2 LuCI 启用
HTTP 代理（backend 选 rtp2httpd）或手工 `uci set
rtp2httpd.iptv_v2.enabled='1'` 后重启服务即可。
验证：`http://192.168.0.1:5140/status`、`/player`、`/playlist.m3u`。

回滚：从固件 feed 重装原版需显式降级
`apk add --force-broken-world rtp2httpd=3.17.2-r1`（版本号以
feed 实际为准，或刷回带 C 版的固件），配置同名同格式不用改。
