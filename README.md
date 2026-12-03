# CheckTurn — TURN 中继海选

[批量探测及下载](https://sock.chengnice.dpdns.org)的结果由同步服务写入 `candidates.txt`，供每天 05:17（北京时间）的全量任务复测。

[榜单](https://lc69282940.github.io/CheckTurn/)只显示当前观测为「正常」且带宽大于零的记录，按带宽降序排列。全量任务的 `rank.csv` 产物包含本轮所有观测结果，含失败和缺测。探针从 GitHub Actions 测量，延迟和带宽仅供该运行环境下横向参考。

## 候选格式

```text
turn://relay.example:3478
turn://user:pass@relay.example:3478
relay.example:3478
relay.example:3478|user|pass
relay.example:3478|user:pass
```

每行填写一个 IPv4 或主机名和端口。`#` 后可以写注释。多个等价写法归一后只测一次。维护的公开候选 URI 沿用原有字段。

## 结果与更新规则

| 字段 | 含义 |
|---|---|
| 出口IP、延迟秒 | 验证后的出口 IP 和取得 IP 的请求耗时 |
| Google状态码、Google跳转 | Google 首页的 HTTP 状态和跳转去向。`google.com.hk` 跳转记为「大陆判定」 |
| 并发 | 两次同时发起的请求中返回 204 的次数 |
| 带宽MB/s | 为兼容保留原 CSV 列名，数值单位是 MiB/s。只记录成功下载完整 500,000 字节的样本 |
| 风控值、纯净度、是否家宽、是否原生 | IPPure 提供的观测。指标缺失时显示「未取到」 |
| 国家、城市、州、运营商、AS、代理标记、机房标记 | 可选的出口归属数据 |
| 判定 | 「正常」要求 Google 首页返回 200、无跳转且取得有效带宽样本。「缺测」表示没有足够信息作判定 |

全量任务核验每个分片都覆盖相应候选后才发布。候选只有在连续三个北京时间日期均观测到不合格时才移除，缺测与未运行的日期不会推进计数。旧版没有日期的失败计数在首次迁移时从零开始。

增量事件 `incremental-sweep` 接收 `client_payload.candidates`，格式为候选字符串数组或多行文本。复测未通过的记录会离开榜单，工作流另外记录最近观测和最近成功时间。仅经增量进入的记录在下次发布时检查是否超过 48 小时，写入 `candidates.txt` 的候选参加日扫。
