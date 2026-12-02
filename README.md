# 双隔离网 DHCP 中转演练

两台隔离网共用一台 DHCP 服务端的换机前检查。网页发起样例请求，报文走**真实的
IPv4 UDP 回环**（每网终端、每网中转、上游服务端分别是独立套接字），只演示
`DHCPDISCOVER` 与 `DHCPOFFER`。无第三方依赖，Python 3.11 标准库实现。

## 快速开始

```bash
docker compose up --build
# 打开 http://localhost:8080/
```

本机裸跑（同样无需安装依赖）：

```bash
python3 -m dhcplab.server --config config/lab.json --host 127.0.0.1 --port 8080
```

运行验收测试：

```bash
python3 -m unittest discover -s tests -v
```

## 演示要点

| 能力 | 操作 |
| --- | --- |
| 两网共用同一事务号与客户端标识 | 「两网同号发送」按钮，或勾选两网后提交（xid 留空自动生成） |
| 应答各回原网 | 每网终端只从本网中转收 OFFER；地址落在本网 `subnet` 内 |
| 切换上游 | 「路由状态」表里的下拉框；新请求立即发往新上游 |
| 已转发请求仍由原服务端应答 | 切换时有在途请求，事务表会标「仍由 X 应答（当前路由 Y）」 |
| 迟到应答一律丢弃 | 完成或超时后，中转/终端均按事务状态丢弃并计数 |
| 调整应答延迟 | 「应答延迟」滑块，按上游设置，只影响之后到达该服务端的请求 |
| 每笔发往哪里、各网收到什么 | 「事务」表 + 「各网收到的地址」卡片 + 「事件流」 |

### 拓扑与寻址

```
隔离网一：终端 --UDP--> 中转(giaddr 10.0.1.1) --UDP--> 服务端（按 giaddr 选 scope）
隔离网二：终端 --UDP--> 中转(giaddr 10.0.2.1) --UDP--> 服务端（按 giaddr 选 scope）
```

- 网络一默认走「服务端 A」，网络二默认走「候选服务端 B」；两个上游都同时配置了
  `LAN1`、`LAN2` 两个作用域，切换后仍能服务原网。
- 服务端按 `giaddr` 选作用域，因此两个隔离网可以共用同一台服务端而不会串地址。
- 事务以 `(网络, xid, 客户端标识)` 为键，两网可安全地使用完全相同的事务标识。
- 中转只接受 `giaddr = 0` 且来自本网终端端口的 DISCOVER，转发时写入本网 `giaddr`；
  只把 OFFER 回送给该事务登记的本网终端地址，并校验来源端口确为本事务登记的上游。
- 事务完成（收到 OFFER）或超时后立即移出在途表；迟到 OFFER 在「中转」与「终端」
  两层都会命中丢弃逻辑并计入 `late_dropped`。

## 配置

`config/lab.json`（Compose 以只读卷挂载，可直接改后重启）：

- `upstreams[]`：`id`、`label`、`server_ip`（DHCP server-id）、`listen_port`（0 为随机）、
  `delay_ms`（初始应答延迟）、`scopes`（按网络 id 的地址池 `a-b`、router、dns、租期）。
- `networks[]`：`id`、`label`、`subnet`、`relay_ip`（giaddr，须在 subnet 内）、
  `listen_port`（中转端口，0 为随机）、`upstream`（初始上游）。
- `lab`：默认/最大超时与延迟上限、默认客户端标识和 MAC。

启动时会校验：网络 id 与上游 id 不重复、`relay_ip` 在子网内、地址池不越出子网、
上游引用的作用域存在。上游缺少某网作用域时会在事件流给出告警（切过去会无人应答）。

## HTTP 接口

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/state` | 网络、上游、事务、事件、收到的地址的完整快照 |
| POST | `/api/request` | `{xid, client_id, mac, networks, timeout_ms}`，`networks` 为 `"both"` 或 id 列表 |
| POST | `/api/switch` | `{network, upstream}` |
| POST | `/api/delay` | `{upstream, delay_ms}` |
| POST | `/api/reset` | 清空事务/事件/租约并恢复路由与延迟 |

## 实现说明与边界

- 仅实现 DISCOVER/OFFER 编解码（BOOTP 头 + magic cookie + 必要选项）；不做
  REQUEST/ACK/续租，不模拟广播域与真实二层转发。
- 「隔离」是逻辑隔离：全部套接字绑定在回环上，两网的中转/终端互不可见；真实网络
  中应分别位于不同网段或 VLAN。
- 上游切换是应用层登记：新请求按当前路由发送，已发出的报文无法撤回，仍由原服务端应答。
- 地址分配在内存中按客户端标识去重，重启即清空；重置会恢复初始延迟与路由。
