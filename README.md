# GoPass 1.10.0

GoPass is a Windows **process-whitelist transparent TCP proxy**. Its job is intentionally narrow: detect TCP connections belonging to whitelisted processes, transparently intercept IPv4 TCP traffic, and forward those connections through one configured upstream SOCKS5 or HTTP CONNECT proxy.

## 核心功能

- **进程白名单透明劫持**：只有白名单中的程序会被 GoPass 劫持。
- **非白名单程序直连**：其他程序保持 Windows 原有网络路径，不经过 GoPass 的上游代理。
- **IPv4 TCP**：当前透明拦截范围限定为 IPv4 TCP。
- **上游 SOCKS5 / HTTP CONNECT**：白名单程序统一使用设置页配置的上游代理。
- **本地 Web UI**：`http://127.0.0.1:8080`，只有三个页面：状态、进程白名单、设置。
- **实时进程状态**：按程序名、PID 或目标地址查找 IPv4 TCP 连接，可直接加入或移出白名单。
- **转发缓冲区**：高级设置中可选 32 KB–1 MB，默认 **64 KB**。

## 快速使用

1. 在 `config.json` 所在目录以管理员身份运行 `gopass.exe`。首次运行会生成默认配置，也可以用 `-config` 指定配置文件路径。
2. 打开[本地控制台](http://127.0.0.1:8080/)，在「设置」确认上游代理。默认使用 SOCKS5 和 `127.0.0.1:9192`，需要有对应的代理服务在运行。
3. 在「连接状态」搜索程序，点击「加入白名单」。还没联网的程序可以在「进程白名单」中选择文件或粘贴完整路径。
4. 让目标程序重新建立连接，再点击「代理连接」查看结果。修改白名单不会切断或改道已有连接。

## 连接状态

点击「全部连接」「代理连接」或「直连连接」筛选列表。点击程序、PID 或连接数表头排序。目标地址旁的 `+N` 可展开其余地址。页面约每 3 秒刷新，查阅时可以暂停。

状态按 Windows IPv4 TCP 快照和 GoPass 现有转发映射归类，不计监听端口和 GoPass 自身。代理表示连接已映射到本地转发器，上游是否连接成功仍取决于代理服务。同一 PID 可能同时有代理和直连连接，会分两行显示，全部进程数按 PID 去重。

## 进程白名单

选择文件时只读取文件名，不上传文件。粘贴 `"C:\Program Files\Example\App.exe"` 与输入 `App.exe` 效果相同。白名单不区分大小写，影响所有同名进程。误操作可在提示消失前点击「撤销」。

## 设置

可以在代理地址栏粘贴 `127.0.0.1:9192` 或 `http://127.0.0.1:8118` 形式的上游地址。支持 SOCKS5 和 HTTP CONNECT，请填写上游代理实际监听的端口。

「高级设置」可以修改转发缓冲区，并查看 TProxy 端口和控制台地址。上游与缓冲区一次保存，保留配置文件中的上游凭据。切换控制台页面时保留未保存的修改。

## 明确不做

GoPass 不提供：

- GeoIP / GeoSite
- 域名/IP 分流
- DNS Relay / Fake-IP
- SNI 路由分流判断（仅在 443 端口提取 TLS SNI 域名供上游代理建连）
- UDP / QUIC 代理转发（仅阻断白名单进程的 UDP/443 QUIC 以促使其回落 TCP）
- 自动选路、测速、探测、路线评分
- 多线路和复杂规则系统
- 其他无关业务逻辑

## 工作方式

```text
Windows TCP connection
        |
        v
进程 PID / 程序名关联
        |
   ┌────┴────┐
   │ 白名单？ │
   └────┬────┘
      是 │ 否
         │
         v
   WinDivert IPv4 TCP
         |
         v
       TProxy
         |
         v
 SOCKS5 / HTTP CONNECT
         |
         v
      Internet

未在白名单：保持原连接，直接访问 Internet
```

GoPass 需要管理员权限运行，因为 WinDivert 需要提升权限。

## 更新日志

当前版本为 **v1.10.0**，详见[更新日志](CHANGELOG.md)。
