# Proxy

Fork from: <https://github.com/cyfdecyf/cow>

## New Features

* default allow all ports
* `tunnelAllowedPort` support `*` to allow all ports.
* optional HTTP(S) and WebSocket traffic capture with an automatically generated CA.
* region groups with a password-protected web console and a mixed HTTP/SOCKS5 port per group.

## 地区分组代理

在 rc 配置文件（Unix 默认 `~/.cow/rc`）中填入自己的后台密码，然后运行 `cow -group`。示例中的占位文字需替换。

```ini
groupAdminPassword = 替换为自己的后台密码
```

修改 `groupAdminPassword` 后重启即可更换密码。rc 中的密码是明文，在 Unix 上可用 `chmod 600 ~/.cow/rc` 限制读取。已有数据库在省略该配置项时沿用上次的密码。旧环境变量 `COW_GROUP_ADMIN_PASSWORD` 仍可用于未配置密码的新库初始化。

1. 打开 [分组管理后台](http://127.0.0.1:7780/)，以用户名 `admin` 和刚设置的密码登录。
2. 设置所有分组共用的代理用户名和密码。HTTP 使用 Basic 代理认证，SOCKS5 使用用户名和密码认证。
3. 按出口 IP 所在地区建组，例如「香港」。为该组选择一个空闲端口，例如 `9101`，然后逐行添加属于这个地区的上游代理。可混用两种协议。

```text
socks5://upstream-user:upstream-password@hk1.example:1080
http://hk2.example:3128
```

在客户端将 HTTP 或 SOCKS5 代理都指向 `127.0.0.1:9101`。以下两条命令使用同一个组端口，curl 会提示输入共享代理密码。

```sh
curl --proxy http://127.0.0.1:9101 --proxy-user client https://example.com/
curl --proxy socks5h://127.0.0.1:9101 --proxy-user client https://example.com/
```

每个 HTTP 请求或新建的 TCP 隧道都轮换组内的起始上游。建立连接失败时按顺序尝试同组其余上游，全部失败则向客户端返回错误。SOCKS5 支持 TCP CONNECT。通过 HTTP 上游建立隧道时，上游需要允许 CONNECT 到目标端口。保存分组和共享账号后，新连接立即使用新配置。

SQLite 中的后台密码和共享代理密码以哈希保存。分组、端口、上游 URL 和账号配置保存在 rc 同目录的 `groups.sqlite3`（Unix 默认 `~/.cow/groups.sqlite3`）。上游 URL 包含连接上游所需的原始凭据，备份也应妥善保管。以后直接运行 `cow -group` 即可恢复。

也可以在 rc 中启用分组模式。该模式仅启动管理后台和数据库中配置的分组端口。默认两者都只监听本机，需要给局域网客户端使用时，可将 `groupBindIP` 设为服务器的局域网 IP。

```ini
groupMode = true
groupAdminAddr = 127.0.0.1:7780
groupBindIP = 127.0.0.1
groupDBFile = ~/.cow/groups.sqlite3
```

相应的命令行参数为 `-group-admin`、`-group-bind` 和 `-group-db`。若重启时已有其他程序占用了保存的端口，COW 会报告端口并退出，释放端口后即可重新启动。

### A 通过 B 选择出口节点

例如 B 的「香港」组监听 `9101`，有三个出口节点。可以让客户端一直连接 A 的同一个代理端口，由 A 的配置决定使用哪个出口。A 和 B 都需要运行支持链式代理的版本。

1. 在 B 后台配置「香港」组的三个上游，并在「访问账号」设置 B 的共享代理用户名和密码。确保 A 能访问 B 的管理 API 和分组端口。例如 B 的局域网地址是 `192.168.1.20`，可设置 `groupAdminAddr = 192.168.1.20:7780` 和 `groupBindIP = 192.168.1.20`。
2. 在 A 后台点「连接远端分组」，输入 B 的管理 API 地址（例如 `http://192.168.1.20:7780/api/v1/groups`）和 B 的后台密码，读取目录。已有 A 分组可在编辑页点「改用远端分组」沿用原监听端口。目录列出 B 本机配置的分组和节点，后台密码仅用于本次读取。使用 HTTPS 反向代理时也可以填写完整的 HTTPS 接口地址。
3. 选择远端地区和节点策略，设置 A 的本地监听端口，输入 B 的共享代理用户名和密码后保存。代理主机默认取自 API 地址，管理域名与代理主机不同时可单独填写。客户端访问 A 时使用 A 自己的共享代理账号。

A 到 B 的代理流量使用带认证的 HTTP 连接。管理 API 的 HTTPS 只保护目录读取；跨公网转发时可让 A 通过 VPN 或加密隧道连接 B 的分组端口。

| 节点策略 | B 如何选择出口 |
| --- | --- |
| 轮询 | 在所选组内依次轮换起始节点。 |
| 随机 | 每次随机选择组内一个起始节点，允许连续选中同一节点。 |
| 固定 | 始终使用所选节点。节点被删除或连接失败时，本次访问失败。 |

轮询和随机在建立出口连接失败时尝试同组其他节点。B 增删节点会影响后续连接，固定选择在 B 重启或调整节点顺序后仍有效。更换固定节点的上游 URL 或凭据会生成新的节点标识，需要在 A 重新读取目录并选择；B 更换监听端口后也需要在 A 重新读取并保存。

目录接口使用 HTTP Basic 认证，用户名为 `admin`。可以用以下命令查看 B 对 A 提供的组名、分组端口、节点 ID 和脱敏地址，curl 会提示输入 B 的后台密码。

```sh
curl --user admin http://192.168.1.20:7780/api/v1/groups
```

## Traffic capture

Traffic capture is disabled by default. Add these options to the rc file:

```ini
capture = true
captureDir = ~/.cow/capture
captureDomainFile = ~/.cow/domain.list
```

The domain file contains one domain per line. Blank lines and lines beginning
with `#` are ignored; an entry also matches its subdomains. An empty file
captures nothing. Use a line containing only `*` when every domain should be
captured:

```text
# capture targets
example.com
api.service.local
```

Each request is saved as
`captureDir/logs/YYYYMMDD/domain/api-name_HHMMSS.nanoseconds.log`. Date and
domain directories are created automatically. Text bodies remain readable;
binary or content-encoded request/response bodies are stored as streaming
Base64 and marked with `encoding: base64`.
WebSocket data is appended to its handshake log in both directions. HTTPS and
WSS are decrypted locally with a generated CA. On first start, COW creates
`cow-ca.crt` and `cow-ca.key` in `captureDir`; keep the private key secret.

SOCKS5 connections are captured when they contain a recognized HTTP method or
a TLS ClientHello advertising HTTP. TLS without ALPN is captured on ports 443
and 8443. Other SOCKS5 protocols remain byte-for-byte transparent. With a
SOCKS5-only listener, copy `cow-ca.crt` from `captureDir`; add an HTTP listener
if the certificate also needs to be downloadable over `/cow-ca.crt`.

Download the public CA from `http://<proxy-address>/cow-ca.crt`, then install
it as a trusted root on the client. For example on macOS:

```sh
sudo security add-trusted-cert -d -r trustRoot \
  -k /Library/Keychains/System.keychain ~/.cow/capture/cow-ca.crt
```

Certificate pinning is intentionally not bypassed. Capture logs contain full
request and response data, including credentials and cookies; use this only on
systems and traffic you are authorized to inspect.

## HTTP plugin storage

Enable the a572 decoder and asynchronous SQLite storage:

```ini
plugin = masterrummy
pluginDBFile = ~/.cow/plugins.sqlite3
```

Only complete, successfully decrypted a572 `/i.php` transactions are inserted.
The database includes raw request/response bytes, decoded content and indexed
action/uid/request-time fields. HTTPS/SOCKS5 use the existing capture whitelist.
See [plugin configuration, schema and queries](plugins/README.md) for details.

## Install

Builds require Go 1.21 or newer. SQLite uses a pure-Go driver (no CGO required).

### Docker

```sh
docker run -p 7777:7777 ppcelery/cow:latest
```

you can mount your own config rc to `/etc/cow/rc`

### Manual

```sh
go install github.com/Laisky/cow@latest
```

Show Sample config:

(save your config file at `$HOME/.cow/rc`)

```sh
# write default config
cow -sample > $HOME/.cow/rc
```

Add systemd service:

```sh
# check
cow -systemd

# install systemd service
cow -systemd > /etc/systemd/system/cow.service

sudo systemctl enable --now cow
```
