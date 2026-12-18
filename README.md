# AnyTLS C 服务端 v0.1

独立的 Linux 服务端，支持 TCP 双向转发、UDP over TCP v2、密码认证和 TLS 会话复用。兼容 anytls-client 0.0.13 与 Mihomo 1.19.31。服务端只监听一个 TCP 端口，UDP 数据报经同一条 TLS 连接传输。

## 在 Padavan 上运行

MI-R4A 有两种构建，启动参数相同。

| 版本 | 运行条件 | 可执行文件 |
|---|---|---|
| Padavan 动态版 | MIPS32r2 小端，固件提供 `ld-uClibc.so.1`、`libc.so.0`、`libssl.so.1.1` 和 `libcrypto.so.1.1` | `build/padavan-shared/anytls-server` |
| Linux 静态版 | MIPS32r2 小端软浮点，内置 musl 和 OpenSSL 3.5.10 | `build/linux-mipsle/anytls-server` |

动态版节省存储空间，TLS 更新取决于固件。MI-R4A 的 Padavan 3.4.3.9-099_9bc6f40 提供 OpenSSL 1.1.1k。[OpenSSL 1.1.1 已结束上游公开支持](https://openssl-library.org/post/2023-09-11-eol-111/)。若无法确认固件是否持续提供安全修复，建议选静态版。

将选定的 `anytls-server` 放在设备上，先检查目标地址和端口。以下示例使用局域网地址，请换成设备实际地址。

```sh
./anytls-server --version
netstat -ln
export ANYTLS_PASSWORD="$(openssl rand -hex 24)"
./anytls-server -l 192.168.1.1:28443
```

客户端和服务端需使用相同的密码。上例的随机密码保存在当前终端的环境变量中，每次重新生成都会改变。服务端在前台运行，按 Ctrl+C 停止。若端口已占用，请选择其他空闲端口。

未提供证书时，每次启动都会生成临时自签名证书，适合隔离环境下的连接测试。日常使用请指定证书和私钥，在客户端启用证书校验。[上游示例客户端默认跳过证书校验](https://github.com/anytls/anytls-go/blob/main/cmd/client/main.go)。

```sh
./anytls-server -l 192.168.1.1:28443 -cert fullchain.pem -key key.pem
```

## 参数

| 参数 | 用途 |
|---|---|
| `-l host:port` | 默认监听 `0.0.0.0:8443`，建议明确指定本机接口 |
| `-p password` | 单个非空密码，优先于 `ANYTLS_PASSWORD`。命令行参数可能出现在进程列表中 |
| `-cert` 和 `-key` | PEM 证书链及对应私钥，两项一起提供 |
| `-padding-scheme file` | 向客户端下发自定义填充方案。默认采用 [anytls-go 的方案](https://github.com/anytls/anytls-go/blob/main/proxy/padding/padding.go) |
| `-h`、`-v` | 显示帮助、显示版本 |

## 客户端

[anytls-client](https://github.com/anytls/anytls-go) 的本地 SOCKS5 示例，执行前在客户端设置与服务端一致的 `ANYTLS_PASSWORD`。

```sh
anytls-client -l 127.0.0.1:1080 -s 192.168.1.1:28443 -p "$ANYTLS_PASSWORD"
```

[Mihomo](https://wiki.metacubex.one/config/proxies/anytls/) 的节点示例。替换服务器地址、密码和与证书匹配的域名。

```yaml
proxies:
  - name: padavan
    type: anytls
    server: 192.168.1.1
    port: 28443
    password: "替换为服务端密码"
    sni: proxy.example.com
    udp: true
    skip-cert-verify: false
```

## 构建

在源码根目录执行。普通 Linux 构建需要 C11 编译器、Make、POSIX 线程与 OpenSSL 3 开发包。

```sh
make -C src/server
./build/anytls-server -v
```

### Padavan 动态版

使用 [Padavan 工具链 v1.1](https://github.com/hanwckf/padavan-toolchain/releases/tag/v1.1) 的 `mipsel-linux-uclibc-gcc`、Make、Perl 和 [OpenSSL 1.1.1k 源码包](https://github.com/openssl/openssl/releases/tag/OpenSSL_1_1_1k)。从目标路由器取两份共享库用于链接。脚本校验源码包并生成头文件，无需重编 OpenSSL。

```sh
mkdir -p build/firmware-lib
ssh user@router 'cd /lib && tar -cf - libssl.so.1.1 libcrypto.so.1.1' | tar -xf - -C build/firmware-lib
CC=/path/to/toolchain-3.4.x/bin/mipsel-linux-uclibc-gcc \
  tools/build-padavan-shared.sh /path/to/openssl-1.1.1k.tar.gz build/firmware-lib
```

只需将 `build/padavan-shared/anytls-server` 复制到同款固件，即可使用系统库。

### Linux 静态版

使用 Zig 0.15.2、Make、Perl 和 [OpenSSL 3.5.10 源码包](https://github.com/openssl/openssl/releases/tag/openssl-3.5.10)。脚本校验源码包的 SHA-256，在 `build/` 中构建，不安装到系统。

```sh
ZIG=/path/to/zig tools/build-padavan.sh /path/to/openssl-3.5.10.tar.gz
```

产物为 `build/linux-mipsle/anytls-server`。

## 运行限制

- 最多同时处理 32 个 TLS 会话，每个会话最多 16 条活动流。会话无流量 5 分钟后回收。
- 同一会话内的域名解析、建立出站连接和发送数据共用一个线程。慢目标可能延迟该会话中的其他流。
- UDP 转发使用双栈套接字，要求内核启用 IPv6 套接字及 IPv4 映射支持。
- 认证失败关闭连接。没有多用户管理、HTTP 回落或自动配置开机启动的功能。
