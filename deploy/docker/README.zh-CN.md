# Typvia 同步服务 · Docker

[English](README.md) · 简体中文

两个文件,两种跑法:

- **`compose.image.yml`** —— 给部署主机用。运行已发布的镜像,主机上**不需要源码、不需要
  Go、不需要任何构建工具链**。
- **`docker-compose.yml`** —— 给开发机用。从本仓库源码构建镜像,然后运行。

想让远程可访问又完全不暴露端口,见 [`../cloudflare/`](../cloudflare/guide.zh-CN.md)
(Cloudflare Tunnel)。

## 部署主机:拉取并运行

镜像由 `.github/workflows/publish-sync-server.yml` 推送到 GHCR,名为
`ghcr.io/<owner>/typvia-sync`,标签有 `latest`(默认分支)、`sha-xxxxxxx`(每次提交)
以及 `1.2.3` / `1.2`(推送 `v1.2.3` 标签时)。你要是跑自己的 fork,把 owner 换成你自己的。

```sh
mkdir -p ~/typvia-sync && cd ~/typvia-sync
curl -fsSL -o docker-compose.yml \
  https://raw.githubusercontent.com/ruezs/typvia-sync/main/deploy/docker/compose.image.yml
echo 'TYPVIA_IMAGE=ghcr.io/leazoot/typvia-sync:latest' > .env
docker compose up -d
curl http://127.0.0.1:8787/healthz    # {"status":"ok"}
```

生产环境请把 `latest` 换成确定的版本(`:1.2.3`)或提交(`:sha-xxxxxxx`)——这样回滚只是改
一行加一次 `up -d`。

**GHCR 的 package 默认是私有的。** 首次推送之后,去 GitHub → Packages → 对应 package →
Package settings → Change visibility → Public,主机才能匿名拉取。想保持私有的话,先在主机
上登录:

```sh
echo <带 read:packages 权限的 PAT> | docker login ghcr.io -u <owner> --password-stdin
```

镜像是多架构的(linux/amd64 + linux/arm64),x86 的 VPS 和 arm 的 NAS 拉同一个标签即可。

## 开发机:从源码构建

这条命令要在**仓库根目录**执行 —— 镜像需要 `apps/sync-server/`,所以构建上下文是仓库根:

```sh
docker compose -f deploy/docker/docker-compose.yml up -d --build
```

## 连接客户端

设置 → 同步 → 设置同步 → 自托管服务器,填入服务器地址。服务端没有账号可注册:第一台设备
创建账户并注册自己,之后每台设备都用配对码加入。

## 只要二进制,不用容器

```sh
cd apps/sync-server && go run ./cmd/typvia-sync-server
```

它监听 `127.0.0.1:8787`,把 `typvia-sync.db` 写在工作目录下。全部配置就是两个环境变量——
`TYPVIA_SYNC_LISTEN` 和 `TYPVIA_SYNC_DB`(`-listen` / `-db` 命令行参数优先)。交叉编译一个
静态二进制丢到服务器上只需一行,因为 SQLite 驱动是纯 Go 的,产物没有任何依赖:

```sh
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build ./cmd/typvia-sync-server
```

## 让其他设备访问得到

两个 compose 文件都把端口绑在 `127.0.0.1` 上,这是有意的。客户端对服务器地址做严格校验——
**https,或者 loopback 上的 http**——并且从不关闭证书验证。所以要让别的设备访问到,只有两条路:

- 在前面放 Caddy 或 nginx 终结 TLS 并反向代理到 `127.0.0.1:8787`,端口映射仍然留在
  loopback 上;或者
- 换用 [`../cloudflare/`](../cloudflare/guide.zh-CN.md),它完全不开端口。把那份 compose 文件里的
  `build:` 换成 `image: ${TYPVIA_IMAGE}`,它同样不需要源码。

直接绑到 `0.0.0.0` 只会得到一个明文监听端口,客户端根本不会跟它说话。

## 运维

- **备份** —— 见下面的「每日备份」。服务器每天自己在 `sync-data` 卷的 `snapshots/` 里存一份
  完整副本,保留最近 14 份(`TYPVIA_SYNC_SNAPSHOT_KEEP` 可改);这份副本还在同一台机器上,
  机器坏了就一起没了,所以再传到别处。
- **升级** —— `docker compose pull && docker compose up -d`(从源码构建的那份用
  `up -d --build`)。迁移在启动时于事务内执行,失败整体回滚。
- **留存** —— 每个条目只长期保留最新一个版本(包括"已删除"这一条)。被更新版本取代的旧版本,
  在新版本到达 7 天后删除。数据库文件会重复使用腾出的空间,但不会自己变小;要把空间还给磁盘,
  停掉服务后跑 `sqlite3 <文件> VACUUM`。
- **服务端看得到什么** —— 只有密文和元数据。它不持有任何密钥,代码里也没有解密路径。

## 每日备份

`compose.image.yml` 里的 `backup` 服务每小时把新的每日副本传到一个对象存储桶,**先在本机用你的
备份密码加密**,桶里只有密文;桶里保留 30 天。下面以 Cloudflare R2 为例(免费额度足够)。

1. Cloudflare 控制台 → R2 → 新建一个桶,比如 `typvia-backup`。
2. R2 → 管理 API 令牌 → 创建令牌:权限选「对象读和写」,只限这个桶。记下访问密钥 ID、
   机密访问密钥,以及页面上的 S3 端点(`https://<账户ID>.r2.cloudflarestorage.com`)。
3. 在 `.env` 里加五行:

   ```dotenv
   TYPVIA_BACKUP_R2_ENDPOINT=https://<账户ID>.r2.cloudflarestorage.com
   TYPVIA_BACKUP_R2_ACCESS_KEY_ID=<访问密钥 ID>
   TYPVIA_BACKUP_R2_SECRET_ACCESS_KEY=<机密访问密钥>
   TYPVIA_BACKUP_R2_BUCKET=typvia-backup
   TYPVIA_BACKUP_PASSWORD=<一个长的随机密码>
   ```

   **备份密码另存一份在这台机器以外**(比如密码管理器)。丢了它,备份就打不开。

4. `docker compose up -d`。

**看是否在工作**:`docker compose logs backup` 能看到 `Copied (new)`;R2 桶的
`typvia-sync/` 下每天多一个 `typvia-sync-日期.db.bin`。`docker compose run --rm backup list`
列出桶里有哪些。

**恢复**某一天的副本(当前数据库会改名留着,不会删):

```sh
docker compose stop typvia-sync
docker compose run --rm backup restore 20261201
docker compose start typvia-sync
```

不设这五行时 `backup` 服务什么都不做,本机的每日副本照常保留。

## 限制设备数(运营收费服务时)

默认关闭:自己用的服务器不限制任何东西,下面这些都不用设。托管服务可以给每个账户若干台
免费设备,超过后要求订阅。用 `compose.image.yml` 部署时,写进与 `TYPVIA_IMAGE` 同一个 `.env`;
直接跑二进制时,设成它的环境变量。

| 配置                                                  | 含义                                                                                                          |
| ----------------------------------------------------- | ------------------------------------------------------------------------------------------------------------- |
| `TYPVIA_SYNC_FREE_DEVICES`(`-free-devices`)           | 每个账户免费的设备数。默认 `0`,表示不限。                                                                     |
| `TYPVIA_SYNC_TRIAL_DAYS`(`-trial-days`)               | 账户可以多用一台设备的试用天数,只有一次,从那台设备加入时算起。默认 `14`;`0` 表示没有试用。                    |
| `TYPVIA_SYNC_POLAR_ORG`                               | Polar 的组织 ID。设了之后用户可以填通过 Polar 售出的授权码。                                                  |
| `TYPVIA_SYNC_POLAR_BENEFIT`                           | 可选:只接受这个 Polar benefit 下的授权码。                                                                    |
| `TYPVIA_SYNC_POLAR_URL`                               | 可选:测试时填 `https://sandbox-api.polar.sh`。                                                                |
| `TYPVIA_SYNC_APPSTORE_BUNDLE`                         | iOS 包名。设了之后接受 App Store 订阅。                                                                       |
| `TYPVIA_SYNC_APPSTORE_PRODUCTS`                       | 算数的订阅产品 ID,逗号分隔。                                                                                  |
| `TYPVIA_SYNC_APPSTORE_ISSUER`、`_KEY_ID`、`_KEY_FILE` | 可选的 App Store Server API 密钥(`.p8` 文件路径)。有它,服务器自己向苹果查续期;没有,续期在应用下次打开时送达。 |
| `TYPVIA_SYNC_PLAY_PACKAGE`                            | Android 包名。设了之后接受 Google Play 订阅。                                                                 |
| `TYPVIA_SYNC_PLAY_PRODUCTS`                           | 算数的订阅产品 ID,逗号分隔。                                                                                  |
| `TYPVIA_SYNC_PLAY_KEY_FILE`                           | 有 Play Developer API 权限的 Google 服务账号密钥文件路径。                                                    |
| `TYPVIA_SYNC_STORE_SANDBOX`                           | `1` 表示接受沙盒和测试购买(它们不花钱)。只用于测试服务器。                                                    |

超出额度的账户仍然可以读取、可以移除设备,只是不能再发送。密钥文件按给定路径读取,不在镜像里:
请挂载进去。服务器关于一笔购买保存的只有:账户、购买类型、需要再次向卖方出示的授权码或商店
令牌、有效到何时——没有姓名、邮箱和付款信息。
