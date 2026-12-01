# Typvia 同步 · Cloudflare 上的 WebDAV

[English](README.md) · 简体中文

给 Typvia 同步用的存放处,不需要一直开着的服务器:一个 Cloudflare Worker 加一个 R2 存储桶。
每条记录在离开设备之前就已经加密,落到这里的只有密文;Worker 不持有任何密钥,Cloudflare
读不到你的片段。

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/ruezs/typvia-sync/tree/main/deploy/cloudflare-webdav)

## 前置条件

- 一个开通了 R2 的 Cloudflare 账号。R2 有免费额度,片段库远远用不完;但 Cloudflare 要求先
  绑定付款方式才能开通 R2。

## 部署

**点按钮** —— 点上面的按钮并登录,要求填 `WEBDAV_PASSWORD` 时给一个足够长的随机密码(至少
12 位;没设密码之前 Worker 拒绝一切请求)。`WEBDAV_USERNAME` 可以保持 `typvia`。

**用命令行**

```sh
cd deploy/cloudflare-webdav
npm install
npx wrangler login
npx wrangler r2 bucket create typvia-webdav
npx wrangler secret put WEBDAV_PASSWORD     # 粘贴一个足够长的随机密码
npx wrangler deploy
```

两种方式都会得到一个类似 `https://typvia-webdav.<你的子域>.workers.dev` 的地址。

## 连接 Typvia

设置 → 同步 → WebDAV,填地址、用户名(没改过就是 `typvia`)和密码。第一台设备创建账户;
其余设备用配对码加入,地址和密码填同一套。

## 它是什么,不是什么

它只回应 Typvia 同步会发的五种请求——读、写、仅当不存在时写、仅当未被改动时写、删——别的
一概不做。不能列目录、不能移动文件,所以不能当作文件管理器里的 WebDAV 网盘用。

- **密码** —— 管的是谁能往你的存储桶里放字节,不是保护片段内容的那把钥匙;片段的密钥从不
  离开你的设备。但地址是公开的,仍然请用足够长的随机密码。
- **日志** —— `wrangler.jsonc` 里已关闭请求日志。
- **上限** —— 单个文件最大 8 MB。
- **不用了** —— 删掉 Worker 和存储桶即可。每台设备上都有资料库的完整副本。

## 开发

```sh
cp .dev.vars.example .dev.vars   # 然后填一个本地用的密码
npx wrangler dev
```

处理逻辑的测试随仓库测试一起跑(`pnpm test:js`)。想用 Typvia 自己的同步客户端检验一个正在
运行的端点,可以把同步测试指过去——端点需要免凭据接受请求,所以在前面放一个补凭据的本地
代理:

```sh
TYPVIA_WEBDAV_ENDPOINT=http://127.0.0.1:8798 \
  cargo test -p typvia-sync --test webdav_e2e -- \
  two_devices_converge concurrent_edits real_pairing recovery_re_roots
```
