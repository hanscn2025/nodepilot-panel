# NodePilot

自己部署的节点管理面板。面板跑在你自己的 Cloudflare 账号里（免费额度够用），VPS 上只装一个小程序（Agent），其余都在网页上完成。

- **一键接入 VPS**：复制一行命令到 VPS 上运行，自动装好 Xray 和 VLESS Reality 线路
- **被封自动处理**：每小时用国内三网探针检测；端口受限自动换端口（没有 CDN 域名时可以给直连线路开一个备用端口，被封时马上能切），IP 受限自动切到 CDN 线路；直连不稳定时优先 CDN、保留直连
- **CF 优选 IP 全自动**：国内探针测速，订阅里始终是最快的几个
- **订阅自动适配客户端**：v2rayN / Shadowrocket / Clash Meta (mihomo) / sing-box
- **多用户**：流量限额（可按月重置）、到期时间、在线状态、在线 IP 数提醒、Telegram 告警
- **用户自助页**：用浏览器打开订阅链接，就能看用量、到期时间并一键导入客户端
- **加速线路**：国内直连慢时，经自己的中转 VPS、转发服务或机场节点连到节点，自动加到订阅里
- **在面板里更新**：面板一键更新，VPS 上的 Agent 自动升级

## 部署

需要：一个 Cloudflare 账号、一个 GitHub 账号、至少一台 VPS（Debian 11+ / Ubuntu 20.04+ / CentOS Stream 9 / Rocky 或 Alma 8+，x86_64 或 ARM64，root 权限）。

### 1. 部署面板

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/hanscn2025/nodepilot-panel)

点上面的按钮，按提示登录 Cloudflare 和 GitHub，一路默认即可。数据库会自动创建。

### 2. 设置管理员密码

部署完成后打开面板地址（`https://nodepilot.<你的子域>.workers.dev`），**马上**设置管理员密码。在你设置之前，任何打开这个地址的人都能设置。

### 3. 绑定自己的域名（强烈建议，先做这步再接入 VPS）

`workers.dev` 在国内大多打不开，客户端更新订阅会失败。没有域名可以先跳过，但之后再绑定，已经发出去的订阅链接要重新发。

在 Cloudflare 后台：Workers 和 Pages → nodepilot → 设置 → 域和路由 → 添加 → 自定义域，填一个托管在 Cloudflare 的子域名，例如 `np.example.com`。等 1～2 分钟证书生效，之后都用这个地址打开面板（需要重新登录）。

### 4. 接入 VPS

面板里点「添加节点」，复制安装命令，在 VPS 上用 root 运行。1～2 分钟后节点显示在线。

如果服务商后台有安全组或防火墙（阿里云、腾讯云、AWS、Oracle 等），先放行 TCP 20000-60000；用 CDN 线路的再放行 2053 和 2083。没放行时，面板几分钟内会提示「端口未放行」。

### 5. 新建用户，导入订阅

「用户」→「新建用户」，复制订阅链接，导入客户端即可使用。

## 可选功能

| 功能 | 在哪设置 | 作用 |
|---|---|---|
| CDN 线路 | 添加节点时填「CDN 域名」，或 节点 → 设置 | IP 受限或直连不稳定时的备用线路，需要一个托管在 Cloudflare 的域名，步骤见下 |
| 加速线路 | 节点 → 加速与出口 → 添加加速线路 | 国内直连慢时用：自己的中转 VPS、端口转发服务，或用机场节点做前置（机场前置只在 Clash 订阅里出现） |
| 两步验证 | 设置 → 账号安全 | 登录时额外输入验证器 App 里的 6 位码 |
| Telegram 告警 | 设置 → 通知 | 节点离线、IP 受限、有人登录面板时通知你 |
| 自动改 DNS | 设置 → 集成 | VPS 换 IP 后自动更新 CDN 域名的解析 |
| Globalping 令牌 | 设置 → 集成 | 封锁检测和 CF 优选的额度更多。共享 IP 的 VPS（NAT 机等）额度常不够时填写 |
| 备份 | 设置 → 备份 | 每天自动备份，保留 30 天，可一键恢复。设置备份密码后，每周向 Telegram 发一份加密文件，换 Cloudflare 账号或重装时导入。备份里不含面板密码 |

### 设置 CDN 线路

以域名 `example.com` 为例，每个节点用一个不同的子域名：

1. Cloudflare 后台 → `example.com` → DNS → 添加记录：类型 `A`，名称 `n1`，内容填 VPS 的 IP，**代理状态打开（橙色云）**。
2. SSL/TLS → 概述 → 加密模式选「**完全**」（不要选「灵活」或「完全（严格）」）。同一个域名下有其他网站、不想改全局设置时，用「规则 → 配置规则」只对 `n1.example.com` 设为「完全」。
3. 面板里节点的「CDN 域名」填 `n1.example.com`。
4. VPS 服务商如果有安全组，放行节点「线路」页里 CDN 线路的两个端口（TCP）和直连线路的端口（TCP，开了备用端口就是两个）。

约 1 分钟后，节点 → 线路 →「CDN 接入」会显示实测结果；不通时会写明原因。只支持一级子域名（`n1.example.com` 可以，`a.n1.example.com` 不行）。

## 更新

- **面板**：设置 → 更新。第一次使用要填部署时创建的 GitHub 仓库，以及一个只授权这个仓库、Contents 可读写的令牌（GitHub → Settings → Developer settings → Fine-grained tokens）。之后有新版本时点「立即更新」，Cloudflare 会在 1～2 分钟内自动重新部署，数据库结构自动升级。
- **Agent**：默认有新版本时自动升级（可在 设置 → 更新 里关闭）。很旧的 Agent 不支持自动升级，节点卡片会提示，在 VPS 上运行一次：

  ```bash
  curl -fsSL https://<你的面板地址>/install.sh | bash -s -- --update https://<你的面板地址>
  ```

## 常见问题

**节点一直显示「待安装」**：确认命令是用 root 运行的；VPS 要能访问你的面板地址和 GitHub（下载 Xray）。查看日志：`journalctl -u nodepilot-agent -f`。

**订阅更新失败**：多半是用了 `workers.dev` 地址，按第 3 步绑定自己的域名。

**更新失败，提示令牌无效或没有权限**：令牌要授权到部署时创建的那个仓库，并给 Contents 读写权限；令牌过期后重新生成填一次。

**忘记面板密码**：在 Cloudflare 后台 → D1 → nodepilot → 控制台，执行 `DELETE FROM settings WHERE k='pw'`，再打开面板重新设置。
