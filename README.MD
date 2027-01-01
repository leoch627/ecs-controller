# ECS 控制台

一个阿里云 ECS 管理面板，可以查看实例状态和流量，并按设置在流量达到阈值时自动关机。

> 阿里云流量数据可能存在延迟，自动关机不能保证绝对不会产生额外费用。请保留余量，并关注面板中的异常提示。

## 主要功能

- 查看实例状态、规格、公网 IP 和流量。
- 查看每个账号本月已用流量（CDT，更换公网 IP 不会清零），支持流量超限告警或自动关机。
- 创建、启动、停止和释放 ECS，以及一键更换实例绑定的弹性公网 IP（EIP）：先解绑并释放旧 EIP，再申请按流量计费、带宽和线路与旧 EIP 相同的新 EIP 并绑定。
- 管理 AWS Lightsail 实例：同步、开关机、流量统计和一键更换公网 IP，详见 [AWS Lightsail](#aws-lightsail)。
- 更换公网 IP 后从国内检测新 IP 是否被墙，被墙自动再换；也会定时检测运行中的实例，被墙自动更换，详见[被墙检测](#被墙检测)。
- 定时开关机、停机保活和每月自动开机。
- Telegram、邮件、接口回调（Webhook）通知和每日流量摘要，支持 Telegram 远程控制。
- 每台机器单独设置解析名称，自动同步公网 IP（DDNS）；多台机器用同一个名称即自动轮询（负载均衡），实例到期或释放后自动删除指向旧 IP 的解析；支持阿里云、腾讯云 DNSPod、华为云、Cloudflare、AWS Route 53、NameSilo、Porkbun、GoDaddy、DigitalOcean。
- 查看余额和消费账单，支持 Passkey 和 SSO（OIDC）登录、自定义名称和 Logo。
- 加密数据备份与恢复；恢复前请阅读[当前限制](#备份与恢复)。

## 部署

准备一台 Linux 服务器，安装并启动 **Docker（含 Docker Compose）**，同时安装 **Git 和 curl**。当前用户需要有运行 Docker 的权限。

### 1. 安装服务

在服务器上执行：

```bash
curl -fsSL https://raw.githubusercontent.com/Kori1c/ecs-controller/main/install.sh \
  | env ECS_COOKIE_SECURE=0 bash
```

安装脚本默认将项目放到 `~/ecs-controller`，下载现成镜像并启动服务，不会在服务器上编译。

### 2. 开启 IP 访问

服务默认只允许服务器本机访问。在安装目录的 [docker-compose.yml](./docker-compose.yml) 中，将端口映射 `"127.0.0.1:43211:8080"` 改为 `"43211:8080"`，其他内容保持不变，然后在服务器上执行：

```bash
cd ~/ecs-controller
ECS_COOKIE_SECURE=0 ./deploy.sh
```

Docker Hub 上没有对应提交的镜像时（例如 GitHub Actions 不可用），可以在服务器上直接用当前代码构建：

```bash
git pull --ff-only && ./deploy.sh --local-build
```

在服务器的云安全组中放行 TCP `43211`，建议只允许自己的 IP 访问。初始化时以这次启动显示的 `Setup token` 为准。

### 3. 打开面板

在浏览器访问 **`http://服务器IP:43211`**，将“服务器IP”替换为实际地址。

**建议正式使用时配置 HTTPS 域名访问，避免密码和账号信息以明文传输。**使用 HTTPS 时应启用 `ECS_COOKIE_SECURE=1`；Passkey 登录需要证书有效的 HTTPS 域名。

修改端口映射会产生本地部署配置改动，当前在线更新会拒绝覆盖这类改动，详见[在线更新](#在线更新)。

## 第一次使用

1. 保存安装脚本最后显示的 `Setup token`（初始化 token）。
2. 在浏览器打开面板，输入 token 并设置管理员密码。系统最低要求 6 位，建议使用较长、独立的密码。
3. 按下面的[权限说明](#阿里云权限)准备阿里云子账号，再进入“账号管理”添加账号、区域和可用流量。
4. 点击“测试账号”，按各项结果补充权限，再保存账号。系统会同步所选区域下的实例。
5. 进入“系统设置 → 流量保护”设置阈值和动作，在“通知中心”配置通知并发送测试消息。

### 初始化 token 忘记了怎么办

通过上述安装脚本部署时，在服务器上执行：

```bash
docker exec ecs-controller printenv ECS_SETUP_TOKEN
```

如果没有输出，说明服务可能自行生成了 token，再查看日志，并使用最近一次启动时显示的 token：

```bash
docker logs ecs-controller 2>&1 | grep '初始化 token'
```

token 只用于首次初始化，不是管理员登录密码，也不能用于重置已设置的管理员密码。不要公开 token 或包含 token 的日志。

## 阿里云权限

创建一个专门给本项目使用的 RAM 用户（阿里云子账号），不要使用主账号密钥，也不需要授予管理员权限。

### 怎么添加权限

1. 在阿里云控制台搜索并进入“访问控制 RAM”。
2. 创建用户，开启“OpenAPI 调用访问”，创建并保存 AccessKey ID 和 AccessKey Secret。
3. 给这个用户“添加权限”，选择“系统策略”，按下面的完整名称搜索并添加。
4. 将该用户的 AccessKey ID 和 AccessKey Secret 填入本面板的“账号管理”。

### 管理已有实例和监控流量

添加下面 3 项。名称可以直接复制搜索，点击名称可查看阿里云官方说明。

| 权限名称 | 用途 |
| --- | --- |
| [AliyunECSFullAccess](https://help.aliyun.com/zh/ram/developer-reference/aliyunecsfullaccess) | 查看和管理 ECS，支持开关机、流量超限自动关机和定时开关机 |
| [AliyunCloudMonitorReadOnlyAccess](https://help.aliyun.com/zh/ram/developer-reference/aliyuncloudmonitorreadonlyaccess) | 读取实例实时流量（CMS，只用于关机判断），以及 EIP 的地址和带宽 |
| [AliyunCDTReadOnlyAccess](https://help.aliyun.com/zh/ram/developer-reference/aliyuncdtreadonlyaccess) | 读取账号流量（CDT） |

注意：这是方便配置的方案，不是权限最少的方案。`AliyunECSFullAccess` 也允许创建和删除 ECS；只授予 ECS 只读权限则无法自动关机。

### 按需添加的权限

| 想使用的功能 | 额外添加的权限 |
| --- | --- |
| 在面板中创建实例（使用地域的默认 VPC 和交换机，没有时自动创建） | [AliyunVPCFullAccess](https://help.aliyun.com/zh/ram/developer-reference/aliyunvpcfullaccess) |
| 创建实例时使用 EIP、更换 EIP，或释放实例时清理 EIP | [AliyunEIPFullAccess](https://help.aliyun.com/zh/ram/developer-reference/aliyuneipfullaccess) |
| 查看余额和消费账单 | [AliyunBSSReadOnlyAccess](https://help.aliyun.com/zh/ram/developer-reference/aliyunbssreadonlyaccess) |

| 创建实例时选择“自定义镜像（OSS 上传导入）” | [AliyunOSSFullAccess](https://help.aliyun.com/zh/ram/developer-reference/aliyunossfullaccess)；首次导入还需要账号下存在 `AliyunECSImageImportDefaultRole` 角色（给子账号加 `AliyunRAMFullAccess` 可自动创建，或在 ECS 控制台“导入镜像”页点一次授权） |

不用对应功能时，可以不添加额外权限。**VPC 权限不包含 EIP 管理权限**，需要单独添加 EIP 权限。创建实例和 EIP 可能产生费用，请按需授权。

在面板中创建实例默认不分配公网 IP，开机后再申请一个 200 Mbps、按流量计费的 EIP 并绑定（可在创建表单里改带宽或改用普通公网 IP）。创建前的预检会确认账号的公网流量已升级为 CDT 计费；导入自定义镜像时还会确认已开通 OSS。没有满足的话，预检会提示先去阿里云控制台处理。

自定义镜像默认是能装进 1 GB 系统盘的 Debian 13 极简版（[发布页](https://github.com/leoch627/ecs-controller/releases/tag/image-debian13-1g-eth0-v1)）。它基于 ninjayo/debian13-minimal-for1gdisk，修正了网卡名写死为 `ens3` 导致多数实例开机拿不到 IP 的问题。创建后面板会自动登录、修复极简环境，并把 root 密码换成随机密码。

### 怎么看账号测试结果

- **通过**：本次查询或安全预检通过，不代表所有实例和所有功能都已授权。
- **缺少权限**：按该项显示的名称补充权限；已添加时，检查是否限制了区域或实例。
- **未验证**：暂时无法安全确认，不等于没有权限，不要为了消除提示而授予管理员权限。
- **检查失败**：可能是网络、服务未开通或账号信息问题，按提示处理后重试。

测试不会实际开关机、创建或删除云资源。当前区域没有实例，或接口不支持安全预检时，部分操作权限会显示“未验证”。

## AWS Lightsail

在“账号管理 → 新增账号”里把“云平台 / 站点”选成 **AWS Lightsail**，填写 IAM 用户的 Access Key ID、Secret Access Key 和区域。一个账号对应一个区域，多个区域请分别添加。

支持的功能：同步实例、开机、关机、释放、流量统计和流量保护、定时开关机、DNS 轮询、更换公网 IP、被墙检测。不支持在面板里创建实例和查看账单。

- **实例 ID** 就是 Lightsail 里的实例名称。
- **流量**按出入两个方向合计，因为 Lightsail 套餐的流量额度两个方向都算；“账号可用流量”请按套餐额度填写。
- **更换公网 IP** 通过静态 IP 完成：先解绑并释放实例当前的静态 IP，再创建一个新的静态 IP 绑定上去。实例还在用动态 IP 时，第一次更换会直接给它绑定一个静态 IP。绑定在实例上的静态 IP 不另外收费。

建议给面板单独建一个 IAM 用户，只授予下面的权限：

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "lightsail:GetRegions",
        "lightsail:GetInstances",
        "lightsail:GetInstance",
        "lightsail:GetInstanceMetricData",
        "lightsail:GetStaticIps",
        "lightsail:GetStaticIp",
        "lightsail:StartInstance",
        "lightsail:StopInstance",
        "lightsail:AllocateStaticIp",
        "lightsail:AttachStaticIp",
        "lightsail:DetachStaticIp",
        "lightsail:ReleaseStaticIp"
      ],
      "Resource": "*"
    }
  ]
}
```

需要在面板里释放实例时，再加上 `lightsail:DeleteInstance`。“测试账号”只能验证读取权限，开关机和更换 IP 的权限无法预检。

## 被墙检测

更换公网 IP 后，面板让一台**国内机器**去连新 IP 的指定 TCP 端口，同时自己也连一次作对照：

| 国内探测机 | 面板 | 结论 | 之后 |
| --- | --- | --- | --- |
| 连得上 | — | 国内可达 | 结束 |
| 连不上 | 连得上 | 疑似被墙 | 自动再换，直到可达或达到次数上限 |
| 连不上 | 连不上 | 无法判断（多半是实例没开机或端口没放行） | 停止，不再更换 |

国内连不上时会隔几秒复测一次，两次都失败才算被墙。探测机不可用时同样按“无法判断”处理，不会白白消耗 IP。阿里云和 AWS 的实例都适用；实例卡片上的“检测”按钮可以随时检测当前 IP。

每次更换（包括手动更换和被墙后的自动再换）动旧 IP 之前，都会先向云端查询一次实例：AccessKey 失效、权限不足、查不到实例或查询出错时直接停止，旧 IP 保持不动。自动更换和被墙后的再换还要求云端报告实例正在运行，掉线、停机的机器不会被换 IP。

### 部署探测程序

探测程序 `gfw-probe` 是一个没有依赖的单文件程序，放在任意一台国内的 Linux 机器上运行。在能访问 GitHub 的电脑上编译后传过去：

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o gfw-probe ./cmd/gfw-probe
```

ARM 机器把 `GOARCH` 改成 `arm64`。在国内机器上运行：

```bash
PROBE_TOKEN=换成至少16位的随机密钥 PROBE_ADDR=:8433 ./gfw-probe
```

需要常驻时可以交给 systemd，例如 `/etc/systemd/system/gfw-probe.service`：

```ini
[Unit]
Description=gfw-probe
After=network-online.target

[Service]
Environment=PROBE_TOKEN=换成至少16位的随机密钥
Environment=PROBE_ADDR=:8433
ExecStart=/usr/local/bin/gfw-probe
Restart=always
DynamicUser=yes

[Install]
WantedBy=multi-user.target
```

在国内机器的安全组里放行 TCP `8433`，建议只允许面板所在服务器的 IP 访问。

### 在面板里启用

进入“系统设置 → 被墙检测”，填写：

- **国内探测机地址**：例如 `http://国内机器IP:8433`。留空即关闭检测。
- **探测密钥**：和 `PROBE_TOKEN` 一致。
- **检测端口**：实例上实际对外提供服务的 TCP 端口，并确认实例防火墙已放行。只被封了某个端口时，要检测那个端口才看得出来。
- **被墙时最多更换次数**：默认 5，包含第一次更换。
- **定时检测间隔**：默认 20 分钟，填 0 关闭。每隔这么久检测一次所有运行中、可以更换 IP 的实例（绑定了 EIP 的阿里云实例和 AWS 实例），被墙就按上面的规则自动更换并发通知。面板和探测机都连不上时不换；一轮里超过一半的实例同时不可达时，按探测机自身网络故障处理，只写日志不换。只有一台被判被墙、本轮又没有别的机器国内可达时，会让探测机再连几台其他运行中的机器，确认探测机自身网络正常才换，确认不了只写日志、发一次通知，不换。AccessKey 失效、最近一次读取实例状态失败、超过 90 分钟没有从云端确认过状态的实例，定时检测会跳过，既不检测也不换，恢复后自动继续；这类跳过每台只记一次日志。在“不参与定时检测的机器”里勾选的实例既不检测也不自动换 IP，手动“更换 IP”不受影响。

点“测试连接”确认后保存。之后点“更换 IP”会在后台执行，实例卡片显示“更换 IP 中”，结束后显示“国内可达”“疑似被墙”或“无法判断”，结果同时写入系统日志并发送通知。

注意：

- 请求用密钥签名而不是直接发送密钥，但内容本身不加密；探测程序只做 TCP 连接测试，并且拒绝内网地址。两台机器的时钟相差超过 5 分钟时签名校验会失败。
- 检测的是 TCP 能否连通，不能发现针对协议特征的干扰。
- 面板如果本身也部署在国内，被墙的 IP 面板同样连不上，结果会是“无法判断”，不会自动再换。

## 流量保护与自动化

“账号管理”里的**账号可用流量（GB）**是你为保护设置的额度，不是带宽，也不会自动购买流量包；请根据自己的阿里云套餐或预算填写。

“系统设置 → 流量保护”里的**告警阈值（%）**决定何时触发动作。例如可用流量填 **190 GB**，阈值设为 **95%**，约在 **180.5 GB** 时触发。

某台机器需要不同的额度时，在“实例管理”里点这台机器流量下方的**流量保护**，单独填写可用流量（GB）和告警阈值（%）。单独设置只对这台机器生效，留空或填 0 表示继续跟随账号的可用流量和全局阈值；之后修改账号的可用流量也不会覆盖它。AWS 账号默认按 100% 判断，但给机器单独设置了阈值时按单独设置的值。一台机器因流量停机后，同一账号下的定时开机仍会一起暂停。

系统取可用的 CMS、CDT 流量中较大的值判断阈值，不把两者相加。选择“自动关机并告警”才会发起关机；选择“仅发送告警”不会关机。两种流量接口都不可用时，自动保护会暂停，请及时处理异常。

定时开关机在账号编辑窗口中设置；停机保活、每月 1 号自动开机和费用查询在“系统设置 → 运行与费用”中设置。保活只尝试启动仍存在的实例，不会自动重建已经被回收或释放的实例。

## 域名解析

进入“系统设置 → 域名解析”，填写 DNS 服务商凭据，再添加**根域名**（每个根域名选择所在的 DNS 服务商，可选填 Zone ID）。点击“读取域名”可以选择凭据有权访问的域名；“测试此域名”使用当前表单内容，无需先保存。

解析名称是**按机器设置**的：在“实例管理”里点机器地址下的“设置解析”/“解析”，或在“域名解析”页底部的“机器解析”里点“编辑”，填写这台机器的名称，多个用逗号分隔。只有一个根域名时可以只写前缀（`jp1` 即 `jp1.根域名`）。修改立即生效。

- **单机解析（DDNS）**：只有这台机器用的名称指向这台机器，创建、开机和更换 IP 后立即更新。
- **负载均衡（DNS 轮询）**：几台机器填同一个名称，这个名称就同时指向它们，每个 IP 一条 A 记录。页面上会显示“×台数”。这是 DNS 轮询，不提供健康检查。
- **没设名称的机器不会写入任何解析**，新加的机器也一样，需要时自己加。
- 只有运行中、未到期且有公网 IPv4 的机器会写进解析；停机的机器会被移出共用名称。某个名称的机器全部停机（或到期、没有公网 IP）时删除该名称的解析，机器恢复运行后自动重建；一台机器都不用的名称（包括机器被释放或从云端消失）会被删除。每 6 小时会重写一次，覆盖手动改动；失败的名称 10 分钟后重试，不影响其他名称。
- 使用 Cloudflare 时保持“仅 DNS”（灰云）。
- **失效 IP 清理**：可选择在实例到期、释放、消失或更换 IP 后，在已配置的根域名内清理指向旧 IP 的 A 记录；多 IP 记录只移除旧 IP，仍被其他在用实例使用的 IP 会保留。结果可在页面底部的“清理记录”查看和重试。

从旧版的“解析规则”升级时，每台机器会得到旧规则给它的名称（负载均衡名称、改过名的单机名称），解析结果不变；之后规则的“机器范围”不再自动把新机器加进去。

## 备份与恢复

进入“系统设置 → 备份恢复”，输入至少 8 位的备份密码，再点击“下载备份”。备份密码不会保存在系统中，请将备份文件和密码分开妥善保管。

恢复时选择备份文件并输入同一个密码。**恢复会覆盖当前账号、设置和历史数据，并清除登录会话**，完成后需要使用备份中的管理员凭据重新登录。

> **当前已知限制：**从另一套安装恢复后，服务重启会导致恢复的账号密钥无法读取。问题修复前，暂不建议使用网页恢复进行跨机器迁移。下载加密备份不受此限制。

更换域名时，原有 Passkey 不能直接沿用。迁移前应开启密码登录，并确认记得管理员密码。

## Passkey 登录

进入“系统设置 → 登录安全”，点击“设置 Passkey”，以后可使用指纹、面容、系统 PIN 或安全密钥登录。

注册和登录均使用证书有效的 HTTPS 域名，并始终使用注册时的域名。

至少注册一个 Passkey 后才能关闭密码登录。关闭前请确认 Passkey 能正常登录，并保留管理员密码。

## SSO 登录（OIDC）

可选。用自建的 OpenID Connect 服务（如 Authelia）登录，密码和 Passkey 登录照常可用。在安装目录的 `.env` 中填写下面 5 项，再执行 `./deploy.sh`；任意一项为空时不启用，登录页也不显示“SSO 登录”。

```bash
OIDC_ISSUER=https://auth.example.com
OIDC_CLIENT_ID=ecs-controller
OIDC_CLIENT_SECRET=客户端密钥原文
OIDC_REDIRECT_URL=https://ecs.example.com/oidc/callback
OIDC_ALLOWED_USERS=alice,bob
```

- `OIDC_ISSUER` 必须是 https，并与服务端返回的 `issuer` 完全一致（包括末尾有没有 `/`）。
- `OIDC_ALLOWED_USERS` 按 `preferred_username` 匹配，区分大小写，只有列出的用户能登录。
- 在 OIDC 服务端登记的客户端：回调地址同 `OIDC_REDIRECT_URL`，scope 为 `openid profile`，认证方式 `client_secret_basic`，PKCE 用 `S256`，用户信息以普通 JSON 返回（不签名）。
- 必须从 `OIDC_REDIRECT_URL` 所在的域名打开面板登录，并启用 `ECS_COOKIE_SECURE=1`。
- 关闭密码登录仍然需要先注册 Passkey。面板的“退出管理”不会退出 OIDC 服务本身。

## 在线更新

进入“关于 → 版本中心”，先点击“检查更新”，确认可更新后再点击“立即更新”。版本发布不代表镜像已构建完成；显示镜像尚未就绪时，稍后重新检查即可。

在线更新需要带更新服务的 Docker 部署，并且部署文件保持官方版本。更新会拉取现成镜像，不会在服务器上编译，也不会主动删除现有账号、配置和流量数据。建议更新前下载一次备份。

按上述 IP 访问步骤修改端口映射后，部署目录存在本地改动，当前在线更新会拒绝执行。更新前请先备份并处理这些改动，避免端口配置被覆盖；不要强行覆盖自己的修改。

如果旧版本没有在线更新功能，需要在保留自定义配置的前提下重新安装，保持安装目录不变。

## 常见问题

| 问题 | 建议处理方式 |
| --- | --- |
| 安装提示缺少 Git、Docker 或 Compose | 先补齐依赖；确认 Docker 已运行，当前用户能执行 `docker info` |
| IP 加端口打不开面板 | 检查服务是否运行、端口映射是否已调整，以及云安全组是否允许访问 TCP `43211` |
| 镜像下载失败或提示 `manifest unknown` | 新版本镜像可能还在构建，稍后重试；下载超时则检查服务器访问 GitHub 和 Docker Hub 的网络 |
| CMS 或 CDT 不可用 | 先用“测试账号”检查权限；“未验证”不是无权限，数据尚未更新时可稍后再试 |
| 无法在线更新 | 确认使用带更新服务的 Docker 部署且没有本地文件修改；镜像未就绪时稍后重试 |
| 提示部署目录存在未提交修改 | 端口映射等自定义配置也属于本地修改；先备份并处理改动，不要强行覆盖 |

## 安全提醒

- 不要公开 AccessKey、AccessKey Secret、初始化 token、备份密码或包含这些信息的日志。
- 建议使用 HTTPS 访问面板；IP 直连时，云安全组尽量只允许可信 IP 访问。
- 只授予需要的子账号权限，不要使用主账号密钥或管理员权限。
- 不要执行 `docker compose down -v` 或随意删除数据卷，否则可能丢失账号、配置和历史数据。

## 请喝咖啡

如果这个工具对你有帮助，欢迎支持项目：

<img src="./static/donation-code.jpg" alt="项目赞赏码" width="240">

- USDT-TRC20：`TMBmXngHcKtNo9nLxTCJcGTfNutsbb9rp3`
- USDT-Polygon / BSC / ERC20 / ArbitrumOne：`0x846ad38ed7159aee70b0ebd8ec39ad2d7b32835b`

## 相关链接

- 项目地址：https://github.com/Kori1c/ecs-controller
- 问题反馈：https://github.com/Kori1c/ecs-controller/issues
- 许可证：[MIT](./LICENSE)
