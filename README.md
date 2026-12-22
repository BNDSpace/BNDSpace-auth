# BNDSpace Auth

独立的统一认证服务。Go 应用管理账号、学生名册、协议确认、登录、同意、实时 UserInfo 及后台。Ory Hydra 负责 OAuth 2.0 / OIDC 协议及令牌。业务应用使用 `(iss, sub)` 关联账号，自行维护角色与业务会话。

## 代码结构

HTTP 和运维 CLI 共用一个 Go 程序。[启动入口](cmd/bndspace-auth/main.go) 先[解析命令](cmd/bndspace-auth/cli.go)，再按需初始化依赖。[serve.go](cmd/bndspace-auth/serve.go) 管理 HTTP 服务，[operator.go](cmd/bndspace-auth/operator.go) 处理运维输入，[app](internal/app/app.go) 负责装配业务模块、运行撤销重试和定期清理。

| 要修改的行为 | 从这里开始 |
| --- | --- |
| HTTP 与页面 | [路由和渲染](internal/web/http.go)、[中间件](internal/web/middleware.go)、[公共页面](internal/web/public.go)、[账号中心](internal/web/account.go)、[OAuth](internal/web/oauth.go)、[后台](internal/web/admin.go)、[名册](internal/web/roster.go) |
| 身份、后台资格和协议版本 | [accounts](internal/accounts/) 判断权限、解析会话、在写入前重新核实操作者 |
| 注册、凭据、会话和邮件验证码 | [auth](internal/auth/) 负责注册激活、登录、找回密码和账号中心操作 |
| 后台与运维操作 | [admin](internal/admin/) 处理邀请、角色、纠错、封禁、重置、注册设置和审计查询 |
| 学生资料 | [roster](internal/roster/) 负责实名匹配、名册查阅与维护、文件解析、差异裁决和同步 |
| 授权与资料披露 | [oauth](internal/oauth/) 决定客户端权限、同意条件、令牌资格和 UserInfo 字段 |
| Hydra 通信与撤销 | [hydra](internal/oauth/hydra/) 负责远端请求，[revocation](internal/oauth/revocation/) 处理本地失效和异步重试 |
| 数据访问 | [store](internal/store/) 管理 PostgreSQL 事务、查询和迁移 |
| 错误与语言 | [problem](internal/problem/) 将错误归类为可展示的消息键，[i18n](internal/i18n/) 选择语言并翻译 |

例如，管理员修改学生姓名时，[页面](internal/web/roster.go) 解析表单，[名册模块](internal/roster/roster.go) 核对修订号、更新学生档案并记录名册和关联账号的审计事件。后台写入经过 [accounts.Change](internal/accounts/change.go)，在持有事务锁后重新读取会话。事务内的查询使用 `t.Q`，任一步失败都会回滚。需要撤销授权时在同一事务内记录任务，提交后再通知 Hydra。

数据库由 pgx 连接，常规查询写在 [按业务划分的 SQL 文件](internal/store/sql/) 中。sqlc 为每条命名查询生成带参数类型的 Go 方法。例如 [名册查询](internal/store/sql/roster.sql) 生成 `ListRoster`，业务模块传入筛选条件即可。会话、账号列表和 UserInfo 共用的账号字段与协议检查集中在 [directory.go](internal/store/directory.go)，避免维护多份相同的联表查询。

账号代码使用 `Nickname` 表示登录名，`RealName` 表示真实姓名，`Privilege` 表示认证后台权限，`Identity` 表示身份，`RosterStatus` 表示在册状态。OIDC 的 `profile` 只提供登录名相关字段，姓名需要 `real_name` 授权。

## 本地运行

需要 Docker Compose、Make 和 OpenSSL。首次运行会创建 `.secrets/` 和权限为 600 的 `.env.bndspace-auth`，分别保存开发密钥和 SMTP 配置。密钥与数据库卷配套保管。重复运行不会更换已有密钥。

```sh
make up
make bootstrap-dev
```

[Dockerfile](Dockerfile) 通过 `DEPS` 选择依赖来源。默认的 `online` 阶段下载 Go 模块，`LOCAL_DEPS=1` 通过 [Compose 覆盖配置](deploy/offline.yaml) 选择 `offline` 阶段并传入本地 vendor 目录。两者共用编译、测试和非 root 运行镜像。离线构建需要预先缓存基础镜像和 Go 模块。

若 Docker 构建时无法连接 Go 模块代理，但宿主机已有 Go 1.27.4 和对应模块缓存，可以使用以下方式。`VENDOR_DIR` 默认是工作区的 `../.scratch/auth-deps`，仅用作临时构建上下文。

```sh
go mod download
make LOCAL_DEPS=1 up
make LOCAL_DEPS=1 test
```

1. 在空库运行 `make bootstrap-dev`，输入运维标识、登录名、姓名、邮箱及密码。密码在终端内隐藏，没有默认账号或密码。
2. 前往 [登录页](http://localhost:8787/login)，以首位 staff dev 身份登录并确认年龄和协议。
3. 在 [名册](http://localhost:8787/admin/roster) 新增学生或上传全校快照。在 [邀请](http://localhost:8787/admin/invites) 创建 staff 邀请。在 [Mailpit](http://localhost:8788) 查收本地邮件。
4. 在 [接入应用](http://localhost:8787/admin/clients) 创建 OIDC 客户端，登记精确回调地址并逐项勾选权限。机密客户端密钥只显示一次。

本地统一使用 `http://localhost:8787`，以匹配 Origin、Cookie 和 issuer。登录、注册、找回密码以及发送验证码时，浏览器通过同源 Worker 完成 ALTCHA，需启用 JavaScript 和 Web Crypto。默认 SMTP 仅投递到本地 Mailpit。使用 `make down` 停止开发栈并保留数据库。

### 命令行

直接运行 `bndspace-auth` 等同于 `bndspace-auth serve`。用 `bndspace-auth --help` 列出全部命令，用 `bndspace-auth grant-dev --help` 或 `bndspace-auth help grant-dev` 查看单条命令的说明。查看帮助无需配置环境变量或连接数据库。

| 命令 | 所需依赖 |
| --- | --- |
| `help` | 无 |
| `migrate` | PostgreSQL，使用迁移角色 |
| `bootstrap-dev`、`grant-dev`、`revoke-dev` | PostgreSQL，使用运行角色 |
| `invite-dev` | PostgreSQL、`ORIGIN`、`SMTP_ADDR` 和 `SMTP_FROM`，按需配置 SMTP 认证 |
| `serve` | 完整服务配置，包括 PostgreSQL、Redis、Hydra、应用密钥、Origin 和邮件 |

上表适用于直接调用二进制文件。开发环境的 `make` 运维命令通过 Compose 在运行中的 `auth` 容器执行。运维命令通过交互提示收集输入。未知命令或多余参数会在连接数据库前退出，退出码为 `2`。执行失败时退出码为 `1`，成功或查看帮助时为 `0`。

## 账号规则

- 登录名允许 3–32 位汉字、英文字母、数字、短横线或下划线，忽略大小写。八位纯数字和 `root`、`admin`、`dev`、`system`、`bndspace` 保留。邮箱独立验证，区分登录名和邮箱。
- 密码 8–128 字符，Argon2id 编码。60 分钟窗口累计 10 次失败会锁定账号 1 小时。验证码有效 15 分钟，错误 5 次作废，重发间隔 60 秒，同一邮箱每天最多 12 次。
- 会话默认 7 天，`SESSION_TTL` 接受 Go duration。单账号保留最近 10 个会话。改密只保留当前账号中心会话，重置密码结束全部会话。
- 后台账号操作需要确认，禁止在后台管理自己。后台和运维 CLI 均不收集操作原因，审计仍记录操作者、目标、动作、时间、结果和变更字段。admin 仅管理普通用户。学生可以担任 dev，须已实名。校友保留资格。已删除账号不能恢复。名册同步不会更改账号状态和角色。
- 审计页支持按操作者、目标或动作精确查询。可复制页面显示的 `#` 开头的完整短标识查询相关记录，也可输入原始 UUID。
- 服务器 CLI 通过 `make grant-dev`、`make revoke-dev`、`make invite-dev` 交接权限。撤销会降为普通用户。运维邀请可以指定学生或 staff，学生需完成在册匹配。CLI 审计同时记录运行进程的 UID 和输入的运维标识。先激活接任者再交接，待接受邀请不计入可用 dev。

账号、名册和审计列表每页最多展示 100 条，翻页保留筛选条件。名册导入预览与确认始终比较完整名册。

## 名册

`student_profiles` 兼作全校名册，每个永久学号一行。未绑定的 `account_id` 为空，绑定时必须在册并匹配姓名。解除误绑和删除账号均保留学籍，释放账号关联。重新注册会获得新的 `sub`。教职工接受邀请时创建 `staff_profiles`，删除账号时同时删除该档案。账号中心、后台搜索和 UserInfo 从对应档案读取 `real_name`。

支持单工作表 `.xls` 和 `.xlsx`。首行是列名，支持 `学号/姓名/年级` 或 `student_id/name/grade_label`。学号按 8 位文本输入。文件上限 10 MiB，数据行最多 50,000 行。示例数据仅供空白开发库使用。

| 学号 | 姓名 | 年级 |
| --- | --- | --- |
| 00000001 | 示例甲 | 北校区初二 |
| 00000002 | 示例乙 | 国际部高一Grade10 |

每次上传均按全校完整快照比较。缺失者转为校友，保留最后资料。手工维护与文件冲突时逐条保留或采用。[名册模块](internal/roster/preview.go) 在当前进程内保留预览 15 分钟。仅上传人可确认或取消，同一预览最多提交一次。漏选冲突项或数据库明确回滚时，可在原有效期内重试。提交结果未知时先核对导入记录，避免重复导入。进程重启或相关资料变更后需重新上传。确认前复核修订、资料、绑定和角色。管理操作、同步、冲突选择和审计使用同一事务。

## OIDC 接入约定

- [发现文档](http://localhost:8787/.well-known/openid-configuration) 提供公共端点。使用 Authorization Code 和 S256 PKCE，必须请求 `openid`。机密客户端使用 `client_secret_basic`，公共客户端使用 `none`。客户端校验 state、nonce、ID token 签名、issuer、audience 和有效期。
- 通过 `Authorization: Bearer …` 读取 `/userinfo`。`profile` 仅返回登录名，`real_name` 返回 `name`。`identity`、`enrollment`、`education`、`student_id`、`email` 独立控制对应字段。内部角色不会下发。应用需核对 UserInfo 和 ID token 的 `sub`。
- 申请离线访问时包含 `offline_access`，首次明确请求同意使用 `prompt=consent`。受信任应用也需要首次离线同意。刷新后保存新 refresh token。应用至少每小时重新核实授权，无法确认时暂停需要登录的操作。
- Caddy 将 `/oauth2/token` 交给 Go 检查刷新资格并转发给 Hydra，返回新令牌前再次核验授权。必须保留此路由及实时 `/userinfo`。Hydra Admin 仅在共享网络命名空间内监听回环地址。不要直接发布 Hydra 端口。
- 本地事务保存撤销任务并移除授权或轮换授权标识。任务待处理时阻止受影响的授权复用，后台自动重试。普通登出只结束当前设备会话，退出所有设备还会撤销令牌。

### 客户端配置同步

后台通过 `ClientConfig` 保存可编辑字段，待同步和待签发密钥状态由服务端维护。保存时，客户端配置、修订号、受影响的授权撤销任务及审计在同一事务中提交。[同步模块](internal/oauth/client_sync.go) 随后单独锁定该客户端并向 Hydra 发布配置。等待期间其他账号和名册可继续写入。登录和同意请求也会在等待 Hydra 时释放全局写锁，返回成功跳转前复核会话、客户端修订和相关授权。

- 「待同步」的应用暂停登录、授权、换取令牌和读取 UserInfo。已提交的停用或收回权限操作立即生效。
- 令牌刷新期间，其他请求仍可并发刷新。此时保存同一应用的配置会提示稍后重试，其他应用不受该锁影响。
- 公共客户端和无需新密钥的配置修改由后台自动重试，退避时间从同步失败时起算。也可在接入应用页面再次保存。若首次创建时响应丢失，仅在 Hydra 的登记标识与本地一致时接续同步。
- 创建机密客户端或轮换密钥失败时，需由 dev 再次保存。若 Hydra 缺少本地已有的机密客户端登记，后台停止自动重试，等待 dev 重新保存并获取新密钥。成功后新密钥仅显示一次。后台任务不生成密钥，本地数据库不存储客户端密钥。
- 审计按客户端修订号关联轮换请求（`client.rotate.request`）和结果（`client.rotate`）。仅在 Hydra 确认且本地事务提交后显示成功。未收到确认时结果为「未确认」。

## 界面与 i18n

[页面模板](internal/web/templates/) 和 [静态资源](internal/web/static/) 由 Go 嵌入程序。通用配色、导航和表单在 `style.css`，各页面布局在 `pages.css`。顶栏可切换浅色、深色或跟随系统。主题偏好通过当前站点的 `localStorage` 保存，键名与主站一致，跨域部署时两站分别保存。

Logo 来自 BNDSphere 的 `frontend/public`，附[原项目许可证](internal/web/BNDSpace-LICENSE)。[图标](internal/web/static/icons.svg) 取自主站同版本的 Tabler Icons 3.46.0，内含 MIT 许可声明。

页面、网页错误、邮件、权限说明和导入差异使用 [简体中文](internal/i18n/zh-CN.json) 和 [英文](internal/i18n/en.json) 语言包。顶栏选择优先于 `Accept-Language`，未匹配时回退到 `zh-CN`。服务日志、CLI 提示和命令报错固定使用英文。`invite-dev` 发送的邀请邮件仍按 `LANG` 选择语言。切换语言不改变授权范围、学校提供的年级标签、审计事件标识和数据库枚举。对外枚举保留 `current / alumni`。

修改文案时维护两套语言文件与参数顺序。模板使用 `tr`，脚本从页面读取本地化消息。协议文本当前为开发草案，发布前需确认两种语言的正式内容和版本号。要求重新同意时更新 [协议版本](internal/accounts/agreements.go) 中的 `PrivacyVersion` 或 `TermsVersion`。

## 测试与开发

```sh
go test ./...
go vet ./...
make test
make test-down
```

Go 单测覆盖名册格式、凭据、授权字段和翻译。`make test` 在独立 Compose project 中运行 PostgreSQL、Redis、Hydra 和 Mailpit 集成测试。测试使用独立临时 schema 和受限数据库角色，测试邮箱无公网投递。可使用 `make LOCAL_DEPS=1 test` 复用宿主机模块缓存。

首次部署只需要 `00001_auth.sql`，已包含客户端同步状态和审计引用函数。迁移放在 `internal/store/migrations/`，由 `bndspace-auth migrate` 运行。修改 SQL 后使用 sqlc v1.31.1 执行 `sqlc generate` 并提交生成文件，运行 `sqlc diff` 检查两者是否一致。Hydra 使用单独的数据库和迁移容器。各模块的单元测试与代码放在一起，[跨模块集成测试](internal/integration/) 由 Compose 启用。

## 上线前

该 Compose 栈面向本地开发，使用 Hydra v26.2.0 的开发配置。生产需要另行接入共享编排、HTTPS、真实 SMTP、监控和备份恢复流程。现有实例的建库逻辑见 [init-db.sh](deploy/init-db.sh)，使用独立的迁移、运行和 Hydra 角色。备份需覆盖 `bndspace_auth`、`hydra` 和相应密钥。

正式导入前应确认名册数据来源、保存期限、告知及更正流程，覆盖未注册、未满 14 周岁和已离校学生。单实例预览及串行写事务需按学校规模压测。如接入应用持续显示待同步，应核对 Hydra 可用性和客户端登记标识。BNDSphere 接入及其业务会话复核在业务仓库单独实施。
