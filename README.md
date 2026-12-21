# BNDSpace Auth

独立的统一认证服务。Go 应用管理账号、学生名册、协议确认、登录、同意、实时 UserInfo 及后台。Ory Hydra 负责 OAuth 2.0 / OIDC 协议及令牌。业务应用使用 `(iss, sub)` 关联账号，自行维护角色与业务会话。

## 本地运行

需要 Docker Compose、Make 和 OpenSSL。首次运行会创建 `.secrets/` 和权限为 600 的 `.env.bndspace-auth`，分别保存开发密钥和 SMTP 配置。密钥与数据库卷配套保管。重复运行不会更换已有密钥。

```sh
make up
make bootstrap-dev
```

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

## 账号规则

- 登录名允许 3–32 位汉字、英文字母、数字、短横线或下划线，忽略大小写。八位纯数字和 `root`、`admin`、`dev`、`system`、`bndspace` 保留。邮箱独立验证，区分登录名和邮箱。
- 密码 8–128 字符，Argon2id 编码。60 分钟窗口累计 10 次失败会锁定账号 1 小时。验证码有效 15 分钟，错误 5 次作废，重发间隔 60 秒，同一邮箱每天最多 12 次。
- 会话默认 7 天，`SESSION_TTL` 接受 Go duration。单账号保留最近 10 个会话。改密只保留当前账号中心会话，重置密码结束全部会话。
- 后台账号操作需要确认，禁止在后台管理自己。admin 仅管理普通用户。学生可以担任 dev，须已实名。校友保留资格。已删除账号不能恢复。名册同步不会更改账号状态和角色。
- 服务器 CLI 通过 `make grant-dev`、`make revoke-dev`、`make invite-dev` 交接权限。撤销会降为普通用户。运维邀请可以指定学生或 staff，学生需完成在册匹配。CLI 审计同时记录运行进程的 UID 和输入的运维标识。先激活接任者再交接，待接受邀请不计入可用 dev。

## 名册

支持单工作表 `.xls`、`.xlsx` 和 UTF-8 CSV。首行是列名，支持 `学号/姓名/年级` 或 `student_id/name/grade_label`。学号按 8 位文本输入。文件上限 10 MiB，数据行最多 50,000 行。示例数据仅供空白开发库使用。

```csv
学号,姓名,年级
00000001,示例甲,北校区初二
00000002,示例乙,国际部高一Grade10
```

每次上传均按全校完整快照比较。缺失者转为校友，保留最后资料。手工维护与文件冲突时逐条保留或采用。预览仅在当前进程内保留 15 分钟，重启或预览期间发生相关修改需重新上传。确认前复核修订、资料、绑定和角色。管理操作、同步、冲突选择和审计使用同一事务。

## OIDC 接入约定

- [发现文档](http://localhost:8787/.well-known/openid-configuration) 提供公共端点。使用 Authorization Code 和 S256 PKCE，必须请求 `openid`。机密客户端使用 `client_secret_basic`，公共客户端使用 `none`。客户端校验 state、nonce、ID token 签名、issuer、audience 和有效期。
- 通过 `Authorization: Bearer …` 读取 `/userinfo`。`profile` 仅返回登录名，`real_name` 返回 `name`。`identity`、`enrollment`、`education`、`student_id`、`email` 独立控制对应字段。内部角色不会下发。应用需核对 UserInfo 和 ID token 的 `sub`。
- 申请离线访问时包含 `offline_access`，首次明确请求同意使用 `prompt=consent`。受信任应用也需要首次离线同意。刷新后保存新 refresh token。应用至少每小时重新核实授权，无法确认时暂停需要登录的操作。
- Caddy 将 `/oauth2/token` 交给 Go 检查刷新资格并转发给 Hydra，返回新令牌前再次核验授权。必须保留此路由及实时 `/userinfo`。Hydra Admin 仅在共享网络命名空间内监听回环地址。不要直接发布 Hydra 端口。
- 本地事务保存撤销任务并移除授权或轮换授权标识。任务待处理时阻止受影响的授权复用，后台自动重试。普通登出只结束当前设备会话，退出所有设备还会撤销令牌。

## i18n

页面、错误、邮件、权限说明、导入差异和 CLI 提示使用 [简体中文](internal/i18n/zh-CN.json) 和 [英文](internal/i18n/en.json) 语言包。页脚选择优先于 `Accept-Language`，未匹配时回退到 `zh-CN`。CLI 按 `LANG` 选择。切换语言不改变授权范围、学校提供的年级标签、审计事件标识和数据库枚举。对外枚举保留 `current / alumni`。

修改文案时维护两套语言文件与参数顺序。模板使用 `tr`，脚本从页面读取本地化消息。协议文本当前为开发草案，发布前需确认两种语言的正式内容和版本号。要求重新同意时更新 `privacyVersion` 或 `termsVersion`。

## 测试与开发

```sh
go test ./...
go vet ./...
make test
make test-down
```

Go 单测覆盖名册格式、凭据、授权字段和翻译。`make test` 在独立 Compose project 中运行 PostgreSQL、Redis、Hydra 和 Mailpit 集成测试。测试使用独立临时 schema 和受限数据库角色，测试邮箱无公网投递。可使用 `make LOCAL_DEPS=1 test` 复用宿主机模块缓存。

迁移放在 `internal/store/migrations/`，由 `bndspace-auth migrate` 运行。修改 SQL 后使用 sqlc v1.31.1 执行 `sqlc generate` 并提交生成文件。Hydra 使用单独的数据库和迁移容器。

## 上线前

该 Compose 栈面向本地开发，使用 Hydra v26.2.0 的开发配置。生产需要另行接入共享编排、HTTPS、真实 SMTP、监控和备份恢复流程。现有实例的建库逻辑见 [init-db.sh](deploy/init-db.sh)，使用独立的迁移、运行和 Hydra 角色。备份需覆盖 `bndspace_auth`、`hydra` 和相应密钥。

正式导入前应确认名册数据来源、保存期限、告知及更正流程，覆盖未注册、未满 14 周岁和已离校学生。不要在操作原因中填写个人标识或凭据。单实例预览及串行写事务需按学校规模压测。客户端配置同步期间发生部分失败时需人工核对 Hydra 与本地状态。BNDSphere 接入及其业务会话复核在业务仓库单独实施。
