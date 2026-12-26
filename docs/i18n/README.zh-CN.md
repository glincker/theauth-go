<!-- Translation of ../../README.md. See README.md in this folder before editing. -->

<p align="center"><a href="../../README.md" hreflang="en">English</a> · <b>简体中文</b> · <a href="README.ja.md" hreflang="ja">日本語</a> · <a href="README.es.md" hreflang="es">Español</a> · <a href="README.pt-BR.md" hreflang="pt-BR">Português (Brasil)</a> · <a href="README.hi.md" hreflang="hi">हिन्दी</a></p>

# theauth-go:支持 OAuth 2.1 与 MCP 的 Go 身份认证库

登录、OAuth 2.1 和 MCP,都在你的 Go 服务器内。会话、通行密钥、SAML 和授权服务器以一个 `http.Handler` 挂载。使用你自己的数据库,无托管服务,MIT 许可。

> [!NOTE]
> 本页是英文 README 的简短译本,如有差异以英文版为准。

## 安装

```bash
go get github.com/glincker/theauth-go/v2
```

## 快速开始

```go
package main

import (
	"log"
	"net/http"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/storage/memory" // development only
)

func main() {
	a, err := theauth.New(theauth.Config{Storage: memory.New(), BaseURL: "http://localhost:8080"})
	if err != nil {
		log.Fatal(err)
	}
	defer a.Close()

	mux := http.NewServeMux()
	mux.Handle("/auth/", a.Handler()) // sign-up, sign-in, magic link, sessions
	mux.Handle("GET /me", a.RequireAuth()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, _ := theauth.UserFromContext(r.Context())
		w.Write([]byte("hello " + user.Email))
	})))
	log.Fatal(http.ListenAndServe(":8080", mux))
}
```

## 主要功能

- 邮箱密码、魔法链接、社交登录
- 通行密钥与 TOTP
- OAuth 2.1 授权服务器与 MCP 授权
- SAML 2.0、SCIM 2.0、组织与 RBAC(测试版)
- 内存、SQLite(实验性)、Postgres 与 MySQL 存储

[状态与稳定性](../../README.md#status) · [完整文档(英文)](https://docs.theauth.dev/go) · [GitHub](https://github.com/glincker/theauth-go) · [GLINR Discord](https://discord.gg/Ar5pcaZB99)

## 安全

[请按照安全策略私下报告漏洞,不要提交公开 issue。](../../.github/SECURITY.md)
