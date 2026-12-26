<!-- Translation of ../../README.md. See README.md in this folder before editing. -->

<p align="center"><a href="../../README.md" hreflang="en">English</a> · <a href="README.zh-CN.md" hreflang="zh-CN">简体中文</a> · <b>日本語</b> · <a href="README.es.md" hreflang="es">Español</a> · <a href="README.pt-BR.md" hreflang="pt-BR">Português (Brasil)</a> · <a href="README.hi.md" hreflang="hi">हिन्दी</a></p>

# theauth-go:OAuth 2.1 と MCP に対応した Go 認証ライブラリ

ログイン、OAuth 2.1、MCP を Go サーバーの中で。セッション、パスキー、SAML、認可サーバーを 1 つの `http.Handler` としてマウントします。データベースは自分のもの、ホスト型サービスは不要、MIT ライセンス。

> [!NOTE]
> このページは英語版 README の要約訳です。内容が異なる場合は英語版が正です。

## インストール

```bash
go get github.com/glincker/theauth-go/v2
```

## クイックスタート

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

## 主な機能

- メールとパスワード、マジックリンク、ソーシャルログイン
- パスキーと TOTP
- OAuth 2.1 認可サーバーと MCP 認可
- SAML 2.0、SCIM 2.0、組織と RBAC(ベータ)
- メモリ、SQLite(実験的)、Postgres、MySQL ストレージ

[ステータスと安定性](../../README.md#status) · [詳しいドキュメント(英語)](https://docs.theauth.dev/go) · [GitHub](https://github.com/glincker/theauth-go) · [GLINR Discord](https://discord.gg/Ar5pcaZB99)

## セキュリティ

[脆弱性は公開 issue ではなく、セキュリティポリシーに従って非公開で報告してください。](../../.github/SECURITY.md)
