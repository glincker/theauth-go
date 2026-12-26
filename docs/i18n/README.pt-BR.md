<!-- Translation of ../../README.md. See README.md in this folder before editing. -->

<p align="center"><a href="../../README.md" hreflang="en">English</a> · <a href="README.zh-CN.md" hreflang="zh-CN">简体中文</a> · <a href="README.ja.md" hreflang="ja">日本語</a> · <a href="README.es.md" hreflang="es">Español</a> · <b>Português (Brasil)</b> · <a href="README.hi.md" hreflang="hi">हिन्दी</a></p>

# theauth-go: biblioteca de autenticação para Go com OAuth 2.1 e MCP

Login, OAuth 2.1 e MCP dentro do seu servidor Go. Sessões, passkeys, SAML e um servidor de autorização montados como um único `http.Handler`. Seu banco de dados, sem serviço hospedado, licença MIT.

> [!NOTE]
> Esta é uma tradução resumida do README em inglês. Em caso de diferença, vale o inglês.

## Instalação

```bash
go get github.com/glincker/theauth-go/v2
```

## Início rápido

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

## Recursos

- E-mail e senha, links mágicos, login social
- Passkeys e TOTP
- Servidor de autorização OAuth 2.1 e autorização MCP
- SAML 2.0, SCIM 2.0, organizações e RBAC (beta)
- Armazenamento em memória, SQLite (experimental), Postgres e MySQL

[Status e estabilidade](../../README.md#status) · [Documentação completa (em inglês)](https://docs.theauth.dev/go) · [GitHub](https://github.com/glincker/theauth-go) · [GLINR Discord](https://discord.gg/Ar5pcaZB99)

## Segurança

[Reporte vulnerabilidades em particular seguindo a política de segurança, não em uma issue pública.](../../.github/SECURITY.md)
