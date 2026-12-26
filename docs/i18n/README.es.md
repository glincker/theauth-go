<!-- Translation of ../../README.md. See README.md in this folder before editing. -->

<p align="center"><a href="../../README.md" hreflang="en">English</a> · <a href="README.zh-CN.md" hreflang="zh-CN">简体中文</a> · <a href="README.ja.md" hreflang="ja">日本語</a> · <b>Español</b> · <a href="README.pt-BR.md" hreflang="pt-BR">Português (Brasil)</a> · <a href="README.hi.md" hreflang="hi">हिन्दी</a></p>

# theauth-go: biblioteca de autenticación para Go con OAuth 2.1 y MCP

Login, OAuth 2.1 y MCP dentro de tu servidor Go. Sesiones, passkeys, SAML y un servidor de autorización que se montan como un único `http.Handler`. Tu base de datos, sin servicio alojado, licencia MIT.

> [!NOTE]
> Esta es una traducción resumida del README en inglés. Si hay diferencias, vale la versión en inglés.

## Instalación

```bash
go get github.com/glincker/theauth-go/v2
```

## Inicio rápido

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

## Funciones

- Correo y contraseña, enlaces mágicos, login social
- Passkeys y TOTP
- Servidor de autorización OAuth 2.1 y autorización MCP
- SAML 2.0, SCIM 2.0, organizaciones y RBAC (beta)
- Almacenamiento en memoria, SQLite (experimental), Postgres y MySQL

[Estado y estabilidad](../../README.md#status) · [Documentación completa (en inglés)](https://docs.theauth.dev/go) · [GitHub](https://github.com/glincker/theauth-go) · [GLINR Discord](https://discord.gg/Ar5pcaZB99)

## Seguridad

[Informa las vulnerabilidades en privado según la política de seguridad, no en un issue público.](../../.github/SECURITY.md)
