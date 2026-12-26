<!-- Translation of ../../README.md. See README.md in this folder before editing. -->

<p align="center"><a href="../../README.md" hreflang="en">English</a> · <a href="README.zh-CN.md" hreflang="zh-CN">简体中文</a> · <a href="README.ja.md" hreflang="ja">日本語</a> · <b>Español</b> · <a href="README.pt-BR.md" hreflang="pt-BR">Português (Brasil)</a> · <a href="README.hi.md" hreflang="hi">हिन्दी</a></p>

<p align="center">
  <picture>
    <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="../../.github/readme/hero-narrow-dark.svg">
    <source media="(max-width: 600px)" srcset="../../.github/readme/hero-narrow-light.svg">
    <source media="(prefers-color-scheme: dark)" srcset="../../.github/readme/hero-dark.svg">
    <img src="../../.github/readme/hero-light.svg" alt="theAuth for Go. Your users. Their AI. Your rules." width="880">
  </picture>
</p>

# theauth-go: biblioteca de autenticación para Go con OAuth 2.1 y MCP

**Tus usuarios. Su IA. Tus reglas.** Las personas inician sesión en tu servicio Go y su IA se conecta solo con el acceso que tú permites.

Sesiones, passkeys, SAML y un servidor de autorización que se montan como un único `http.Handler`. Tu base de datos, sin servicio alojado, licencia MIT.

> [!NOTE]
> Esta es una traducción resumida del README en inglés. Si hay diferencias, vale la versión en inglés.

## Inicio rápido

```bash
go get github.com/glincker/theauth-go/v2
```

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
	http.Handle("/auth/", a.Handler()) // sign-up, sign-in, magic link, sessions
	log.Fatal(http.ListenAndServe(":8080", nil))
}
```

## Funciones

- Correo y contraseña, enlaces mágicos, login social
- Passkeys y TOTP
- Servidor de autorización OAuth 2.1 y autorización MCP
- SAML 2.0, SCIM 2.0, organizaciones y RBAC (beta)
- Almacenamiento en memoria, SQLite (experimental), Postgres y MySQL

## Proveedores y frameworks compatibles

<details open>
<summary><b>Social login packages (`provider/...`)</b></summary>

<table>
  <tr><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/add-oauth-provider"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/google/default.svg" alt="Google" width="28" height="28"><br><sub>Google</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/add-oauth-provider"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/github/dark.svg"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/github/default.svg" alt="GitHub" width="28" height="28"></picture><br><sub>GitHub</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/add-oauth-provider"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/apple/default.svg"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/apple/light.svg" alt="Apple" width="28" height="28"></picture><br><sub>Apple</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/add-oauth-provider"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/microsoft/default.svg" alt="Microsoft" width="28" height="28"><br><sub>Microsoft</sub></a></td></tr>
  <tr><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/add-oauth-provider"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/discord/default.svg" alt="Discord" width="28" height="28"><br><sub>Discord</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/add-oauth-provider"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/slack/default.svg" alt="Slack" width="28" height="28"><br><sub>Slack</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/add-oauth-provider"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/gitlab/default.svg" alt="GitLab" width="28" height="28"><br><sub>GitLab</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/add-oauth-provider"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/linkedin/default.svg" alt="LinkedIn" width="28" height="28"><br><sub>LinkedIn</sub></a></td></tr>
  <tr><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/add-oauth-provider"><picture><source media="(prefers-color-scheme: dark)" srcset="../../.github/readme/brands/x-dark.svg"><img src="../../.github/readme/brands/x-light.svg" alt="X" width="28" height="28"></picture><br><sub>X</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/add-oauth-provider"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/twitch/default.svg" alt="Twitch" width="28" height="28"><br><sub>Twitch</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/add-oauth-provider"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/facebook/default.svg" alt="Facebook" width="28" height="28"><br><sub>Facebook</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/add-oauth-provider"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/bitbucket/default.svg" alt="Bitbucket" width="28" height="28"><br><sub>Bitbucket</sub></a></td></tr>
</table>

</details>

<details>
<summary><b>OIDC presets (`provider/oidc`)</b></summary>

<table>
  <tr><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/add-oauth-provider"><picture><source media="(prefers-color-scheme: dark)" srcset="../../.github/readme/brands/okta-dark.svg"><img src="../../.github/readme/brands/okta-light.svg" alt="Okta" width="28" height="28"></picture><br><sub>Okta</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/add-oauth-provider"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/auth0/default.svg" alt="Auth0" width="28" height="28"><br><sub>Auth0</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/add-oauth-provider"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/keycloak/default.svg" alt="Keycloak" width="28" height="28"><br><sub>Keycloak</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/add-oauth-provider"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/authentik/default.svg" alt="authentik" width="28" height="28"><br><sub>authentik</sub></a></td></tr>
  <tr><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/add-oauth-provider"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/aws-amazon-cognito/default.svg" alt="Amazon Cognito" width="28" height="28"><br><sub>Amazon Cognito</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/add-oauth-provider"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/microsoft/default.svg" alt="Entra ID" width="28" height="28"><br><sub>Entra ID</sub></a></td></tr>
</table>

</details>

<details>
<summary><b>Catalog providers (`provider/generic`, by name)</b></summary>

<table>
  <tr><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/add-oauth-provider"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/spotify/default.svg" alt="Spotify" width="28" height="28"><br><sub>Spotify</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/add-oauth-provider"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/dropbox/default.svg" alt="Dropbox" width="28" height="28"><br><sub>Dropbox</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/add-oauth-provider"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/zoom/default.svg" alt="Zoom" width="28" height="28"><br><sub>Zoom</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/add-oauth-provider"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/kakao/default.svg"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/kakao/mono.svg" alt="Kakao" width="28" height="28"></picture><br><sub>Kakao</sub></a></td></tr>
  <tr><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/add-oauth-provider"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/naver/default.svg" alt="Naver" width="28" height="28"><br><sub>Naver</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/add-oauth-provider"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/patreon/default.svg"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/patreon/light.svg" alt="Patreon" width="28" height="28"></picture><br><sub>Patreon</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/add-oauth-provider"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/box/default.svg" alt="Box" width="28" height="28"><br><sub>Box</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/add-oauth-provider"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/salesforce/default.svg" alt="Salesforce" width="28" height="28"><br><sub>Salesforce</sub></a></td></tr>
  <tr><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/add-oauth-provider"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/figma/default.svg" alt="Figma" width="28" height="28"><br><sub>Figma</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/add-oauth-provider"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/linear/default.svg" alt="Linear" width="28" height="28"><br><sub>Linear</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/add-oauth-provider"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/paypal/default.svg" alt="PayPal" width="28" height="28"><br><sub>PayPal</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/add-oauth-provider"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/kick/default.svg"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/kick/mono.svg" alt="Kick" width="28" height="28"></picture><br><sub>Kick</sub></a></td></tr>
  <tr><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/add-oauth-provider"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/huggingface/default.svg" alt="Hugging Face" width="28" height="28"><br><sub>Hugging Face</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/add-oauth-provider"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/vercel/default.svg"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/vercel/light.svg" alt="Vercel" width="28" height="28"></picture><br><sub>Vercel</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/add-oauth-provider"><picture><source media="(prefers-color-scheme: dark)" srcset="../../.github/readme/brands/yandex-dark.svg"><img src="../../.github/readme/brands/yandex-light.svg" alt="Yandex" width="28" height="28"></picture><br><sub>Yandex</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/add-oauth-provider"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/codeberg/default.svg" alt="Codeberg" width="28" height="28"><br><sub>Codeberg</sub></a></td></tr>
</table>

</details>

<details>
<summary><b>Routers, storage and telemetry</b></summary>

<table>
  <tr><td align="center" width="25%"><a href="https://docs.theauth.dev/go/getting-started/quick-start"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/go/default.svg"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/go/light.svg" alt="net/http and chi" width="28" height="28"></picture><br><sub>net/http and chi</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/framework-adapters"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/gin/default.svg" alt="Gin (experimental)" width="28" height="28"><br><sub>Gin (experimental)</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/framework-adapters"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/echo/default.svg" alt="Echo (experimental)" width="28" height="28"><br><sub>Echo (experimental)</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/framework-adapters"><picture><source media="(prefers-color-scheme: dark)" srcset="../../.github/readme/brands/fiber-dark.svg"><img src="../../.github/readme/brands/fiber-light.svg" alt="Fiber (experimental)" width="28" height="28"></picture><br><sub>Fiber (experimental)</sub></a></td></tr>
  <tr><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/postgres-mysql-storage"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/postgresql/default.svg" alt="Postgres (beta)" width="28" height="28"><br><sub>Postgres (beta)</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/postgres-mysql-storage"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/mysql/default.svg"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/mysql/light.svg" alt="MySQL (beta)" width="28" height="28"></picture><br><sub>MySQL (beta)</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/sqlite-storage"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/sqlite/default.svg" alt="SQLite (experimental)" width="28" height="28"><br><sub>SQLite (experimental)</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/protect-mcp-tools"><picture><source media="(prefers-color-scheme: dark)" srcset="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/model-context-protocol/default.svg"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/model-context-protocol/light.svg" alt="MCP" width="28" height="28"></picture><br><sub>MCP</sub></a></td></tr>
  <tr><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/opentelemetry-tracing"><picture><source media="(prefers-color-scheme: dark)" srcset="../../.github/readme/brands/opentelemetry-dark.svg"><img src="../../.github/readme/brands/opentelemetry-light.svg" alt="OpenTelemetry" width="28" height="28"></picture><br><sub>OpenTelemetry</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/observability"><img src="https://cdn.jsdelivr.net/gh/glincker/thesvg@a4e9cc744f32215093e3f35daaa58ddf02330e24/public/icons/prometheus/default.svg" alt="Prometheus" width="28" height="28"><br><sub>Prometheus</sub></a></td><td align="center" width="25%"><a href="https://docs.theauth.dev/go/guides/audit-log-splunk"><picture><source media="(prefers-color-scheme: dark)" srcset="../../.github/readme/brands/splunk-dark.svg"><img src="../../.github/readme/brands/splunk-light.svg" alt="Splunk" width="28" height="28"></picture><br><sub>Splunk</sub></a></td></tr>
</table>

</details>


[Estado y estabilidad](../../README.md#status) · [Documentación completa (en inglés)](https://docs.theauth.dev/go) · [GitHub](https://github.com/glincker/theauth-go) · [GLINR Discord](https://discord.gg/Ar5pcaZB99)

## Seguridad

[Informa las vulnerabilidades en privado según la política de seguridad, no en un issue público.](../../.github/SECURITY.md)
