<!-- Translation of ../../README.md. See README.md in this folder before editing. -->

<p align="center"><a href="../../README.md" hreflang="en">English</a> · <a href="README.zh-CN.md" hreflang="zh-CN">简体中文</a> · <a href="README.ja.md" hreflang="ja">日本語</a> · <a href="README.es.md" hreflang="es">Español</a> · <a href="README.pt-BR.md" hreflang="pt-BR">Português (Brasil)</a> · <b>हिन्दी</b></p>

# theauth-go: OAuth 2.1 और MCP के साथ Go ऑथेंटिकेशन लाइब्रेरी

लॉगिन, OAuth 2.1 और MCP, आपके Go सर्वर के अंदर। सेशन, पासकी, SAML और ऑथराइज़ेशन सर्वर एक `http.Handler` के रूप में जुड़ते हैं। आपका डेटाबेस, कोई होस्टेड सेवा नहीं, MIT लाइसेंस।

> [!NOTE]
> यह अंग्रेज़ी README का संक्षिप्त अनुवाद है। अंतर होने पर अंग्रेज़ी संस्करण मान्य है।

## इंस्टॉल करें

```bash
go get github.com/glincker/theauth-go/v2
```

## त्वरित शुरुआत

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

## मुख्य सुविधाएँ

- ईमेल और पासवर्ड, मैजिक लिंक, सोशल लॉगिन
- पासकी और TOTP
- OAuth 2.1 ऑथराइज़ेशन सर्वर और MCP ऑथराइज़ेशन
- SAML 2.0, SCIM 2.0, ऑर्गनाइज़ेशन और RBAC (बीटा)
- मेमोरी, SQLite (प्रायोगिक), Postgres और MySQL स्टोरेज

[स्थिति और स्थिरता](../../README.md#status) · [पूरा दस्तावेज़ (अंग्रेज़ी में)](https://docs.theauth.dev/go) · [GitHub](https://github.com/glincker/theauth-go) · [GLINR Discord](https://discord.gg/Ar5pcaZB99)

## सुरक्षा

[कमज़ोरी की रिपोर्ट सुरक्षा नीति के अनुसार निजी तौर पर करें, सार्वजनिक issue में नहीं।](../../.github/SECURITY.md)
