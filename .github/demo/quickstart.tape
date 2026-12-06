# Renders .github/demo/quickstart.gif. Run from the repository root with port 8080 free:
#   vhs .github/demo/quickstart.tape
Output .github/demo/quickstart.gif
Set Shell "bash"
Set FontSize 15
Set Width 1180
Set Height 520
Set Padding 18
Set Theme "Catppuccin Mocha"
Set TypingSpeed 30ms
Set WindowBar Colorful
Set WaitTimeout 90s

# Build the CLI from this tree off camera and start in an empty directory.
Hide
Type "export PS1='$ ' GOWORK=off GOFLAGS=-p=2 D=$(mktemp -d) && go build -o $D/theauth-go ./cmd/theauth-go && export PATH=$D:$PATH && cd $D && echo rea''dy" Enter
Wait+Screen /ready/
Type "clear" Enter
Sleep 1s
Show

Type "theauth-go init --dir myapp --storage sqlite" Enter
Wait+Screen /then: cp/
Sleep 3s
Type "cd myapp && go mod init myapp 2>/dev/null" Enter
Sleep 500ms

# Run the go get line init printed, without its download log.
Type "go get github.com/glincker/theauth-go/v2@v2.14.0 github.com/glincker/theauth-go/storage/sqlite@v0.3.1-0.20261205234015-dd7c315cc459 2>/dev/null && go mod tidy 2>/dev/null && echo modules ready" Enter
Wait+Screen /(?m)^modules ready/
Type "cp .env.example .env && set -a && . ./.env && set +a" Enter
Sleep 1s
Type "go build -o app . && { ./app > server.log 2>&1 & } && sleep 2 && echo server up" Enter
Wait+Screen /(?m)^server up/
Sleep 1s
Type "clear" Enter
Sleep 500ms

Type "# no session yet" Enter
Type "curl -s localhost:8080/me; echo" Enter
Sleep 2s
Type "# the first sign-up needs the one-time setup token" Enter
Type `curl -s -c jar localhost:8080/auth/email-password/signup -H 'Content-Type: application/json' \` Enter
Type `  -H "X-Setup-Token: $THEAUTH_SETUP_TOKEN" -d '{"email":"you@example.com","password":"twelve-chars-min"}'; echo` Enter
Sleep 3s
Type "curl -s -b jar localhost:8080/me; echo" Enter
Sleep 4s

Hide
Type "kill %1" Enter
Sleep 1s
