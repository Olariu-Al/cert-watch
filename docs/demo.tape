# Records docs/demo.mp4 + docs/demo.gif from live 1Claw calls: vhs docs/demo.tape
# Each run stores a new version of cert-watch/api, cert-watch/www and cert-watch/legacy.
Output docs/demo.mp4
Output docs/demo.gif
Set Shell bash
Set FontSize 18
Set Width 1280
Set Height 720
Set Padding 20
Set TypingSpeed 25ms
Set Theme "Catppuccin Mocha"

Hide
Type `export PS1='> ' && alias cert-watch="node $PWD/src/cert-watch.ts" && set -a && . ./.env && set +a && rm -rf /tmp/cw-demo && scripts/make-certs.sh /tmp/cw-demo && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj /CN=api.example.test -days 90 -keyout /dev/null -out /tmp/cw-demo/api-renewed.pem 2>/dev/null && cd /tmp/cw-demo && clear` Enter
Show

Type "# cert-watch: TLS certs kept in a 1Claw vault, expiry stored in secret metadata" Enter
Type "ls" Enter
Sleep 1s
Type "for f in api www legacy; do cert-watch add $f.pem; done" Enter
Wait@20s
Sleep 2s
Type "# check lists from metadata only: no certificate is decrypted. CI gets exit 1" Enter
Type `cert-watch check; echo "exit code: $?"` Enter
Wait@20s
Sleep 3s
Type "clear" Enter
Type "# api was renewed: the new cert is version 2, check keeps the newest" Enter
Type `cert-watch add api-renewed.pem --name api && cert-watch check; echo "exit code: $?"` Enter
Wait@20s
Sleep 4s
