# mqtt-auth

Authentication and topic authorization hooks for an MQTT broker with `iot/mqttauth` (experimental), stored in SQLite.

## Run

```sh
cd examples/iot/mqtt-auth
MQTT_AUTH_BROKER_SECRET=change-me MQTT_AUTH_SEED_TOKEN=demo-token GOWORK=off go run .
```

It listens on `127.0.0.1:8090`. `MQTT_AUTH_SEED_TOKEN` adds a device named `demo-sensor`; the other variables are listed at the top of `main.go`.

## Test

```sh
GOWORK=off go test ./...
```

Broker configuration and the request formats are in the [MQTT guide](../../../docs/mqtt-auth.md).
