# device-client

A simulated constrained device using `iot/device` (experimental). It verifies a signed offline bundle, decides publish and put requests without a network, and signs an assertion with its own Ed25519 key. A throwaway key stands in for the server.

## Run

```sh
cd examples/iot/device-client
GOWORK=off go run .
```

## Test

```sh
GOWORK=off go test ./...
```

More in the [device client guide](../../../docs/iot-device-client.md).
