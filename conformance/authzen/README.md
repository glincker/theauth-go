# AuthZEN conformance vectors

Language neutral requests and expected answers for the OpenID Authorization API 1.0
Access Evaluation and Access Evaluations endpoints over the built in policy engine.
The Go module runs them in `authzen/vectors_test.go`.

- `policies.json`: the fixed policy set. Each entry is a policy document attached to a subject
  (`kind`, `id`). A subject of type `user`, `group` or `role` gets the documents attached to it.
- `vectors.json`: each vector has `name`, `endpoint` (`evaluation` or `evaluations`),
  `request` (the JSON body), `status` and, for status 200, `response`. Compare the response
  as JSON values. For other statuses only the status is compared.
- `manifest.json`: the SHA-256 of both files and a `suiteDigest`, the SHA-256 of the lines
  `<name> <sha256>\n` in name order. The test pins the digest, so an edit needs the manifest
  (`go test ./authzen/ -run Manifest -update-authzen-manifest`) and the pin updated, here and
  in any copy of the suite.

The request mapping onto the engine is described in [docs/authzen.md](../../docs/authzen.md).
Requests are sent by an authenticated caller; authentication is not part of the vectors.
