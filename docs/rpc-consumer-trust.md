# Read-only operator RPC

The node serves these interfaces on its existing JSON-RPC HTTP listener.
`getVersion` describes the process answering the request. Its ordered result
has `client`, `commit`, `commit_date`, `rpc_api`, and `role`. The client is
`rtos` and the role is `node`. Missing or malformed build fields are null.
Build metadata is self-reported and cannot establish the integrity of a build.
`rpc_api` is 1 when the listener registers `getBlockProduction` and null otherwise.
