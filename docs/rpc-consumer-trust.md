# Read-only operator RPC

The node serves these interfaces on its existing JSON-RPC HTTP listener.
`getVersion` describes the process answering the request. Its ordered result
has `client`, `commit`, `commit_date`, `rpc_api`, and `role`. The client is
`rtos` and the role is `node`. Missing or malformed build fields are null.
Build metadata is self-reported and cannot establish the integrity of a build.
`rpc_api` is 1 when the listener registers `getBlockProduction` and null otherwise.

`getBlockProduction` fixes the last applied masterchain block when `seqno`
is absent. For a historical height it uses the previous-block index of that
head snapshot to fix the full ID. It reads only the retained state for that
ID, without fetching, rebuilding, retrying, or moving to a newer block.
The local state index is the trust boundary. The result is the node's
recorded counters for that block. It makes no claim about signing or
missed blocks.

The validator list comes from ConfigParam 34. The protocol validator-set
ceiling is checked before decoding members and after decoding. A set above
the ceiling receives `RESOURCE_LIMIT`. An empty set, a duplicate member,
or the zero ID in the set is invalid state. The zero statistics key is an
aggregate. Only the exact member key is read and an absent row yields
`stats: null`. A zero seqno is refused, a height above the applied head is
retryable, and a recycled state is unavailable.

The process admits up to four blocking reads without queueing another RPC
read behind them. Each read has a 20-second response deadline. The worker
keeps its slot and any state lease until it returns, including when a
caller disconnects or reaches its deadline. It performs a bounded lookup
in the historical and configuration dictionaries and one 256-bit point
lookup per validator. The verified local root loads cells lazily under a
deletion-coordinated state lease.

`/readyz` uses the existing strict 60-second default and response fields.
Probes share one pending read and a one-second result cache. `/livez` is
an alias of the existing `/healthcheck` response and makes no state reads.
The routes inherit the listener's existing access controls.

## Reference lessons

1. The selected ID and returned ID are compared as full block IDs. The
   local storage index also checks the ID. This route has one result state
   and no downstream proof answers.
2. There is no block-production result cache. A repeated height is resolved
   anew. The separate readiness cache holds one small probe response.
3. The worker and the RPC check the deadline, including at completion.
4. There is no backend query fan-out. The local worker owns its permit
   until the read completes.
5. The implementation makes no string-capacity assumptions.
6. Local interop requires an explicit fixed height, two successful results,
   and equality of the result bytes. Missing data fails the check.
7. The machine-readable method inventory comes from the registry. The
   [operator schema](rpc-operator.schema.json) declares the member boundary
   and a test ties it to the protocol constant. The wire tests enforce the
   response types and field order.
