# Control interface: methods, permissions and tool coverage

This is the complete matrix of the native node control format: every
`engine.validator.*` control query the reference engine serves, the
permission bit it requires there and in RTOS, and which RTOS operator tool
sends it. It also lists the lite queries the tools send over the control
port and the JSON-RPC methods they use, each with the authentication level
the tool gives the answer.

Sources:

- the reference column is read from the reference engine at commit
  `298be03e35034100f0fa155f99f80365347f639b`
  (`validator-engine/validator-engine.cpp`, the first permission check of
  each `run_control_query` overload) by `ci/control_interface_matrix.py`;
- `rtos/src/tests/test_control_interface_matrix.rs` checks every RTOS column
  against this tree: the server's table in `rtos/src/network/control.rs`, the
  schema in `tl/rtos_api/tl/ton_api.tl`, the console's imports in
  `rtos/bin/console.rs` and the queries the control client builds in
  `rtosctl/control-client/src/client_adnl.rs`.

## Wire format

The control port carries two kinds of message, as in the reference
(`ValidatorEngine::process_control_query`):

1. A client whose key the server does not list is answered
   `engine.validator.controlQueryError` "forbidden" before its bytes are
   decoded.
2. A `liteServer.query` from a listed client is a lite query. It needs no
   permission bit.
3. Anything else must be an `engine.validator.controlQuery` that wraps one
   `engine.validator.*` function. The function needs the bits in the table.
   A listed client without them is answered "not authorized".

Permission bits are those of the reference: `default` = 1, `modify` = 2,
`unsafe` = 4. A client's entry may hold any combination.

`RTOS schema` says whether RTOS's TL schema knows the function. For a
function RTOS does not serve:

- if the schema knows it, the server answers code 621 "query not supported";
- if the schema does not know it, the server answers code 0 "failed to parse
  validator query".

Either way the query is refused and nothing runs. Every query RTOS serves
requires exactly the reference's bits.

## Control queries

<!-- control-matrix:begin -->
| Query | Reference | RTOS schema | RTOS server | console | rtosctl |
|---|---|---|---|---|---|
| `engine.validator.addAdnlId` | modify | known | modify | yes | yes |
| `engine.validator.addCollator` | modify | known | unsupported | - | - |
| `engine.validator.addControlInterface` | modify | known | unsupported | - | - |
| `engine.validator.addCustomOverlay` | modify | known | modify | yes | - |
| `engine.validator.addDhtId` | modify | known | unsupported | - | - |
| `engine.validator.addFastSyncClient` | modify | unknown | unsupported | - | - |
| `engine.validator.addListeningPort` | modify | known | unsupported | - | - |
| `engine.validator.addLiteserver` | modify | known | unsupported | - | - |
| `engine.validator.addPqConsensusKey` | modify | unknown | unsupported | - | - |
| `engine.validator.addProxy` | modify | known | unsupported | - | - |
| `engine.validator.addQuicAddr` | modify | known | unsupported | - | - |
| `engine.validator.addShard` | modify | known | unsupported | - | - |
| `engine.validator.addValidatorAdnlAddress` | modify | known | modify | yes | yes |
| `engine.validator.addValidatorPermanentKey` | modify | known | modify | yes | yes |
| `engine.validator.addValidatorTempKey` | modify | known | modify | yes | yes |
| `engine.validator.changeFullNodeAdnlAddress` | modify | known | unsupported | - | - |
| `engine.validator.checkDhtServers` | default | known | unsupported | - | - |
| `engine.validator.clearCollatorsList` | modify | known | unsupported | - | - |
| `engine.validator.collatorNodeSetWhitelistedValidator` | modify | known | unsupported | - | - |
| `engine.validator.collatorNodeSetWhitelistEnabled` | modify | known | unsupported | - | - |
| `engine.validator.createComplaintVote` | modify | known | modify | - | - |
| `engine.validator.createPqStakeAuthorization` | modify | known | modify | - | - |
| `engine.validator.createPqStakeAuthorizationWithKey` | modify | known | modify | - | - |
| `engine.validator.createProposalVote` | modify | known | modify | - | - |
| `engine.validator.delAdnlId` | modify | known | modify | yes | - |
| `engine.validator.delCollator` | modify | known | unsupported | - | - |
| `engine.validator.delCustomOverlay` | modify | known | modify | yes | - |
| `engine.validator.delDhtId` | modify | known | unsupported | - | - |
| `engine.validator.delFastSyncClient` | modify | unknown | unsupported | - | - |
| `engine.validator.delListeningPort` | modify | known | unsupported | - | - |
| `engine.validator.delPqConsensusKey` | modify | unknown | unsupported | - | - |
| `engine.validator.delProxy` | modify | known | unsupported | - | - |
| `engine.validator.delQuicAddr` | modify | unknown | unsupported | - | - |
| `engine.validator.delShard` | modify | known | unsupported | - | - |
| `engine.validator.delValidatorAdnlAddress` | modify | known | modify | yes | - |
| `engine.validator.delValidatorPermanentKey` | modify | known | modify | yes | - |
| `engine.validator.delValidatorTempKey` | modify | known | modify | yes | - |
| `engine.validator.exportAllPrivateKeys` | unsafe | known | unsafe | yes | - |
| `engine.validator.exportPrivateKey` | unsafe | known | unsafe | - | - |
| `engine.validator.exportPublicKey` | default | known | default | yes | yes |
| `engine.validator.generateKeyPair` | default | known | default | yes | yes |
| `engine.validator.getActorTextStats` | default | known | unsupported | - | - |
| `engine.validator.getAdnlStats` | default | known | unsupported | - | - |
| `engine.validator.getCollationManagerStats` | default | unknown | unsupported | - | - |
| `engine.validator.getCollatorOptionsJson` | default | known | unsupported | - | - |
| `engine.validator.getConfig` | default | known | default | yes | yes |
| `engine.validator.getConsensusNoncriticalParamsOverrides` | default | unknown | unsupported | - | - |
| `engine.validator.getOverlaysStats` | default | known | unsupported | - | - |
| `engine.validator.getPerfTimerStats` | default | known | unsupported | - | - |
| `engine.validator.getPqConsensusKeys` | default | unknown | unsupported | - | - |
| `engine.validator.getShardOutQueueSize` | default | known | unsupported | - | - |
| `engine.validator.getStats` | default | known | default | yes | - |
| `engine.validator.getTime` | default | known | default | yes | - |
| `engine.validator.importCertificate` | modify | known | unsupported | - | - |
| `engine.validator.importFastSyncMemberCertificate` | modify | unknown | unsupported | - | - |
| `engine.validator.importPrivateKey` | default | known | default | yes | - |
| `engine.validator.importShardOverlayCertificate` | modify | known | modify | yes | yes |
| `engine.validator.setCollatorOptionsJson` | modify | known | unsupported | - | - |
| `engine.validator.setCollatorsList` | modify | unknown | unsupported | - | - |
| `engine.validator.setConsensusNoncriticalParamsOverrides` | modify | unknown | unsupported | - | - |
| `engine.validator.setExtMessagePoolOptions` | modify | unknown | unsupported | - | - |
| `engine.validator.setExtMessagesBroadcastDisabled` | modify | known | modify | yes | yes |
| `engine.validator.setShardBlockVerifierConfig` | modify | unknown | unsupported | - | - |
| `engine.validator.setStateSerializerEnabled` | modify | known | unsupported | - | - |
| `engine.validator.setVerbosity` | default | known | default | yes | - |
| `engine.validator.showCollatorNodeWhitelist` | default | known | unsupported | - | - |
| `engine.validator.showCollatorsList` | default | known | unsupported | - | - |
| `engine.validator.showCustomOverlays` | default | known | default | yes | - |
| `engine.validator.showShardBlockVerifierConfig` | default | unknown | unsupported | - | - |
| `engine.validator.sign` | unsafe | known | unsafe | yes | yes |
| `engine.validator.signOverlayMemberCertificate` | modify | unknown | unsupported | - | - |
| `engine.validator.signShardOverlayCertificate` | modify | known | modify | yes | yes |
<!-- control-matrix:end -->

Notes:

- RTOS serves 28 of the reference's 72 control queries. Every query the
  console or `rtosctl` sends is among them, so neither tool depends on a
  query the node refuses.
- The PQ consensus key queries (`addPqConsensusKey`, `delPqConsensusKey`,
  `getPqConsensusKeys`) are not served. RTOS consensus keys are held by the
  custody signer, which has its own admission path.
- Collator, proxy, fast-sync, shard, listening-port and statistics
  management are reference engine features that RTOS does not implement.

## Lite queries on the control port

`rtosctl`'s control client sends these as `liteServer.query`. A listed
client needs no permission bit. The levels are those of
`docs/authentication-levels.md`.

<!-- control-lite:begin -->
| Lite query | Served by RTOS | rtosctl entries | Level the client gives the answer |
|---|---|---|---|
| `liteServer.getMasterchainInfo` | yes | `last_masterchain_block`, the reference of every entry below | `downloaded` |
| `liteServer.getAccountState` | yes | `account_state_at`, `get_account_state` | `proven-to-caller-anchor`, `proven-to-endpoint-reported-anchor` |
| `liteServer.getConfigParams` | yes | `config_params_at`, `get_config_param`, `get_config_param_opt` | `proven-to-caller-anchor`, `proven-to-endpoint-reported-anchor` |
| `liteServer.getConfigAll` | yes | `get_blockchain_config` | `downloaded` |
| `liteServer.getOneTransaction` | yes | `transaction_at` | `proven-to-caller-anchor` |
| `liteServer.getTransactions` | yes | `transactions_from` | `proven-to-caller-anchor` |
| `liteServer.sendMessage` | yes | `send_boc` | not chain data |
<!-- control-lite:end -->

## JSON-RPC methods

`rtosctl`'s JSON-RPC client (`rtosctl/rtos-http-api-client`) sends JSON-RPC
2.0 requests to the endpoints the operator configures. An endpoint's API key
is the only credential, and no answer carries a proof. Each entry's level
and every consumer that takes an unproven answer are listed in
`docs/authentication-levels.md` and `docs/rpc-consumer-trust.md`.

| Method | Level |
|---|---|
| `sendBoc` | not chain data |
| `getConfigParam` | `downloaded` |
| `runGetMethod` | `executed-by-endpoint` |
| `getAddressInformation`, `getExtendedAddressInformation`, `getWalletInformation` | `downloaded` |
| `getMasterchainInfo`, `getBlockHeader` | `downloaded` |

The transport is the in-tree client. It has no external git dependency: the
whole workspace resolves from the crates.io registry, and the test above
refuses any `git+` source in `Cargo.lock`.
