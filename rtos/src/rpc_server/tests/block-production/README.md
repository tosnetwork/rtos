The four request/answer pairs are byte-identical to the files under
`test/json-rpc/vectors/block-production` at reference revision
`f6fed81d3a91a673cf2af5efb18e85900d211df9`. They were generated at
`30c1e86ec`. Each result file contains the exact JSON result bytes, without a
final newline. The tests take the configuration and point-lookup cells from
the serialized proofs. The production reader uses the retained local state.
