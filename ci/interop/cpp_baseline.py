"""Pinned active C++ reference and explicit historical replay selection."""

PREVIOUS_CPP_REVISION = "881240331ee48a291b96d73f8b8b93bae005ace0"
ACTIVE_CPP_REVISION = "ae2f4f74cfd86293900e36b982a892ad5f9debe4"
V17_CPP_REVISION = "59ee9e7ae46a555149181bd5edd7b6f3f1cb98c6"
# The previous v17 pin. Its C++ node differs from V17_CPP_REVISION only in the
# QUIC default inbound allowance (see ci/conformance/reference-equivalence.json),
# which no conformance vector, fixture or Genesis depends on.
V17_PREVIOUS_CPP_REVISION = "36126bf18bffe93ff892749833298bb172984bf2"
# The v17 pin before V17_PREVIOUS_CPP_REVISION; the same node sources.
V17_EARLIER_CPP_REVISION = "298be03e35034100f0fa155f99f80365347f639b"
# v17 revisions whose frozen suite profiles stay replayable.
V17_CPP_REVISIONS = frozenset(
    {
        V17_CPP_REVISION,
        V17_PREVIOUS_CPP_REVISION,
        V17_EARLIER_CPP_REVISION,
        "5e1418b62a5663e28269bf7139fba97f408789d2",
    }
)
PREVIOUS_ACTIVE_CPP_REVISION = "7e61bf80e2f6cd1f07c2eb6dd4e9a3bcf034b885"
HISTORICAL_CPP_REVISIONS = frozenset(
    {
        PREVIOUS_CPP_REVISION,
        PREVIOUS_ACTIVE_CPP_REVISION,
        "ed8e0a80bdafede324d97b041fa4174e0a5dce33",
        "5af405dcb1f523be0ff3b812e9f6945275c4945b",
        "8f083dc06bff16705710a01de15eb3123d5d696b",
        "5e1418b62a5663e28269bf7139fba97f408789d2",
        V17_PREVIOUS_CPP_REVISION,
        V17_EARLIER_CPP_REVISION,
    }
)
DEFAULT_AUTH_NETWORK_TAG = (
    "76b12fa4e8d1d6b2f8738db6350c388dd28ac69fbb8458199e08a928cfc8f96a"
)


def require_cpp_baseline(revision, profile=None):
    expected = ACTIVE_CPP_REVISION if profile is None else profile["cpp_revision"]
    if revision != expected or expected not in HISTORICAL_CPP_REVISIONS | {
        ACTIVE_CPP_REVISION,
        V17_CPP_REVISION,
    }:
        raise ValueError("C++ snapshot must match the explicitly pinned baseline")


def configure_auth_namespace(config, profile):
    if profile["cpp_revision"] not in {
        ACTIVE_CPP_REVISION,
        V17_CPP_REVISION,
        V17_PREVIOUS_CPP_REVISION,
        V17_EARLIER_CPP_REVISION,
        PREVIOUS_CPP_REVISION,
        PREVIOUS_ACTIVE_CPP_REVISION,
        "ed8e0a80bdafede324d97b041fa4174e0a5dce33",
        "5af405dcb1f523be0ff3b812e9f6945275c4945b",
        "5e1418b62a5663e28269bf7139fba97f408789d2",
    }:
        return
    tag = profile.get("auth_network_tag")
    if (
        not isinstance(tag, str)
        or len(tag) != 64
        or any(c not in "0123456789abcdefABCDEF" for c in tag)
    ):
        raise ValueError(
            "Current C++ baseline requires an explicit 32-byte AUTH network tag"
        )
    config.auth_network_tag = bytes.fromhex(tag)
