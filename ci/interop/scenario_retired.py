"""The retired-member scenario: invalid votes into the new group after rotation."""

RETIRED = {"rotation-retired-member": ["--retired-member-adversary"]}
RETIRED_CASES = {
    "old_key_vote",
    "old_session_vote",
    "claimed_member_certificate",
    "old_session_quorum",
}
NATIVE_MEMBERS = {"cpp-0", "cpp-4"}
RUST_MEMBERS = {"rust-2", "rust-5"}


def retired_arguments(name):
    return list(RETIRED[name])


def check_retired_result(receipt):
    """Require every declared case refused by every new-group member."""
    if not isinstance(receipt, dict):
        raise TypeError("Missing retired-member receipt")
    if any(
        receipt.get(key) != value
        for key, value in {
            "phase": "refused",
            "retired_member": 3,
            "successor_members": [0, 2, 4, 5],
            "all_refused_by_native_and_rust": True,
            "forged_certificates_obtained": 0,
            "new_group_finality_continued": True,
            "same_processes": True,
            "manual_database_repair": False,
        }.items()
    ):
        raise ValueError("Retired-member assertion differs from the declared scenario")
    verdicts = receipt.get("verdicts")
    cases = receipt.get("plan", {}).get("cases")
    if not isinstance(verdicts, list) or not cases or len(verdicts) != len(cases):
        raise ValueError("Retired-member verdicts do not cover every declared case")
    if {case for case, _ in cases} != RETIRED_CASES:
        raise ValueError("Retired-member plan lacks a declared case")
    for verdict, (case, vote) in zip(verdicts, cases):
        if (verdict.get("case"), verdict.get("vote")) != (case, vote):
            raise ValueError("Retired-member verdict order differs from its plan")
        if set(verdict.get("native", {})) != NATIVE_MEMBERS or set(
            verdict.get("rust", {})
        ) != RUST_MEMBERS:
            raise ValueError("A retired case lacks a new-group member's verdict")
        for side in ("native", "rust"):
            if any(not entry.get("refusals") for entry in verdict[side].values()):
                raise ValueError("A new-group member did not refuse a retired case")
    sessions = receipt.get("sessions", {})
    if (
        not sessions.get("old_session_id")
        or sessions.get("old_session_id") == sessions.get("new_session_id")
        or sessions.get("old_catchain_seqno", -1) >= sessions.get("new_catchain_seqno", -1)
    ):
        raise ValueError("Retired-member traffic did not cross a real set change")
    signers = receipt.get("after_signers")
    if not signers or receipt.get("after_gen_utime") is None:
        raise ValueError("Missing post-attack finality")
