#!/usr/bin/env python3
"""Probe the native RLDP2 answer ceiling: framed answer against max_answer_size.

Each line of rldp2_answer_ceiling_context.tsv is `payload limit timeout`. The
probe prints, per case, the serialized rldp.answer size and whether a native
requester declaring `limit` got a native answerer's `payload` bytes back.
"""

from pathlib import Path

from rldp2_runtime_reference import main

if __name__ == "__main__":
    main(Path(__file__).with_suffix(".cpp"), "test-rldp2-refusal-lifetime")
