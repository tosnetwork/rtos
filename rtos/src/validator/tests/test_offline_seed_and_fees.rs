// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! Two small rules on a whole block: its random seed is not zero, and the fees that a state keeps
//! for the validators are coins alone.
//!
//! `export_seed_and_fee_contexts` writes the candidates for the reference validator; the expected
//! verdicts are the ones it gives.
use super::{super::account_blocks_tests::family_rows, *};

const HISTORY: &str = "native-current-history-and-mutants";
const CANDIDATES: &str = "native-v17-nonempty-candidates";

struct Case {
    name: &'static str,
    world: World,
    /// What a refusal says, nothing if the block is accepted.
    refusal: Option<&'static str>,
}

fn accepted(family: &str, id: &str) -> World {
    let (rows, blobs) = family_rows(family);
    let row = rows.iter().find(|row| row["metadata"]["fixture_id"] == id).unwrap();
    assert_eq!(row["effects"]["outcome"], "accepted");
    World(resolve(&row["context"], &blobs))
}

fn seeded(world: &World, seed: UInt256) -> World {
    let mut block = world.block();
    let mut extra = block.read_extra().unwrap();
    *extra.rand_seed_mut() = seed;
    block.write_extra(&extra).unwrap();
    world.with_block(&block)
}

fn seed_cases() -> Vec<Case> {
    const REFUSAL: &str = "has zero rand seed";
    let masterchain = accepted(HISTORY, "mc-2");
    let (workchain, _) = World::new();
    let mut last_bit = [0; 32];
    last_bit[31] = 1;
    // The creator is wrong as well, and the seed is read first.
    let mut both = seeded(&masterchain, UInt256::default()).block();
    let mut extra = both.read_extra().unwrap();
    extra.created_by = UInt256::from([7; 32]);
    both.write_extra(&extra).unwrap();
    vec![
        Case { name: "seed_one", world: seeded(&masterchain, last_bit.into()), refusal: None },
        Case {
            name: "seed_zero",
            world: seeded(&masterchain, UInt256::default()),
            refusal: Some(REFUSAL),
        },
        Case {
            name: "seed_zero_and_wrong_creator",
            world: masterchain.with_block(&both),
            refusal: Some(REFUSAL),
        },
        Case {
            name: "seed_zero_in_workchain",
            world: seeded(&workchain, UInt256::default()),
            refusal: Some(REFUSAL),
        },
    ]
}

async fn check(cases: Vec<Case>) {
    let mut wrong = Vec::new();
    for Case { name, world, refusal } in cases {
        let verdict = world.verdict().await;
        println!("{name}: {verdict:?}");
        let expected = match (&verdict, refusal) {
            (Ok(_), None) => true,
            (Err(e), Some(refusal)) => e.contains(refusal),
            _ => false,
        };
        if !expected {
            wrong.push(format!("{name}: expected {refusal:?}, got {verdict:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_zero_random_seed_is_refused() {
    check(seed_cases()).await
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn export_seed_and_fee_contexts() {
    let out = std::env::var("SEED_AND_FEE_CONTEXTS").unwrap();
    let (mut contexts, mut names) = (String::new(), String::new());
    for Case { name, world, refusal } in seed_cases() {
        contexts.push_str(&format!("{}\n", world.0));
        names.push_str(&format!("{name} {}\n", refusal.is_none()));
    }
    std::fs::write(&out, contexts).unwrap();
    std::fs::write(format!("{out}.names"), names).unwrap();
}
