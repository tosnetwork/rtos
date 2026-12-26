/*
 * RTOS project modifications (2026-10-10): repeated-root interoperability coverage.
 * Copyright (C) 2019-2023 EverX. All Rights Reserved.
 * Modifications Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This file has been modified from its original version.
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use super::*;
use crate::{
    base64_decode, crc32_digest, BuilderData, CellDepthLimitExceeded, IBitstring, SliceData,
    MAX_DEPTH,
};
use std::{
    fs::read,
    io::Cursor,
    path::Path,
    time::{Duration, Instant},
};

struct CellsHMStorage {
    cells: HashMap<u32, Cell>,
    loader: CellLoader,
    file_cells: Option<usize>,
}
impl CellsHMStorage {
    pub fn new() -> Self {
        Self {
            cells: HashMap::new(),
            loader: Arc::new(|_hash| fail!("Empty loader cannot load any cell")),
            file_cells: None,
        }
    }
}
impl CellsTempStorage for CellsHMStorage {
    fn prepare_file_cells(&mut self, count: usize) -> Result<()> {
        self.file_cells = Some(count);
        Ok(())
    }
    fn load_hash_and_depth(&self, index: u32) -> Result<(UInt256, u16)> {
        let cell = self.cells.get(&index).ok_or_else(|| error!("Cell #{} was not found", index))?;
        Ok((cell.repr_hash().clone(), cell.repr_depth()))
    }
    fn load_cell(&self, index: u32) -> Result<Cell> {
        self.cells.get(&index).cloned().ok_or_else(|| error!("Cell #{} was not found", index))
    }
    fn store_cell(&mut self, index: u32, cell: &Cell) -> Result<()> {
        self.cells.insert(index, cell.clone());
        Ok(())
    }
    fn cleanup(&mut self) -> Result<()> {
        Ok(())
    }
    fn loader(&self) -> &CellLoader {
        &self.loader
    }
}

fn build_tree_with_params(mut depth: u16, max_depth: u16, cells_count: &mut u32) -> Result<Cell> {
    let mut b = BuilderData::new();
    b.append_u32(rand::random::<u32>())?;
    b.append_u32(rand::random::<u32>())?;
    b.append_u32(rand::random::<u32>())?;
    b.append_u32(rand::random::<u32>())?;
    depth += 1;
    if depth < max_depth {
        b.checked_append_reference(build_tree_with_params(depth, max_depth, cells_count)?)?;
        b.checked_append_reference(build_tree_with_params(depth, max_depth, cells_count)?)?;
        b.checked_append_reference(build_tree_with_params(depth, max_depth, cells_count)?)?;
        b.checked_append_reference(build_tree_with_params(depth, max_depth, cells_count)?)?;
    }
    *cells_count += 1;
    b.into_cell()
}

/*
                                root0
        c1				c7				c12			c15
    c2	c4	c5		c8		c9			c13
    c3		c6				c10			c14
                            c11
*/

#[cfg(feature = "ci_run")]
fn build_tree() -> Cell {
    let mut root = BuilderData::new();
    let mut c1 = BuilderData::new();
    let mut c2 = BuilderData::new();
    let mut c3 = BuilderData::new();
    let mut c4 = BuilderData::new();
    let mut c5 = BuilderData::new();
    let mut c6 = BuilderData::new();
    let mut c7 = BuilderData::new();
    let mut c8 = BuilderData::new();
    let mut c9 = BuilderData::new();
    let mut c10 = BuilderData::new();
    let mut c11 = BuilderData::new();
    let mut c12 = BuilderData::new();
    let mut c13 = BuilderData::new();
    let mut c14 = BuilderData::new();
    let mut c15 = BuilderData::new();

    root.append_u8(0).unwrap();
    c1.append_u8(1).unwrap();
    c2.append_u8(2).unwrap();
    c3.append_u8(3).unwrap();
    c4.append_u8(4).unwrap();
    c5.append_u8(5).unwrap();
    c6.append_u8(6).unwrap();
    c7.append_u8(7).unwrap();
    c8.append_u8(8).unwrap();
    c9.append_u8(9).unwrap();
    c10.append_u8(10).unwrap();
    c11.append_u8(11).unwrap();
    c12.append_u8(12).unwrap();
    c13.append_u8(13).unwrap();
    c14.append_u8(14).unwrap();
    c15.append_u8(15).unwrap();

    c13.append_reference(c14);
    c12.append_reference(c13);
    c10.append_reference(c11);
    c9.append_reference(c10);
    c7.append_reference(c8);
    c7.append_reference(c9);
    c5.append_reference(c6);
    c2.append_reference(c3);
    c1.append_reference(c2);
    c1.append_reference(c4);
    c1.append_reference(c5);
    root.append_reference(c1);
    root.append_reference(c7);
    root.append_reference(c12);
    root.append_reference(c15);

    root.into_cell().unwrap()
}

/*
                root0
        c1				c4
    c2		c3

*/
#[cfg(feature = "ci_run")]
fn build_tree2(val: u8) -> Cell {
    let mut root = BuilderData::new();
    let mut c1 = BuilderData::new();
    let mut c2 = BuilderData::new();
    let mut c3 = BuilderData::new();
    let mut c4 = BuilderData::new();

    root.append_u8(val).unwrap();
    c1.append_u8(val + 1).unwrap();
    c2.append_u8(val + 2).unwrap();
    c3.append_u8(val + 3).unwrap();
    c4.append_u8(val + 4).unwrap();

    c1.append_reference(c2);
    c1.append_reference(c3);
    root.append_reference(c1);
    root.append_reference(c4);

    root.into_cell().unwrap()
}

/*
                root0
        c1				c4
    c2		c3

*/
fn build_tree3(val: u32) -> Cell {
    let mut root = BuilderData::new();
    let mut c1 = BuilderData::new();
    let mut c2 = BuilderData::new();
    let mut c3 = BuilderData::new();
    let mut c4 = BuilderData::new();

    root.append_u32(val).unwrap();
    c1.append_u32(val + 1).unwrap();
    c2.append_u32(val + 2).unwrap();
    c3.append_u32(val + 3).unwrap();
    c4.append_u32(val + 4).unwrap();

    c1.append_reference(c2);
    c1.append_reference(c3);
    root.append_reference(c1);
    root.append_reference(c4);

    root.into_cell().unwrap()
}

#[test]
fn test_many_bocs_in_one_file() -> Result<()> {
    // std::env::set_var("RUST_BACKTRACE", "full");

    let mut data = Vec::new();
    let mut roots = vec![];

    for i in 0..10 {
        let root = build_tree3(i);
        BocWriter::with_root(&root)?.write(&mut data)?;
        roots.push(root);
    }

    let mut cursor = Cursor::new(&data);
    for root in roots {
        let roots_restored = BocReader::new().stream_read(&mut cursor)?.roots;
        assert_eq!(root, roots_restored[0]);
    }
    Ok(())
}

#[cfg(feature = "ci_run")]
#[test]
fn test_tree_of_cells_serialization_deserialization() -> Result<()> {
    // std::env::set_var("RUST_BACKTRACE", "full");

    println!("one root");
    for flags in 0..32 {
        let boc_flags = BocFlags::from_bits(flags).unwrap();
        if boc_flags.contains(BocFlags::CacheBits) && !boc_flags.contains(BocFlags::Index) {
            continue;
        }
        println!("BOC flags {:?}", boc_flags);

        let root = build_tree();

        let mut data = Vec::new();
        BocWriter::with_flags([root.clone()], boc_flags)?.write(&mut data)?;

        let roots_restored = BocReader::new().read(&data)?.roots;
        assert_eq!(root, roots_restored[0].clone());

        let roots_restored_2 = BocReader::new().stream_read(&mut Cursor::new(&data))?.roots;
        assert_eq!(root, roots_restored_2[0].clone());

        let root_only = read_boc_root(&data)?;
        assert_eq!(root.data(), root_only.storage());

        let roots_restored_3 =
            BocReader::new().read_to_storage(&data, &mut CellsHMStorage::new())?.roots;
        assert_eq!(root, roots_restored_3[0].clone());
    }

    println!("many roots");
    for flags in 21..22 {
        let boc_flags = BocFlags::from_bits(flags).unwrap();
        if boc_flags.contains(BocFlags::CacheBits) && !boc_flags.contains(BocFlags::Index) {
            continue;
        }
        println!("BOC flags {:?}", boc_flags);

        let root0 = build_tree();
        let root1 = build_tree2(111);
        let root2 = build_tree2(222);

        let mut data = Vec::new();
        BocWriter::with_flags([root0.clone(), root1.clone(), root2.clone()], boc_flags)?
            .write(&mut data)?;
        let roots_restored = BocReader::new().read(&data)?.roots;

        assert_eq!(root0, roots_restored[0].clone());
        assert_eq!(root1, roots_restored[1].clone());
        assert_eq!(root2, roots_restored[2].clone());

        assert_ne!(root0, roots_restored[2].clone());
        assert_ne!(root1, roots_restored[0].clone());
        assert_ne!(root2, roots_restored[1].clone());

        let roots_restored_2 = BocReader::new().stream_read(&mut Cursor::new(&data))?.roots;

        assert_eq!(root0, roots_restored_2[0].clone());
        assert_eq!(root1, roots_restored_2[1].clone());
        assert_eq!(root2, roots_restored_2[2].clone());

        let roots_restored_3 =
            BocReader::new().read_to_storage(&data, &mut CellsHMStorage::new())?.roots;

        assert_eq!(root0, roots_restored_3[0].clone());
        assert_eq!(root1, roots_restored_3[1].clone());
        assert_eq!(root2, roots_restored_3[2].clone());
    }

    println!("so many roots");
    for flags in 0..32 {
        let boc_flags = BocFlags::from_bits(flags).unwrap();
        if boc_flags.contains(BocFlags::CacheBits) && !boc_flags.contains(BocFlags::Index) {
            continue;
        }
        println!("BOC flags {:?}", boc_flags);

        let len = 1024u32;
        let mut roots = vec![];
        for i in 0..len {
            roots.push(build_tree3(i * 100));
        }

        let mut data = Vec::new();
        BocWriter::with_flags(roots.clone(), boc_flags)?.write(&mut data)?;

        let roots_restored = BocReader::new().read(&data)?.roots;
        for i in 0..len {
            assert_eq!(&roots[i as usize], &roots_restored[i as usize]);
        }

        let roots_restored_2 = BocReader::new().stream_read(&mut Cursor::new(&data))?.roots;
        for i in 0..len {
            assert_eq!(&roots[i as usize], &roots_restored_2[i as usize]);
        }

        let roots_restored_3 =
            BocReader::new().read_to_storage(&data, &mut CellsHMStorage::new())?.roots;
        for i in 0..len {
            assert_eq!(&roots[i as usize], &roots_restored_3[i as usize]);
        }
    }

    Ok(())
}

/*
   root0    root1
    c2       c1
    c1       c0
    c0
*/
#[test]
fn test_roots_share_same_tree() -> Result<()> {
    let cell0 = Cell::default();
    let cell1 = BuilderData::with_raw_and_refs(vec![], 0, vec![cell0])?.into_cell()?;
    let cell2 = BuilderData::with_raw_and_refs(vec![], 0, vec![cell1.clone()])?.into_cell()?;
    let roots = vec![cell2, cell1];
    let mut output = vec![];
    let boc = BocWriter::with_roots(roots.clone())?;
    boc.write(&mut output)?;
    let res = BocReader::new().stream_read(&mut Cursor::new(&output))?;
    assert_eq!(roots, res.roots);
    Ok(())
}

// Root occurrences are ordered and may refer to the same serialized cell.
#[test]
fn test_repeated_root_serialization() -> Result<()> {
    let node0 = Cell::default();
    let node1 = BuilderData::with_raw(vec![0xff], 8)?.into_cell()?;
    let roots = vec![node0.clone(), node1, node0];
    let mut output = vec![];
    let boc = BocWriter::with_roots(roots.clone())?;
    boc.write(&mut output)?;
    let res = BocReader::new().stream_read(&mut Cursor::new(&output))?;
    assert_eq!(roots, res.roots);
    Ok(())
}

#[test]
fn test_number_of_bytes_to_fit() {
    assert_eq!(BocWriter::number_of_bytes_to_fit(255), 1);
    assert_eq!(BocWriter::number_of_bytes_to_fit(256), 2);
    assert_eq!(BocWriter::number_of_bytes_to_fit(200), 1);
    assert_eq!(BocWriter::number_of_bytes_to_fit(400), 2);
    assert_eq!(BocWriter::number_of_bytes_to_fit(333), 2);
    assert_eq!(BocWriter::number_of_bytes_to_fit(2000), 2);
    assert_eq!(BocWriter::number_of_bytes_to_fit(16000), 2);
    assert_eq!(BocWriter::number_of_bytes_to_fit(160000), 3);
    assert_eq!(BocWriter::number_of_bytes_to_fit(1073741823), 4);
}

#[test]
fn test_crc_pure() {
    // Some part of crc module's test from real ton sorces
    assert_eq!(crc32_digest([0; 32]), 0x8a9136aa);
    assert_eq!(crc32_digest([0xff; 32]), 0x62a8ab43);
    let data = [
        0x01, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00,
        0x00, 0x18, 0x28, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00,
    ];
    assert_eq!(crc32_digest(data), 0xd9963a56);

    let mut digest = Crc32::new();
    digest.update(&data[..10]);
    digest.update(&data[10..]);
    assert_eq!(digest.finalize(), 0xd9963a56);
}

//#[ignore]
#[test]
fn test_crc_with_files() {
    let orig_bytes = read(Path::new(Path::new("src/tests/data/new-wallet-query.boc")))
        .expect("Error reading file");

    let crc1 = crc32_digest(&orig_bytes[..orig_bytes.len() - 4]);
    let crc2 = u32::from_le_bytes(
        orig_bytes[orig_bytes.len() - 4..].try_into().expect("incorrect length"),
    );

    println!("{:x}", crc1);
    println!("{:x}", crc2);

    assert_eq!(crc1, crc2);
}

#[test]
fn test_boc_write_crc() -> Result<()> {
    let mut bytes = Vec::new();
    BocWriter::with_params([Cell::default()], u16::MAX - 1, BocFlags::Crc32, &|| false)?
        .write(&mut bytes)?;

    let crc1 = crc32_digest(&bytes[..bytes.len() - 4]);
    let crc2 = u32::from_le_bytes(bytes[bytes.len() - 4..].try_into()?);
    assert_eq!(crc1, crc2);
    Ok(())
}

#[test]
fn test_real_ton_boc2() -> Result<()> {
    // Compatibility checking

    let input = "B5EE9C7241040301000000004600024789FF86EE2B1CE113242F7CAE3511009B84F9E460D38773688AF808406AA75537991A11900102002C20DDA4F260F8005F04ED44D0D31F30A4C8CB1FC9ED540008000000005A785C4E";
    let orig_bytes = hex::decode(input)?;
    let rr = read_boc(&orig_bytes)?;

    let mut boc_flags = BocFlags::None;
    if rr.header.index_included {
        boc_flags |= BocFlags::Index;
    }
    if rr.header.has_crc {
        boc_flags |= BocFlags::Crc32;
    }
    if rr.header.has_cache_bits {
        boc_flags |= BocFlags::CacheBits;
    }

    let boc = BocWriter::with_flags(rr.roots.clone(), boc_flags)?;
    let mut bytes = Vec::new();
    boc.write(&mut bytes)?;
    let rr =
        BocReader::new().stream_read(&mut Cursor::new(&bytes)).expect("Error deserialising BOC");

    let root_only = read_boc_root(&bytes)?;
    assert_eq!(root_only.storage(), rr.roots[0].data());

    Ok(())
}

#[test]
fn test_boc_compatibility() -> Result<()> {
    fn test(path: &str) -> Result<()> {
        let data = std::fs::read(path)?;
        let read_result = read_boc(&data)?;

        let mut data2 = Vec::new();
        let flags = read_result.flags | BocFlags::TopHash;
        BocWriter::with_flags(read_result.roots.clone(), flags)?.write(&mut data2)?;
        // BocReader::new().read_inmem(Arc::new(data2.clone()))?;
        // assert_eq!(data, data2);

        // Write without flags to clean "has hashes" flags in all cells
        let mut data = Vec::new();
        BocWriter::with_flags(read_result.roots.clone(), BocFlags::None)?.write(&mut data)?;
        let read_result = read_boc(&data)?;

        let mut data2 = Vec::new();
        let flags = read_result.flags | BocFlags::TopHash;
        BocWriter::with_flags(read_result.roots.clone(), flags)?.write(&mut data2)?;
        // BocReader::new().read_inmem(Arc::new(data2.clone()))?;
        // assert_eq!(data, data2);

        let mut tcs = TestCellsStorage::with_flags(flags);
        for root in read_result.roots.iter() {
            tcs.add_root(root.clone());
        }
        let mut data3 = Vec::new();
        BigBocWriter::with_params(
            read_result.roots.clone(),
            MAX_SAFE_DEPTH,
            flags,
            &|| false,
            Arc::new(tcs),
        )?
        .write(&mut data3)?;
        assert_eq!(data, data3);

        Ok(())
    }

    test("src/tests/data/6A3BD5B96ABEA186BFEE202B70D510C29F85E126A522B08C1DCAD39F92CF5C51.boc")?;
    test("src/tests/data/45C9A4A6BCE4F9359298ED922B3C60C7EC521AAE0A2FE416CA85D336142F9B00.boc")?;

    Ok(())
}

#[test]
fn test_all_boc_modes() -> Result<()> {
    fn test(path: &str) -> Result<()> {
        let data = std::fs::read(path)?;
        let read_result = read_boc(&data)?;
        for flag in 0..32 {
            let boc_flags = BocFlags::from_bits(flag).unwrap();
            if boc_flags.contains(BocFlags::CacheBits) && !boc_flags.contains(BocFlags::Index) {
                continue;
            }
            println!("BOC flags {:?}", boc_flags);
            let mut data2 = Vec::new();
            BocWriter::with_flags(read_result.roots.clone(), boc_flags)?.write(&mut data2)?;
            let read_result2 = BocReader::new().stream_read(&mut Cursor::new(&data2))?;
            assert_eq!(read_result.roots, read_result2.roots);
        }
        Ok(())
    }

    test("src/tests/data/6A3BD5B96ABEA186BFEE202B70D510C29F85E126A522B08C1DCAD39F92CF5C51.boc")?;
    test("src/tests/data/45C9A4A6BCE4F9359298ED922B3C60C7EC521AAE0A2FE416CA85D336142F9B00.boc")?;

    Ok(())
}

fn build_tree_with_depth(depth: u16) -> Cell {
    let mut c = None;
    for _ in 0..=depth {
        let mut b = BuilderData::new();
        if let Some(c) = c {
            b.checked_append_reference(c).unwrap();
        }
        c = Some(b.finalize(depth).unwrap())
    }
    c.unwrap()
}

/// One serialized cell: (d1, d2, stored hashes/depths, data, reference indices).
type RawCell = (u8, u8, Vec<u8>, Vec<u8>, Vec<u16>);

/// A single-root bag with 2-byte references and no index or checksum.
fn raw_bag(cells: &[RawCell]) -> Vec<u8> {
    let mut body = vec![];
    for (d1, d2, stored, data, refs) in cells {
        body.extend_from_slice(&[*d1, *d2]);
        body.extend_from_slice(stored);
        body.extend_from_slice(data);
        for r in refs {
            body.extend_from_slice(&r.to_be_bytes());
        }
    }
    let mut bag = vec![0xb5, 0xee, 0x9c, 0x72, 0x02, 0x04];
    bag.extend_from_slice(&u16::try_from(cells.len()).unwrap().to_be_bytes());
    bag.extend_from_slice(&[0, 1, 0, 0]);
    bag.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes());
    bag.extend_from_slice(&[0, 0]);
    bag.extend_from_slice(&body);
    bag
}

/// An ordinary chain of `depth + 1` empty cells; the root has depth `depth`.
fn chain_bag(depth: u16) -> Vec<u8> {
    let cells = (0..=depth)
        .map(|i| {
            if i == depth {
                (0, 0, vec![], vec![], vec![])
            } else {
                (1, 0, vec![], vec![], vec![i + 1])
            }
        })
        .collect::<Vec<_>>();
    raw_bag(&cells)
}

/// A Merkle proof over a level-1 pruned branch whose stored level-0 depth is
/// `stored`. The proof root itself has depth 1.
fn proof_over_pruned_bag(stored: u16) -> Vec<u8> {
    let hash = (0u8..32).collect::<Vec<_>>();
    let mut proof = vec![3];
    proof.extend_from_slice(&hash);
    proof.extend_from_slice(&stored.to_be_bytes());
    let mut pruned = vec![1, 1];
    pruned.extend_from_slice(&hash);
    pruned.extend_from_slice(&stored.to_be_bytes());
    raw_bag(&[(0x09, 70, vec![], proof, vec![1]), (0x28, 72, vec![], pruned, vec![])])
}

fn is_depth_limit(result: Result<Cell>) -> bool {
    match result {
        Ok(_) => false,
        Err(e) => {
            e.downcast_ref::<CellDepthLimitExceeded>().map(|l| l.limit) == Some(MAX_SAFE_DEPTH)
        }
    }
}

struct Unlimited;
impl crate::config_read_budget::ConfigReadBudget for Unlimited {
    fn step(&self) -> Result<()> {
        Ok(())
    }
    fn workspace(&self, _bytes: usize) -> Result<()> {
        Ok(())
    }
}

/// Every bag decoding entry point, each with the widest caller limit, so a
/// caller-supplied limit can never widen the consensus cell depth limit.
fn decode_every_way(bag: &[u8]) -> Vec<(&'static str, Result<Cell>)> {
    vec![
        ("read_single_root_boc", read_single_root_boc(bag)),
        ("read", BocReader::new().read(bag).and_then(|r| r.withdraw_single_root())),
        (
            "read widened",
            BocReader::new()
                .set_max_cell_depth(MAX_DEPTH)
                .read(bag)
                .and_then(|r| r.withdraw_single_root()),
        ),
        (
            "stream_read widened",
            BocReader::new()
                .set_max_cell_depth(u16::MAX)
                .stream_read(&mut Cursor::new(bag))
                .and_then(|r| r.withdraw_single_root()),
        ),
        (
            "read_bounded widened",
            BocReader::new()
                .set_max_cell_depth(MAX_DEPTH)
                .read_bounded(bag, &Unlimited)
                .and_then(|r| r.withdraw_single_root()),
        ),
        (
            "read_to_storage widened",
            BocReader::new()
                .set_max_cell_depth(MAX_DEPTH)
                .read_to_storage(bag, &mut CellsHMStorage::new())
                .and_then(|r| r.withdraw_single_root()),
        ),
    ]
}

fn on_big_stack(f: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new().stack_size(64 * 1024 * 1024).spawn(f).unwrap().join().unwrap();
}

// The native reference refuses any cell deeper than 1024 ("Depth is too big").
// The same bags are frozen with native verdicts in the codec fixture family
// `boc-depth-limit`.
#[test]
fn boc_chain_depth_limit_matches_native() {
    on_big_stack(|| {
        assert_eq!(MAX_SAFE_DEPTH, 1024);
        for depth in [1023, 1024] {
            let bag = chain_bag(depth);
            for (path, result) in decode_every_way(&bag) {
                let root = result.unwrap_or_else(|e| panic!("{path} depth {depth}: {e}"));
                assert_eq!(root.repr_depth(), depth, "{path}");
            }
        }
        for depth in [1025, 1026, 2048, 2049] {
            let bag = chain_bag(depth);
            for (path, result) in decode_every_way(&bag) {
                assert!(is_depth_limit(result), "{path} accepted depth {depth}");
            }
        }
    });
}

#[test]
fn boc_pruned_branch_stored_depth_limit_matches_native() {
    on_big_stack(|| {
        for stored in [1023, 1024] {
            for (path, result) in decode_every_way(&proof_over_pruned_bag(stored)) {
                let root = result.unwrap_or_else(|e| panic!("{path} stored {stored}: {e}"));
                assert_eq!(root.repr_depth(), 1, "{path}");
                // Storage-backed roots load children lazily through the store.
                if path != "read_to_storage widened" {
                    assert_eq!(root.reference(0).unwrap().depth(0), stored, "{path}");
                }
            }
        }
        for stored in [1025, 2048, MAX_DEPTH] {
            for (path, result) in decode_every_way(&proof_over_pruned_bag(stored)) {
                assert!(is_depth_limit(result), "{path} accepted stored depth {stored}");
            }
        }
    });
}

#[test]
fn boc_stored_hash_depth_limit_matches_native() {
    on_big_stack(|| {
        // A leaf whose stored depth claims 1025: the stored depth itself is
        // over the limit, before any hash verification.
        let mut stored = Cell::default().repr_hash().as_slice().to_vec();
        stored.extend_from_slice(&1025u16.to_be_bytes());
        let bag = raw_bag(&[(0x10, 0, stored, vec![], vec![])]);
        for (path, result) in decode_every_way(&bag) {
            assert!(is_depth_limit(result), "{path} accepted stored depth 1025");
        }
    });
}

#[test]
fn builder_finalize_cannot_widen_cell_depth_limit() {
    on_big_stack(|| {
        let top = build_tree_with_depth(1024);
        assert_eq!(top.repr_depth(), 1024);
        let mut b = BuilderData::new();
        b.checked_append_reference(top.clone()).unwrap();
        assert!(is_depth_limit(b.clone().finalize(MAX_DEPTH)));
        assert!(is_depth_limit(b.into_cell()));
        // The writer still serializes the deepest legal cell for the native reader.
        let bag = write_boc(&top).unwrap();
        assert_eq!(read_single_root_boc(bag).unwrap(), top);
    });
}

pub struct TestCellsStorage {
    cells: HashMap<UInt256, Cell>,
    flags: BocFlags,
}

impl TestCellsStorage {
    pub fn new() -> Self {
        Self { cells: HashMap::new(), flags: BocFlags::None }
    }

    pub fn with_flags(flags: BocFlags) -> Self {
        let mut storage = Self::new();
        storage.flags = flags;
        storage
    }

    pub fn with_root(root_cell: Cell) -> Self {
        let mut storage = Self::new();
        storage.add_root(root_cell);
        storage
    }

    fn add_root(&mut self, root_cell: Cell) {
        self.add_cell(root_cell.clone());
        for i in 0..root_cell.references_count() {
            let ref_cell = root_cell.reference(i).unwrap();
            self.add_root(ref_cell);
        }
    }

    pub fn add_cell(&mut self, cell: Cell) {
        self.cells.entry(cell.repr_hash().clone()).or_insert(cell);
    }
}

impl CellsStorage for TestCellsStorage {
    fn load_cell(&self, hash: &UInt256) -> Result<Cell> {
        self.cells.get(hash).cloned().ok_or_else(|| error!("Can't find cell with hash {:x}", hash))
    }
    fn load_cell_data(
        &self,
        hash: &UInt256,
        write_hashes: bool,
        dest: &mut dyn Write,
    ) -> Result<()> {
        let cell = self.load_cell(hash)?;
        let cell_raw_data = cell.raw_data()?;
        let has_hashes = cell::store_hashes(cell_raw_data);
        match (write_hashes, has_hashes) {
            (true, true) | (false, false) => {
                // write as is
                dest.write_all(cell_raw_data)?;
            }
            (true, false) => {
                // repack with hashes
                let d1 = cell::calc_d1(
                    cell::level_mask(cell_raw_data),
                    true,
                    cell::cell_type(cell_raw_data),
                    cell::refs_count(cell_raw_data),
                );
                dest.write_all(&[d1])?;
                dest.write_all(&cell_raw_data[1..2])?; // D2
                for hash in cell.hashes() {
                    dest.write_all(hash.as_slice())?;
                }
                for depth in cell.depths() {
                    dest.write_all(&depth.to_be_bytes())?;
                }
                dest.write_all(&cell_raw_data[2..])?; // data
            }
            (false, true) => {
                // repack without hashes
                let d1 = cell::calc_d1(
                    cell::level_mask(cell_raw_data),
                    false,
                    cell::cell_type(cell_raw_data),
                    cell::refs_count(cell_raw_data),
                );
                dest.write_all(&[d1])?;
                dest.write_all(&cell_raw_data[1..2])?; // D2
                let hashes_len = (SHA256_SIZE + DEPTH_SIZE) * cell::hashes_count(cell_raw_data);
                dest.write_all(&cell_raw_data[2 + hashes_len..])?; // data
            }
        }
        Ok(())
    }
}

#[test]
fn test_boc_writer_stack() -> Result<()> {
    let mut cells_count = 0;
    let now = std::time::Instant::now();
    let root = build_tree_with_params(0, 10, &mut cells_count)?;
    let serialized_root = root.clone();
    let storage = TestCellsStorage::with_root(root.clone());
    let build_time = now.elapsed().as_millis();

    let now = std::time::Instant::now();
    let mut data = Vec::new();
    // A private temp dir: the writer must not depend on a workspace `target`
    // directory that only exists after some other suite created it.
    let temp_dir = tempfile::tempdir()?;
    BocWriterStack::write(&mut data, temp_dir.path(), root, MAX_DEPTH, storage, &|| false)?;
    assert_eq!(std::fs::read_dir(temp_dir.path())?.count(), 0, "temp boc file was not removed");
    let serialize_time = now.elapsed().as_millis();

    println!("total cells {}", cells_count);
    println!("boc size {}", data.len());
    println!("build time {}ms  {}ms per cell", build_time, build_time as f64 / cells_count as f64);
    println!(
        "serialize time {}ms  {}ms per cell",
        serialize_time,
        serialize_time as f64 / cells_count as f64
    );

    let now = std::time::Instant::now();
    let deserialized_root =
        BocReader::new().stream_read(&mut Cursor::new(data))?.withdraw_single_root()?;
    let deserialize_time = now.elapsed().as_millis();
    println!(
        "deserialize time {}ms  {}ms per cell",
        deserialize_time,
        deserialize_time as f64 / cells_count as f64
    );

    assert_eq!(serialized_root, deserialized_root);

    Ok(())
}

#[test]
fn test_full_tree() -> Result<()> {
    let mut cells_count = 0;
    let now = std::time::Instant::now();
    let c = build_tree_with_params(0, 10, &mut cells_count)?;
    let build_time = now.elapsed().as_millis();

    let now = std::time::Instant::now();
    let b = write_boc(&c)?;
    let serialize_time = now.elapsed().as_millis();

    println!("total cells {}", cells_count);
    println!("boc size {}", b.len());
    println!("build time {}ms  {}ms per cell", build_time, build_time as f64 / cells_count as f64);
    println!(
        "serialize time {}ms  {}ms per cell",
        serialize_time,
        serialize_time as f64 / cells_count as f64
    );

    let now = std::time::Instant::now();
    let c2 = BocReader::new().stream_read(&mut Cursor::new(b))?.withdraw_single_root()?;
    let deserialize_time = now.elapsed().as_millis();
    println!(
        "deserialize time {}ms  {}ms per cell",
        deserialize_time,
        deserialize_time as f64 / cells_count as f64
    );

    assert_eq!(c, c2);

    Ok(())
}

fn c(bitstring: &str, children: impl AsRef<[Cell]>) -> Result<Cell> {
    let mut b = SliceData::from_string(bitstring)?.as_builder()?;
    for child in children.as_ref() {
        b.checked_append_reference(child.clone())?;
    }
    b.into_cell()
}

macro_rules! C {
    ($s:expr) => {
        c($s, &[])?
    };
    ($s:expr, $($x:expr),+ $(,)?) => {
        c($s, vec!($($x),+))?
    };
}

#[test]
fn test_boc_write_iterative() -> Result<()> {
    let root =
        C!("9023afe200000000000000000000000000000000000000000000000000000000000000000000000000000000002_",
            C!("00000000000000001_"),
            C!("dd45d21dba003_",
                C!("a0000020406080a0c0e10121416181a1c1e20222426282a2c2e30323436383a3c3f75174876e800800000000000000000000000000000000000000000000000000000000000000000000000000000004_",
                    C!("cec_",
                        C!("2_",
                            C!("50b24_"),
                            C!("2_",
                                C!("0391_"),
                                C!("040259_")
                            )
                        ),
                        C!("2_",
                            C!("2_",
                                C!("040321_"),
                                C!("0403e9_")
                            ),
                            C!("2_",
                                C!("0404b1_"),
                                C!("07312dc9_")
                            )
                        )
                    ),
                    C!("dc4c190b8000008101820283038404850586068707880889098a0a8b0b8c0c8d0d8e0e8f0f916407be01d6f34562de0000000000000000a2e90edd001ef7c_",
                        C!("cec_",
                            C!("2_",
                                C!("50b24_"),
                                C!("2_",
                                    C!("0391_"),
                                    C!("040259_")
                                )
                            ),
                            C!("2_",
                                C!("2_",
                                    C!("040321_"),
                                    C!("0403e9_")
                                ),
                                C!("2_",
                                    C!("0404b1_"),
                                    C!("07312dc9_")
                                )
                            )
                        ),
                        C!("3ffffffffffffff4_",
                            C!("3ffffffffffffff4_",
                                C!("3f3ffffffffffff4_",
                                    C!("0ffffffffffffff4_",
                                        C!("3fff3ffffffffff4_")
                                    )
                                )
                            )
                        ),
                        C!("3fff1ffffffffff4_"),
                        C!("a00f4172af42bd2799479d2d99695d9e4eb46e3144c7915d9455629fcdc3cc42e59",
                            C!("3ffffffffffffff4_")
                        )
                    )
                ),
                C!("cec_",
                    C!("2_",
                        C!("50b24_"),
                        C!("2_",
                            C!("0391_"),
                            C!("040259_")
                        )
                    ),
                    C!("2_",
                        C!("2_",
                            C!("040321_"),
                            C!("0403e9_")
                        ),
                        C!("2_",
                            C!("0404b1_"),
                            C!("07312dc9_")
                        )
                    )
                )
            ),
            C!("00000000000000000000000000000000000")
        );

    let data = write_boc(&root).unwrap();
    assert_eq!(read_single_root_boc(&data).unwrap(), root);

    let expected = hex::decode("b5ee9c7201021b010001a700035b9023afe20000000000000000000000000000000000000000000000000000000000000000000000000000000000200102030011000000000000000010020ddd45d21dba003004060023000000000000000000000000000000000008029fa0000020406080a0c0e10121416181a1c1e20222426282a2c2e30323436383a3c3f75174876e8008000000000000000000000000000000000000000000000000000000000000000000000000000000040605047ddc4c190b8000008101820283038404850586068707880889098a0a8b0b8c0c8d0d8e0e8f0f916407be01d6f34562de0000000000000000a2e90edd001ef7c0060708090203cec00f10010f3ffffffffffffff40a000f3fff1ffffffffff40143a00f4172af42bd2799479d2d99695d9e4eb46e3144c7915d9455629fcdc3cc42e5980e010f3ffffffffffffff40b010f3f3ffffffffffff40c010f0ffffffffffffff40d000f3fff3ffffffffff4000f3ffffffffffffff402012011120201201516000550b24002012013140003039100050402590201201718020120191a000504032100050403e900050404b1000707312dc9").unwrap();
    assert_eq!(expected, data);

    Ok(())
}

fn test_bad_boc(boc: Vec<u8>, read_root: bool) {
    match BocReader::new().stream_read(&mut std::io::Cursor::new(&boc)) {
        Ok(_) => panic!("BocReader::new().stream_read must panic"),
        Err(e) => println!("{:?}", e),
    }
    if read_root {
        match BocReader::new().read_root(&boc) {
            Ok(_) => panic!("BocReader::new().read_root must panic"),
            Err(e) => println!("{:?}", e),
        }
    }
    match BocReader::new().read(boc.as_slice()) {
        Ok(_) => panic!("BocReader::new().read must panic"),
        Err(e) => println!("{:?}", e),
    }
    match BocReader::new().read_to_storage(boc.as_slice(), &mut CellsHMStorage::new()) {
        Ok(_) => panic!("BocReader::new().read_to_storage must panic"),
        Err(e) => println!("{:?}", e),
    }
}

#[test]
fn test_bad_boc_1() {
    let mut bb = Vec::new();
    bb.extend_from_slice(&0xb5ee9c72_u32.to_be_bytes()); // magic
    bb.push(0b0000_0100); // flags
    bb.push(1); // offset size
    bb.extend_from_slice(&u32::MAX.to_be_bytes()); // cells
    bb.extend_from_slice(&u32::MAX.to_be_bytes()); // roots
    bb.extend_from_slice(&0u32.to_be_bytes()); // absent count
    bb.push(0); // tot_cells_size

    test_bad_boc(bb, true);
}

#[test]
fn test_bad_boc_2() {
    let bb = base64_decode("aP9l8wIGAAAAAAAAAABo8w==").unwrap();
    test_bad_boc(bb, true);
}

#[test]
fn test_bad_boc_3() {
    let mut bb = Vec::new();
    bb.extend_from_slice(&0xb5ee9c72_u32.to_be_bytes()); // magic
    bb.push(0b0000_0100); // flags
    bb.push(1); // offset size
    bb.extend_from_slice(&0_u32.to_be_bytes()); // cells
    bb.extend_from_slice(&0_u32.to_be_bytes()); // roots
    bb.extend_from_slice(&0_u32.to_be_bytes()); // absent count
    bb.push(0); // tot_cells_size

    test_bad_boc(bb, true);
}

#[test]
fn test_bad_boc_4() {
    let bb = base64_decode(
        "te6ccjEHBwIAEO6ccjAHBw0AAAAAJgAAAAEvAAAAAAEv8PDw8Cpk/wsAAAAAAAAAAAAAAAAAAv+s/8M=",
    )
    .unwrap();
    test_bad_boc(bb, true);
}

#[test]
fn test_bad_boc_5() {
    let bb = vec![
        0xb5u8, 0xee, 0x9c, 0x72, // magic
        1,    // flags ref size
        1,    // offset size
        1,    // cells count
        0,    // roots count
        0,    // absent count
        2,    // total cell size
        8,    // d1 <-- exotic cell
        0,    // d2 <-- empty data
    ];
    test_bad_boc(bb, true);
}

#[test]
fn test_bad_boc_6() {
    let bb =
        base64_decode("te6ccgEBBAEBIQEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap();
    test_bad_boc(bb, true);
}

#[test]
fn test_bad_boc_7() {
    let bb = base64_decode("te6ccgEBAwEABgAAAAAAAAAAAAAAAAAAAAAA").unwrap();
    test_bad_boc(bb, true);
}

#[test]
fn test_bad_boc_8() {
    // 6GB allocation
    let bb = base64_decode("te6ccnQG+1d+m1sBAAEBAVsAAAaIm/YAGG4Anp6enhhuAJ6enp4A/yWGmwEBAQAABoib9gAYbgCenp76AKoBMAQlKv8=").unwrap();
    test_bad_boc(bb, true);
}

#[test]
fn test_bad_boc_9() {
    let bb = hex::decode("b5ee9c72010101000002080065").unwrap();
    test_bad_boc(bb, true);
}

#[test]
fn test_bad_boc_10() {
    let bb = base64_decode(
        "aP9l8wEBAgEAKQP/QQABSEgBAgAo//8A/wAo//8AAAAAAwAAAAMXeuR65P//////AP////8AAAADAAAAA+Q=",
    )
    .unwrap();
    test_bad_boc(bb, true);
}

#[test]
fn test_bad_boc_11() {
    // std::env::set_var("RUST_BACKTRACE", "full");

    let bb = base64_decode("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").unwrap();
    test_bad_boc(bb, false);
}

#[test]
fn test_chunked_vec() {
    use super::ChunkedVec;

    let mut chunked_vec = ChunkedVec::<u32, 3>::new();
    assert_eq!(chunked_vec.len(), 0);
    chunked_vec.push(1);
    assert_eq!(chunked_vec.len(), 1);
    chunked_vec.push(2);
    assert_eq!(chunked_vec.len(), 2);
    chunked_vec.push(3);
    assert_eq!(chunked_vec.len(), 3);
    chunked_vec.push(4);
    assert_eq!(chunked_vec.len(), 4);
    assert_eq!(chunked_vec.get(0), Some(&1));
    assert_eq!(chunked_vec[0], 1);
    assert_eq!(chunked_vec.get(1), Some(&2));
    assert_eq!(chunked_vec[1], 2);
    assert_eq!(chunked_vec.get(2), Some(&3));
    assert_eq!(chunked_vec[2], 3);
    assert_eq!(chunked_vec.get(3), Some(&4));
    assert_eq!(chunked_vec[3], 4);
    assert_eq!(chunked_vec.get(4), None);
    assert_eq!(chunked_vec.get(9), None);
}

#[ignore]
#[test]
fn test_bench_boc_write() -> Result<()> {
    let filename = "EE80F14E960B421D59A8DE8B3399699A2B20AA5EDA127C7B376DE2A16685D47D.boc";
    let data = std::fs::read(filename)?;
    let mut hash = [0; 32];

    let t = Instant::now();
    for _ in 0..1000 {
        // hash = crate::sha256_digest(&data);
        // let hash = sha256::digest(&data);
        hash = openssl::sha::sha256(&data);
    }
    let elapsed = t.elapsed();
    println!("HASH {:#?}", elapsed);
    println!("{}", hex::encode(&hash));

    let mut write_time = Duration::from_secs(0);
    let mut read_time = Duration::from_secs(0);
    let mut read_time_2 = Duration::from_secs(0);
    let mut total_bytes = 0;
    let mut header = Default::default();
    let n = 100;
    for _ in 0..n {
        let t = Instant::now();
        let read_result = BocReader::new().stream_read(&mut Cursor::new(&data))?;
        read_time += t.elapsed();
        header = read_result.header.clone();
        let root = read_result.withdraw_single_root()?;

        let t = Instant::now();
        let read_result = BocReader::new().read(&data)?;
        read_time_2 += t.elapsed();
        assert_eq!(root, read_result.withdraw_single_root()?);

        let t = Instant::now();
        let out_data = BocWriter::with_params([root], MAX_SAFE_DEPTH, BocFlags::all(), &|| false)?
            .write_to_vec()?;
        // drop(root);
        let elapsed = t.elapsed();
        // println!(
        //     "BOC write time: {:#?}, {} bytes/sec",
        //     elapsed,
        //     out_data.len() as f64 / elapsed.as_secs_f64()
        // );
        write_time += elapsed;
        total_bytes += out_data.len();
    }
    let avg_time = write_time / n;
    let avg_speed = total_bytes as f64 / write_time.as_secs_f64();
    println!("Average BOC write time: {:#?}, {} bytes/sec", avg_time, avg_speed);
    println!("Average BOC read time: {:#?}", read_time / n);
    println!("Average BOC read inmem time: {:#?}", read_time_2 / n);

    println!("{:?}", header);

    Ok(())
}

fn check_repeated_root_readers(data: &[u8], roots: &[Cell]) -> Result<()> {
    assert_eq!(BocReader::new().read(data)?.roots, roots);
    assert_eq!(BocReader::new().stream_read(&mut Cursor::new(data))?.roots, roots);
    assert_eq!(BocReader::new().read_to_storage(data, &mut CellsHMStorage::new())?.roots, roots);
    if roots.len() > 1 {
        assert!(BocReader::new().read_root(data).is_err());
        assert!(read_single_root_boc(data).is_err());
    }
    Ok(())
}

#[test]
fn repeated_roots_reference_reader_vectors() -> Result<()> {
    for line in include_str!("data/boc-repeated-roots.tsv").lines() {
        let fields = line.split('\t').collect::<Vec<_>>();
        let count: usize = fields[0].parse()?;
        let data = hex::decode(fields[4])?;
        if fields[2] == "ok" {
            let roots = vec![Cell::default(); count];
            check_repeated_root_readers(&data, &roots)?;
            let flags = BocFlags::from_bits(fields[1].parse()?).unwrap();
            assert_eq!(BocWriter::with_flags(roots, flags)?.write_to_vec()?, data);
        } else {
            // Bytes of an earlier reference writer, which cut root_count at 256 to one byte.
            assert!(BocReader::new().read(&data).is_err());
            assert!(BocReader::new().stream_read(&mut Cursor::new(&data)).is_err());
            assert!(BocReader::new().read_to_storage(&data, &mut CellsHMStorage::new()).is_err());
        }
    }
    Ok(())
}

#[test]
fn repeated_roots_writer_and_width_boundaries() -> Result<()> {
    let leaf = BuilderData::with_raw(vec![0x97], 8)?.into_cell()?;
    let parent = BuilderData::with_raw_and_refs(vec![0xab], 8, vec![leaf.clone()])?.into_cell()?;
    let mut exported = String::new();
    for count in [1, 2, 3, 255, 256, 257, 1024, 1025, 16384] {
        for shape in 0..3 {
            let roots = (0..count)
                .map(|i| match shape {
                    0 => Cell::default(),
                    1 => parent.clone(),
                    _ => {
                        if i % 2 == 0 {
                            parent.clone()
                        } else {
                            leaf.clone()
                        }
                    }
                })
                .collect::<Vec<_>>();
            for mode in [0, 1, 2, 3, 17, 19] {
                let flags = BocFlags::from_bits(mode).unwrap();
                let writer = BocWriter::with_flags(roots.clone(), flags)?;
                let size = writer.calc_boc_size();
                let data = writer.write_to_vec()?;
                assert_eq!(data.len(), size);
                check_repeated_root_readers(&data, &roots)?;
                let chunked = ChunkedBocWriter::with_flags(roots.clone(), flags)?.write_to_vec()?;
                assert_eq!(chunked, data);
                let mut storage = TestCellsStorage::new();
                for r in &roots {
                    storage.add_root(r.clone());
                }
                let big = BigBocWriter::with_params(
                    roots.clone(),
                    MAX_SAFE_DEPTH,
                    flags,
                    &|| false,
                    Arc::new(storage),
                )?
                .write_to_vec()?;
                assert_eq!(big, data);
                let hashes = roots
                    .iter()
                    .map(|c| format!("{:x}", c.repr_hash()))
                    .collect::<Vec<_>>()
                    .join(",");
                exported.push_str(&format!(
                    "{count}-{shape}-{mode}\t{}\t{hashes}\n",
                    hex::encode(&data)
                ));
            }
        }
    }
    if let Ok(path) = std::env::var("RTOS_BOC_ROOTS_EXPORT") {
        std::fs::write(path, exported)?;
    }
    Ok(())
}

#[test]
fn repeated_roots_reject_malformed_headers_and_payloads() -> Result<()> {
    let valid = BocWriter::with_roots(vec![Cell::default(); 2])?.write_to_vec()?;
    let mut invalid = vec![
        // Repeating index zero cannot account for a second unreferenced cell.
        hex::decode("b5ee9c72010102020004000000000000")?,
    ];
    // Offset 8 is the absent count: up to the cell count it is accepted, as
    // natively, so only a count above it is malformed.
    for (offset, value) in [(7, 0), (8, 2), (9, 0), (10, 1), (11, 1)] {
        let mut bytes = valid.clone();
        bytes[offset] = value;
        invalid.push(bytes);
    }
    for len in 0..valid.len() {
        invalid.push(valid[..len].to_vec());
    }
    let mut crc =
        BocWriter::with_flags(vec![Cell::default(); 2], BocFlags::Crc32)?.write_to_vec()?;
    *crc.last_mut().unwrap() ^= 1;
    invalid.push(crc);
    invalid.push(BocWriter::with_roots(vec![Cell::default(); 16385])?.write_to_vec()?);
    for bytes in invalid {
        assert!(BocReader::new().read(&bytes).is_err(), "memory: {}", hex::encode(&bytes));
        assert!(
            BocReader::new().stream_read(&mut Cursor::new(&bytes)).is_err(),
            "stream: {}",
            hex::encode(&bytes)
        );
        assert!(
            BocReader::new().read_to_storage(&bytes, &mut CellsHMStorage::new()).is_err(),
            "storage: {}",
            hex::encode(&bytes)
        );
    }
    Ok(())
}

#[test]
fn file_storage_reader_matches_real_bocs_with_bounded_reads() -> Result<()> {
    struct TrackedFile {
        file: File,
        reads: usize,
        largest_read: usize,
    }
    impl Read for TrackedFile {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            self.reads += 1;
            self.largest_read = self.largest_read.max(buffer.len());
            self.file.read(buffer)
        }
    }
    impl Seek for TrackedFile {
        fn seek(&mut self, position: SeekFrom) -> std::io::Result<u64> {
            self.file.seek(position)
        }
    }

    for name in ["medium.boc", "shard_state.boc", "tos-wc11-native-proof.boc"] {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/tests/data").join(name);
        let mut file = TrackedFile { file: File::open(&path)?, reads: 0, largest_read: 0 };
        let bytes = read(&path)?;
        let expected = BocReader::new().read(&bytes)?;
        let mut storage = CellsHMStorage::new();
        let actual = BocReader::new().read_to_storage_from_reader(&mut file, &mut storage)?;
        assert_eq!(actual.roots, expected.roots, "{name}");
        assert_eq!(actual.header.roots_indexes, expected.header.roots_indexes);
        assert_eq!(actual.header.cells_count, expected.header.cells_count);
        assert_eq!(storage.file_cells, Some(actual.header.cells_count));
        assert_eq!(file.stream_position()?, bytes.len() as u64);
        assert!(file.largest_read <= FILE_BOC_READ_WINDOW, "{name}: peak read size");
        assert!(file.reads < actual.header.cells_count, "{name}: {} reads", file.reads);
        assert_eq!(storage.cells.len(), actual.header.cells_count);
    }
    Ok(())
}

#[test]
fn file_storage_reader_rejects_bad_structure_and_crc_before_writing() -> Result<()> {
    fn reject(bytes: Vec<u8>, message: &str) {
        let mut storage = CellsHMStorage::new();
        let error = BocReader::new()
            .read_to_storage_from_reader(&mut Cursor::new(bytes), &mut storage)
            .err()
            .expect("malformed BOC must fail");
        assert!(error.to_string().contains(message), "{error:#}");
        assert_eq!(storage.file_cells, None, "malformed BOC prepared the storage index");
        assert!(storage.cells.is_empty(), "malformed BOC wrote cells");
    }

    let indexed = include_bytes!("data/shard_state.boc");
    let mut bad_crc = indexed.to_vec();
    let last = bad_crc.len() - 1;
    bad_crc[last] ^= 1;
    reject(bad_crc, "crc not the same");
    reject(indexed[..indexed.len() - 1].to_vec(), "Actual boc length");
    let mut trailing = indexed.to_vec();
    trailing.push(0);
    reject(trailing, "Actual boc length");

    let mut bad_index = indexed.to_vec();
    let mut header = Cursor::new(indexed);
    let (parsed, _) = BocReader::new().read_header(&mut header)?;
    assert!(parsed.index_included && parsed.has_crc);
    let index = header.position() as usize;
    bad_index[index..index + parsed.offset_size].fill(0);
    let crc_at = bad_index.len() - 4;
    let crc = crc32_digest(&bad_index[..crc_at]);
    bad_index[crc_at..].copy_from_slice(&crc.to_le_bytes());
    reject(bad_index, "Invalid indexed BOC cell end");

    // A monotonic index can still delimit the wrong bytes for a cell.
    let mut wrong_span = indexed.to_vec();
    let first = read_be_uint_at(&wrong_span, index, parsed.offset_size);
    let step = if parsed.has_cache_bits { 2 } else { 1 };
    let premature = (first - step).to_be_bytes();
    wrong_span[index..index + parsed.offset_size]
        .copy_from_slice(&premature[8 - parsed.offset_size..]);
    let crc = crc32_digest(&wrong_span[..crc_at]);
    wrong_span[crc_at..].copy_from_slice(&crc.to_le_bytes());
    reject(wrong_span, "length does not match its span");

    let unindexed = include_bytes!("data/config.boc");
    let mut bad_child = unindexed.to_vec();
    let mut header = Cursor::new(unindexed);
    let (parsed, _) = BocReader::new().read_header(&mut header)?;
    let offset = header.position() as usize;
    assert!(!parsed.index_included && cell::refs_count(&unindexed[offset..]) > 0);
    let child = offset + cell::full_len(&unindexed[offset..]);
    bad_child[child..child + parsed.ref_size].fill(0);
    reject(bad_child, "Reference 0 out of range");
    Ok(())
}

/// A root cell plus one well-formed leaf that no cell references.
fn boc_with_disconnected_leaf() -> Vec<u8> {
    let mut bytes = BOC_GENERIC_TAG.to_be_bytes().to_vec();
    // ref size 1, offset size 1, two cells, one root, no absent cells,
    // five bytes of cells, root at index 0.
    bytes.extend_from_slice(&[1, 1, 2, 1, 0, 5, 0]);
    bytes.extend_from_slice(&[0, 0]);
    bytes.extend_from_slice(&[0, 2, 0xab]);
    bytes
}

/// A generic BOC header claiming `u32::MAX` cells and one root, followed by
/// `data` as the whole cell section.
fn boc_claiming_max_cells(offset_size: u8, tot_cells_size: u64, data: &[u8]) -> Vec<u8> {
    let mut bytes = BOC_GENERIC_TAG.to_be_bytes().to_vec();
    // no index, no CRC, no cache bits, four-byte references
    bytes.extend_from_slice(&[4, offset_size]);
    bytes.extend_from_slice(&u32::MAX.to_be_bytes());
    bytes.extend_from_slice(&1u32.to_be_bytes());
    bytes.extend_from_slice(&0u32.to_be_bytes());
    bytes.extend_from_slice(&tot_cells_size.to_be_bytes()[8 - offset_size as usize..]);
    bytes.extend_from_slice(&0u32.to_be_bytes());
    bytes.extend_from_slice(data);
    bytes
}

/// Small inputs that declare a huge cell count must be refused before any
/// per-cell table is reserved. Run with a bounded address space to see a
/// reservation that the data could never fill.
#[test]
fn readers_refuse_huge_cell_counts_before_reserving_tables() -> Result<()> {
    let cases = [
        // The declared data size is too small for the declared cells.
        boc_claiming_max_cells(1, 2, &[0, 0]),
        // A declared data size large enough for them, but absent.
        boc_claiming_max_cells(8, 1 << 40, &[0, 0]),
        // The declared data size matches the bytes that follow it.
        boc_claiming_max_cells(8, 2, &[0, 0]),
        // The deprecated indexed form, whose index alone would be 16 GiB.
        {
            let mut bytes = BOC_INDEXED_TAG.to_be_bytes().to_vec();
            bytes.extend_from_slice(&[4, 8]);
            bytes.extend_from_slice(&u32::MAX.to_be_bytes());
            bytes.extend_from_slice(&1u32.to_be_bytes());
            bytes.extend_from_slice(&0u32.to_be_bytes());
            bytes.extend_from_slice(&(1u64 << 40).to_be_bytes());
            bytes.extend_from_slice(&[0, 0]);
            bytes
        },
    ];
    for bytes in cases {
        assert!(bytes.len() < 64);
        assert!(BocReader::new().read(&bytes).is_err());
        let mut storage = CellsHMStorage::new();
        assert!(BocReader::new()
            .read_to_storage_from_reader(&mut Cursor::new(&bytes), &mut storage)
            .is_err());
        assert!(storage.cells.is_empty());
        assert!(BocReader::new().stream_read(&mut Cursor::new(&bytes)).is_err());
    }
    Ok(())
}

#[test]
fn file_storage_reader_rejects_cells_unreachable_from_the_roots() -> Result<()> {
    let bytes = boc_with_disconnected_leaf();
    // The in-memory reader drops the extra cell, so the root still matches.
    let root = BocReader::new().read(&bytes)?.withdraw_single_root()?;
    assert_eq!(root, Cell::default());

    let mut storage = CellsHMStorage::new();
    let error = BocReader::new()
        .read_to_storage_from_reader(&mut Cursor::new(&bytes), &mut storage)
        .err()
        .expect("a disconnected cell must not reach the storage");
    assert!(error.to_string().contains("not reachable from a root"), "{error:#}");
    assert_eq!(storage.file_cells, None, "the storage index was prepared");
    assert!(storage.cells.is_empty(), "a cell was stored");

    // A cell referenced only by another disconnected cell is refused too.
    let mut chained = BOC_GENERIC_TAG.to_be_bytes().to_vec();
    chained.extend_from_slice(&[1, 1, 3, 1, 0, 8, 0]);
    chained.extend_from_slice(&[0, 0]);
    chained.extend_from_slice(&[1, 0, 2]);
    chained.extend_from_slice(&[0, 2, 0xab]);
    let mut storage = CellsHMStorage::new();
    let error = BocReader::new()
        .read_to_storage_from_reader(&mut Cursor::new(&chained), &mut storage)
        .err()
        .expect("a disconnected subtree must not reach the storage");
    assert!(error.to_string().contains("cell 1 is not reachable"), "{error:#}");
    assert!(storage.cells.is_empty());
    Ok(())
}

#[test]
fn file_storage_reader_honors_callbacks_and_validates_cached_hashes() -> Result<()> {
    use std::cell::Cell as Counter;

    let fixture = include_bytes!("data/shard_state.boc");
    let count = Counter::new(0);
    let callback = |_: &Cell| {
        count.set(count.get() + 1);
        count.get() < 3
    };
    let mut src = Cursor::new(fixture);
    let mut storage = CellsHMStorage::new();
    let result = BocReader::new()
        .set_load_cell_callback(&callback)
        .read_to_storage_from_reader(&mut src, &mut storage)?;
    assert!(result.interrupted && result.roots.is_empty());
    assert_eq!(storage.cells.len(), 3);
    assert_eq!(src.position(), fixture.len() as u64);

    let polls = Counter::new(0);
    let abort = || {
        polls.set(polls.get() + 1);
        polls.get() == 3
    };
    let mut storage = CellsHMStorage::new();
    let error = BocReader::new()
        .set_abort(&abort)
        .read_to_storage_from_reader(&mut Cursor::new(fixture), &mut storage)
        .err()
        .expect("validation cancellation");
    assert!(error.to_string().contains("aborted"));
    assert!(storage.cells.is_empty());

    let stored = Counter::new(false);
    let mark_stored = |_: &Cell| {
        stored.set(true);
        true
    };
    let after_store = || stored.get();
    let error = BocReader::new()
        .set_load_cell_callback(&mark_stored)
        .set_abort(&after_store)
        .read_to_storage_from_reader(&mut Cursor::new(fixture), &mut storage)
        .err()
        .expect("reconstruction cancellation");
    assert!(error.to_string().contains("aborted"));
    assert_eq!(storage.cells.len(), 1);

    // A single ordinary root carrying a serialized hash and depth. The
    // production writer omits top hashes, so encode the legal read form here.
    let expected = Cell::default();
    let mut bytes = BOC_GENERIC_TAG.to_be_bytes().to_vec();
    bytes.extend_from_slice(&[1, 1, 1, 1, 0, 36, 0]);
    bytes.extend_from_slice(&[
        cell::calc_d1(level_mask(&[0, 0]), true, cell::cell_type(&[0, 0]), 0),
        0,
    ]);
    let hash_offset = bytes.len();
    bytes.extend_from_slice(expected.repr_hash().as_slice());
    bytes.extend_from_slice(&expected.repr_depth().to_be_bytes());
    let actual = BocReader::new()
        .read_to_storage_from_reader(&mut Cursor::new(&bytes), &mut CellsHMStorage::new())?
        .withdraw_single_root()?;
    assert_eq!(actual, expected);

    let mut storage = CellsHMStorage::new();
    bytes[hash_offset] ^= 1;
    let error = BocReader::new()
        .read_to_storage_from_reader(&mut Cursor::new(bytes), &mut storage)
        .err()
        .expect("cached root hash differs from its contents");
    assert!(error.to_string().contains("Stored BOC cell hash"));
    assert!(storage.cells.is_empty());
    Ok(())
}

/// A root with two data bytes referencing cells 1 and 2, a one-byte leaf and
/// a leaf of four bits: 12 bytes of cells. `mode` is the header byte after the
/// magic (reference size 1 plus flags) and `index` the optional index.
fn three_cell_boc(mode: u8, absent: u8, index: &[u8], cells: &[u8]) -> Vec<u8> {
    let mut bytes = BOC_GENERIC_TAG.to_be_bytes().to_vec();
    let total = u8::try_from(cells.len()).unwrap_or(u8::MAX);
    bytes.extend_from_slice(&[mode, 1, 3, 1, absent, total, 0]);
    bytes.extend_from_slice(index);
    bytes.extend_from_slice(cells);
    bytes
}

const THREE_CELLS: [u8; 12] = [2, 4, 0xab, 0xcd, 1, 2, 0, 2, 0x01, 0, 1, 0x58];

fn stream_read(bytes: &[u8]) -> Result<BocReaderResult> {
    BocReader::new().stream_read(&mut Cursor::new(bytes))
}

#[test]
fn stream_reader_takes_absent_counts_up_to_the_cell_count() -> Result<()> {
    let canonical = stream_read(&three_cell_boc(1, 0, &[], &THREE_CELLS))?;
    for absent in [1, 3] {
        let read = stream_read(&three_cell_boc(1, absent, &[], &THREE_CELLS))?;
        assert_eq!(read.roots[0].repr_hash(), canonical.roots[0].repr_hash());
    }
    assert!(stream_read(&three_cell_boc(1, 4, &[], &THREE_CELLS)).is_err());
    Ok(())
}

#[test]
fn stream_reader_ignores_the_reserved_header_flags() -> Result<()> {
    let canonical = stream_read(&three_cell_boc(1, 0, &[], &THREE_CELLS))?;
    for flags in [0b0000_1000, 0b0001_0000, 0b0001_1000] {
        let read = stream_read(&three_cell_boc(1 | flags, 0, &[], &THREE_CELLS))?;
        assert_eq!(read.roots[0].repr_hash(), canonical.roots[0].repr_hash());
    }
    Ok(())
}

#[test]
fn legacy_indexed_headers_use_only_three_width_bits() -> Result<()> {
    for tag in [BOC_INDEXED_TAG, BOC_INDEXED_CRC32_TAG] {
        for high in 0u8..32 {
            for width in [0, 1, 5, 6, 7] {
                let mut bytes = tag.to_be_bytes().to_vec();
                // One empty cell, implicit root, index ends at offset two.
                bytes.extend_from_slice(&[(high << 3) | width, 1, 1, 1, 0, 2, 2, 0, 0]);
                if tag == BOC_INDEXED_CRC32_TAG {
                    bytes.extend_from_slice(&crc32_digest(&bytes).to_le_bytes());
                }
                if width == 1 {
                    assert_eq!(stream_read(&bytes)?.roots, vec![Cell::default()]);
                    if tag == BOC_INDEXED_CRC32_TAG {
                        bytes[4] ^= 8;
                        assert!(stream_read(&bytes).is_err());
                    }
                } else {
                    assert!(stream_read(&bytes).is_err());
                }
            }
        }
    }
    Ok(())
}

#[test]
fn stream_reader_requires_each_index_entry_to_end_its_cell() -> Result<()> {
    const INDEX: u8 = 0b1000_0000;
    stream_read(&three_cell_boc(1 | INDEX, 0, &[6, 9, 12], &THREE_CELLS))?;
    for index in [[12, 9, 6], [5, 9, 12], [6, 10, 12], [0, 0, 12]] {
        assert!(
            stream_read(&three_cell_boc(1 | INDEX, 0, &index, &THREE_CELLS)).is_err(),
            "index {index:?}"
        );
    }
    Ok(())
}

#[test]
fn stream_reader_checks_cache_bits_against_reference_counts() -> Result<()> {
    const INDEX_AND_CACHE: u8 = 0b1010_0000;
    // No cell is referenced twice, so no cache bit may be set.
    stream_read(&three_cell_boc(1 | INDEX_AND_CACHE, 0, &[12, 18, 24], &THREE_CELLS))?;
    assert!(
        stream_read(&three_cell_boc(1 | INDEX_AND_CACHE, 0, &[13, 19, 25], &THREE_CELLS)).is_err()
    );
    // The root references the same leaf twice: only that leaf is cached.
    let shared = [2, 4, 0xab, 0xcd, 1, 1, 0, 2, 0x01];
    stream_read(&three_cell_boc_two(INDEX_AND_CACHE, &[12, 19], &shared))?;
    assert!(stream_read(&three_cell_boc_two(INDEX_AND_CACHE, &[12, 18], &shared)).is_err());
    assert!(stream_read(&three_cell_boc_two(INDEX_AND_CACHE, &[13, 19], &shared)).is_err());
    Ok(())
}

/// Two cells: `cells` holds a root and one leaf.
fn three_cell_boc_two(mode: u8, index: &[u8], cells: &[u8]) -> Vec<u8> {
    let mut bytes = BOC_GENERIC_TAG.to_be_bytes().to_vec();
    let total = u8::try_from(cells.len()).unwrap_or(u8::MAX);
    bytes.extend_from_slice(&[mode | 1, 1, 2, 1, 0, total, 0]);
    bytes.extend_from_slice(index);
    bytes.extend_from_slice(cells);
    bytes
}

#[test]
fn readers_refuse_a_level_mask_the_children_do_not_give() -> Result<()> {
    // The one-byte leaf claims level mask 1 without being a pruned branch.
    let mut cells = THREE_CELLS;
    cells[6] = 0x20;
    let bytes = three_cell_boc(1, 0, &[], &cells);
    assert!(stream_read(&bytes).is_err());
    assert!(BocReader::new().read(&bytes).is_err());
    assert!(BocReader::new().read_to_storage(&bytes, &mut CellsHMStorage::new()).is_err());
    assert!(BocReader::new()
        .read_to_storage_from_reader(&mut Cursor::new(&bytes), &mut CellsHMStorage::new())
        .is_err());
    Ok(())
}

/// The serialized level-1 pruned branch of the `boc-header-boundaries`
/// child-level rows: exotic, level mask 1, type 1, mask 1, hash and depth 7.
const PRUNED_HASH: [u8; 32] = [0x5a; 32];

fn pruned_branch_cell() -> Vec<u8> {
    let mut cell = vec![0x28, 72, 1, 1];
    cell.extend_from_slice(&PRUNED_HASH);
    cell.extend_from_slice(&[0, 7]);
    cell
}

/// A bag of `cells` (each serialized with one-byte references) whose root is
/// the first cell, followed by the pruned branch as the last cell.
fn bag_over_pruned_branch(cells: &[&[u8]]) -> Vec<u8> {
    let mut body: Vec<u8> = cells.concat();
    body.extend_from_slice(&pruned_branch_cell());
    let count = u8::try_from(cells.len() + 1).unwrap_or(u8::MAX);
    let total = u8::try_from(body.len()).unwrap_or(u8::MAX);
    let mut bytes = BOC_GENERIC_TAG.to_be_bytes().to_vec();
    bytes.extend_from_slice(&[1, 1, count, 1, 0, total, 0]);
    bytes.extend_from_slice(&body);
    bytes
}

/// A Merkle proof cell referencing cell 1, with level mask `mask`, over the
/// pruned branch's level-0 hash and depth.
fn merkle_proof_over_pruned(mask: u8) -> Vec<u8> {
    let mut cell = vec![0x09 | (mask << 5), 70, 3];
    cell.extend_from_slice(&PRUNED_HASH);
    cell.extend_from_slice(&[0, 7, 1]);
    cell
}

/// Each bag reader's root on `bytes`: stream, in-memory, storage from a
/// slice and storage from a seekable stream.
fn every_reader(bytes: &[u8]) -> [Result<Cell>; 4] {
    let root = |result: Result<BocReaderResult>| result?.withdraw_single_root();
    [
        root(stream_read(bytes)),
        root(BocReader::new().read(bytes)),
        root(BocReader::new().read_to_storage(bytes, &mut CellsHMStorage::new())),
        root(
            BocReader::new()
                .read_to_storage_from_reader(&mut Cursor::new(bytes), &mut CellsHMStorage::new()),
        ),
    ]
}

/// Every reader returns one root; its representation hash.
fn one_root_hash(bytes: &[u8]) -> Result<UInt256> {
    let verdicts = every_reader(bytes);
    let expected = verdicts[0].as_ref().map_err(|e| error!("{e}"))?.repr_hash().clone();
    for (reader, verdict) in verdicts.iter().enumerate() {
        assert_eq!(
            verdict.as_ref().ok().map(|cell| cell.repr_hash().clone()),
            Some(expected.clone()),
            "reader {reader}: {verdict:?}"
        );
    }
    Ok(expected)
}

#[test]
fn readers_refuse_a_zero_level_mask_over_children_with_a_level() -> Result<()> {
    // `zero-mask-over-leveled-child`: a level-0 root over an ordinary cell
    // serialized with level mask 0 above the level-1 pruned branch. Its
    // computed mask is 1; native refuses the bag, and so must every reader,
    // including the storage readers' lazy level-0 path.
    let bag = bag_over_pruned_branch(&[&[0x01, 0, 1], &[0x01, 0, 2]]);
    for (reader, verdict) in every_reader(&bag).iter().enumerate() {
        let error = verdict.as_ref().err().map(|e| e.to_string()).unwrap_or_default();
        assert!(error.contains("level mask mismatch"), "reader {reader}: {verdict:?}");
    }
    // The middle cell claiming mask 1 is what its child gives. The bag
    // readers then return a level-1 root, all with one hash; native's bag
    // deserializer refuses a root of nonzero level (`mask-over-leveled-child`),
    // a rule its callers apply, as the codec harness does.
    let bag = bag_over_pruned_branch(&[&[0x21, 0, 1]]);
    one_root_hash(&bag)?;
    for verdict in every_reader(&bag) {
        assert_eq!(verdict?.level(), 1);
    }
    // `merkle-zero-mask-over-pruned`: a Merkle proof shifts its child's mask
    // down, so mask 0 over the level-1 branch is the native mask. Every
    // reader accepts it with the root hash native reports.
    let bag = bag_over_pruned_branch(&[&merkle_proof_over_pruned(0)]);
    assert_eq!(
        one_root_hash(&bag)?,
        "6E48451DEC986979714F4CB73A54A6B8E739F325E71F6071193C1506D3FA26E0".parse::<UInt256>()?
    );
    // `merkle-mask-over-pruned`: the same proof claiming mask 1 is refused.
    let bag = bag_over_pruned_branch(&[&merkle_proof_over_pruned(1)]);
    for (reader, verdict) in every_reader(&bag).iter().enumerate() {
        let error = verdict.as_ref().err().map(|e| e.to_string()).unwrap_or_default();
        assert!(error.contains("level mask mismatch"), "reader {reader}: {verdict:?}");
    }
    Ok(())
}

#[test]
fn readers_match_merkle_commitments_to_level_zero() -> Result<()> {
    let proof = merkle_proof_over_pruned(0);
    let mut update = vec![10, 138, 4];
    update.extend_from_slice(&PRUNED_HASH);
    update.extend_from_slice(&PRUNED_HASH);
    update.extend_from_slice(&[0, 7, 0, 7, 1, 1]);
    for (record, count) in [(proof, 1), (update, 2)] {
        one_root_hash(&bag_over_pruned_branch(&[&record]))?;
        for i in 3..record.len() - count {
            let mut changed = record.clone();
            changed[i] ^= 1;
            for (reader, verdict) in
                every_reader(&bag_over_pruned_branch(&[&changed])).iter().enumerate()
            {
                assert!(verdict.is_err(), "reader {reader} accepted changed byte {i}");
            }
        }
    }
    Ok(())
}

#[test]
fn storage_and_memory_readers_keep_merkle_child_order() -> Result<()> {
    // This graph stays on the lazy storage path. Its loader cannot resolve
    // children, so validation must use the available hashes and depths.
    let leaf = Cell::default();
    let parent = BuilderData::with_ref(leaf.clone()).into_cell()?;
    for count in 1..=2usize {
        let mut body = vec![(8 + count) as u8, (2 + 68 * count) as u8, (2 + count) as u8];
        let children = [&parent, &leaf];
        for child in &children[..count] {
            body.extend_from_slice(child.hash(0).as_slice());
        }
        for child in &children[..count] {
            body.extend_from_slice(&child.depth(0).to_be_bytes());
        }
        body.extend_from_slice(&[1, 2][..count]);
        body.extend_from_slice(&[1, 0, 2, 0, 0]);
        let mut bag = BOC_GENERIC_TAG.to_be_bytes().to_vec();
        bag.extend_from_slice(&[1, 1, 3, 1, 0, body.len() as u8, 0]);
        let start = bag.len() + 3;
        bag.extend_from_slice(&body);
        one_root_hash(&bag)?;
        for i in start..start + count * (SHA256_SIZE + DEPTH_SIZE) {
            bag[i] ^= 1;
            for (reader, verdict) in every_reader(&bag).iter().enumerate() {
                let error = verdict.as_ref().unwrap_err().to_string();
                assert!(error.contains("Merkle child"), "reader {reader}: {error}");
            }
            bag[i] ^= 1;
        }
    }
    Ok(())
}

/// Small bags with the answer of the reference's reader: the first 16 digits of
/// every root hash, or `-` where it refuses the bag. `T` marks bytes after the
/// bag. They cover stored hashes on pruned branches, gaps between cells, wrong
/// index entries and cache flags, several roots, and flipped bits.
#[test]
fn test_readers_take_what_the_reference_takes() {
    let answer = |result: Result<BocReaderResult>| match result {
        Ok(result) => {
            let digits = |cell: &Cell| hex::encode_upper(&cell.repr_hash().as_slice()[..8]);
            result.roots.iter().map(|cell| digits(cell) + ",").collect()
        }
        Err(_) => "-".to_string(),
    };
    let mut accepted = 0;
    let mut refused = 0;
    let mut file_accepted = 0;
    let mut file_refused = 0;
    for line in include_str!("data/packet_reader.txt").lines() {
        let (hex, expected) = line.split_once(' ').unwrap();
        let data = hex::decode(hex).unwrap();
        let (roots, trailing) = match expected.strip_prefix('T') {
            Some(roots) => (roots, true),
            None => (expected, false),
        };
        if roots == "-" {
            refused += 1;
        } else {
            accepted += 1;
        }
        let reader = || BocReader::new().set_max_roots(1 << 14);
        assert_eq!(answer(reader().read(&data)), roots, "read {hex}");
        assert_eq!(answer(reader().read_bounded(&data, &Unlimited)), roots, "bounded {hex}");
        // This one takes a single root and no bytes after the bag.
        if roots.matches(',').count() == 1 && !trailing {
            assert!(reader().read_root(&data).is_ok(), "root {hex}");
        }
        // The reader of state files wants every cell reachable and, like that
        // of the reference, passes over cache flags.
        let mut storage = CellsHMStorage::new();
        let file =
            answer(reader().read_to_storage_from_reader(&mut Cursor::new(&data), &mut storage));
        if file == "-" {
            file_refused += usize::from(roots != "-" && !trailing);
        } else if roots == "-" {
            assert!(data[..4] == [0xb5, 0xee, 0x9c, 0x72] && data[4] & 0x20 != 0, "file {hex}");
        } else {
            assert_eq!(file, roots, "file {hex}");
            file_accepted += 1;
        }
        // The other two end with the bag. Where bytes follow, one refuses them
        // and one looks for the checksum before them, unlike the reference.
        if !trailing {
            assert_eq!(answer(reader().stream_read(&mut Cursor::new(&data))), roots, "{hex}");
            let mut storage = CellsHMStorage::new();
            assert_eq!(answer(reader().read_to_storage(&data, &mut storage)), roots, "{hex}");
        }
    }
    assert!(accepted > 50 && refused > 50, "{accepted} accepted, {refused} refused");
    assert!(file_accepted > 50, "{file_accepted} accepted from a file, {file_refused} refused");
}
