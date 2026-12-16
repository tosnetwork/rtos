/*
 * RTOS project modifications (2026-10-10): project and crate naming.
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use rtos_block::{error, fail, Result, ShardIdent};
use std::{
    collections::{BTreeMap, HashSet},
    path::{Path, PathBuf},
    str::FromStr,
};

pub struct PackageFile {
    pub path: PathBuf,
    pub archive_id: u32,
    pub shard: ShardIdent,
}

pub struct PackageGroup {
    pub archive_id: u32,
    pub mc_package: PackageFile,
    pub shard_packages: Vec<PackageFile>,
}

/// Parse a .pack filename into (archive_id, shard).
fn parse_pack_filename(filename: &str) -> Result<Option<(u32, ShardIdent)>> {
    if !filename.ends_with(".pack") {
        return Ok(None);
    }
    let stem = &filename[..filename.len() - 5];

    if stem.starts_with("key.") {
        return Ok(None);
    }

    if !stem.starts_with("archive.") {
        return Ok(None);
    }
    let rest = &stem[8..];

    let (id, shard) = match rest.split_once('.') {
        Some((id, shard)) => (id, Some(shard)),
        None => (rest, None),
    };
    if !id.bytes().all(|byte| byte.is_ascii_digit()) {
        fail!("Invalid archive id in filename: {filename}");
    }
    let archive_id =
        id.parse::<u32>().map_err(|_| error!("Invalid archive id in filename: {filename}"))?;
    let shard = match shard {
        Some(shard) => parse_archive_shard(shard)?,
        None => ShardIdent::masterchain(),
    };
    Ok(Some((archive_id, shard)))
}

fn parse_archive_shard(name: &str) -> Result<ShardIdent> {
    // Native workchain packages use an underscore; RTOS and legacy native packages use a colon.
    let Some((workchain, prefix)) = name.split_once('_') else {
        return ShardIdent::from_str(name);
    };
    if prefix.len() != 16 || !prefix.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        fail!("Invalid native archive shard: {name}");
    }
    let shard = ShardIdent::from_str(&format!("{workchain}:{prefix}"))?;
    if shard.workchain_id().to_string() != workchain
        || shard.is_masterchain()
        || shard.shard_prefix_with_tag() == 0
    {
        fail!("Invalid native archive shard: {name}");
    }
    ShardIdent::with_tagged_prefix(shard.workchain_id(), shard.shard_prefix_with_tag())
}

/// Scan the source directory for .pack files, parse filenames, sort by archive_id.
pub fn scan_packages(archives_path: &Path) -> Result<Vec<PackageFile>> {
    let entries = std::fs::read_dir(archives_path)
        .map_err(|e| error!("Cannot read archives directory {}: {}", archives_path.display(), e))?;

    let mut packages = Vec::new();

    for entry in entries {
        let entry = entry.map_err(|e| error!("Error reading directory entry: {}", e))?;
        let path = entry.path();

        if !path.is_file() {
            continue;
        }

        let filename = match path.file_name().and_then(|n| n.to_str()) {
            Some(name) => name.to_string(),
            None => continue,
        };

        if let Some((archive_id, shard)) = parse_pack_filename(&filename)? {
            packages.push(PackageFile { path, archive_id, shard });
        }
    }

    // Sort by archive_id, then MC before shards
    packages.sort_by(|a, b| {
        a.archive_id.cmp(&b.archive_id).then_with(|| {
            let a_mc = a.shard.is_masterchain() as u8;
            let b_mc = b.shard.is_masterchain() as u8;
            b_mc.cmp(&a_mc) // MC first
        })
    });

    Ok(packages)
}

/// Group packages by archive_id: each group has one MC package and zero or more shard packages.
pub fn group_by_archive_id(packages: Vec<PackageFile>) -> Result<Vec<PackageGroup>> {
    let mut map: BTreeMap<u32, (Option<PackageFile>, Vec<PackageFile>)> = BTreeMap::new();
    let mut shard_packages = HashSet::new();

    for pkg in packages {
        let entry = map.entry(pkg.archive_id).or_insert_with(|| (None, Vec::new()));
        if pkg.shard.is_masterchain() {
            if entry.0.is_some() {
                fail!("Duplicate MC package for archive_id {}", pkg.archive_id);
            }
            entry.0 = Some(pkg);
        } else {
            if !shard_packages.insert((pkg.archive_id, pkg.shard.clone())) {
                fail!(
                    "Duplicate shard package for archive_id {} and shard {}",
                    pkg.archive_id,
                    pkg.shard
                );
            }
            entry.1.push(pkg);
        }
    }

    let mut groups = Vec::with_capacity(map.len());
    for (archive_id, (mc_package, shard_packages)) in map {
        let mc_package = mc_package
            .ok_or_else(|| error!("No MC package found for archive_id {}", archive_id))?;
        groups.push(PackageGroup { archive_id, mc_package, shard_packages });
    }

    Ok(groups)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_mc_filename() {
        let (id, shard) = parse_pack_filename("archive.00100.pack").unwrap().unwrap();
        assert_eq!(id, 100);
        assert!(shard.is_masterchain());
    }

    #[test]
    fn test_parse_shard_filename_with_wc() {
        let (id, shard) =
            parse_pack_filename("archive.00100.0:8000000000000000.pack").unwrap().unwrap();
        assert_eq!(id, 100);
        assert!(!shard.is_masterchain());
        assert_eq!(shard.workchain_id(), 0);
        assert_eq!(shard.shard_prefix_with_tag(), 0x8000000000000000);
    }

    #[test]
    fn test_parse_native_shard_filename() -> Result<()> {
        for (name, id, canonical_shard) in [
            ("archive.00000.0_8000000000000000.pack", 0, "0:8000000000000000"),
            ("archive.00012.0_8000000000000000.pack", 12, "0:8000000000000000"),
            ("archive.00100.2_c000000000000000.pack", 100, "2:c000000000000000"),
        ] {
            let parsed = parse_pack_filename(name)?.unwrap();
            assert_eq!(parsed, (id, ShardIdent::from_str(canonical_shard)?));
        }
        Ok(())
    }

    #[test]
    fn test_reject_duplicate_native_and_canonical_shard_packages() -> Result<()> {
        let mut packages = Vec::new();
        for filename in [
            "archive.00012.pack",
            "archive.00012.0_8000000000000000.pack",
            "archive.00012.0:8000000000000000.pack",
        ] {
            let (archive_id, shard) = parse_pack_filename(filename)?.unwrap();
            packages.push(PackageFile { path: filename.into(), archive_id, shard });
        }
        assert!(group_by_archive_id(packages).is_err());
        Ok(())
    }

    #[test]
    fn test_reject_malformed_native_shard_filename() {
        for name in [
            "archive.4294967296.0_8000000000000000.pack",
            "archive.+12.0_8000000000000000.pack",
            "archive.00012.+0_8000000000000000.pack",
            "archive.00012.0_800000000000000.pack",
            "archive.00012.0_8000000000000000_extra.pack",
            "archive.00012.0_800000000000000g.pack",
            "archive.00012.0_0000000000000000.pack",
            "archive.00012.0_0000000000000001.pack",
            "archive.00012.-1_8000000000000000.pack",
        ] {
            assert!(parse_pack_filename(name).is_err(), "{name}");
        }
    }

    #[test]
    fn test_parse_key_filename_skipped() {
        assert!(parse_pack_filename("key.archive.000000.pack").unwrap().is_none());
    }

    #[test]
    fn test_parse_non_pack_file() {
        assert!(parse_pack_filename("readme.txt").unwrap().is_none());
    }
}
