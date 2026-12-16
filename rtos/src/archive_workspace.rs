// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later

use rtos_block::{error, Result};
use std::sync::Arc;
use tokio::io::AsyncRead;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub(crate) use linux::ArchiveWorkspace;

#[cfg(not(target_os = "linux"))]
pub(crate) struct ArchiveWorkspace;
#[cfg(not(target_os = "linux"))]
impl ArchiveWorkspace {
    pub(crate) fn start(_: &std::path::Path, enabled: bool) -> Result<Option<Arc<Self>>> {
        if enabled {
            log::warn!("Private archive workspace is unavailable on this platform");
        }
        Ok(None)
    }
}

/// A complete archive from the downloader. It keeps a temporary package
/// alive through import and reclaims it when the importer is finished.
pub struct ArchiveDownload {
    data: PackageData,
    len: usize,
}

enum PackageData {
    Memory(Vec<u8>),
    #[cfg(target_os = "linux")]
    File(linux::WorkspaceFile),
}

impl ArchiveDownload {
    pub(crate) fn memory(data: Vec<u8>) -> Self {
        Self { len: data.len(), data: PackageData::Memory(data) }
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    pub(crate) fn into_memory(self) -> Result<Vec<u8>> {
        match self.data {
            PackageData::Memory(data) => Ok(data),
            #[cfg(target_os = "linux")]
            PackageData::File(_) => Err(error!("Direct archive download unexpectedly uses disk")),
        }
    }

    pub(crate) async fn append(
        mut self,
        data: Vec<u8>,
        workspace: Option<&Arc<ArchiveWorkspace>>,
    ) -> Result<Self> {
        self.len =
            self.len.checked_add(data.len()).ok_or_else(|| error!("Archive size overflow"))?;
        #[cfg(target_os = "linux")]
        if let Some(workspace) = workspace {
            let workspace = workspace.clone();
            // Move the file and its workspace lease to the blocking writer.
            // Dropping the waiter cannot unlock the directory during the write.
            return tokio::task::spawn_blocking(move || {
                use std::io::Write;
                let mut file = match self.data {
                    PackageData::Memory(bytes) => {
                        if !bytes.is_empty() {
                            return Err(error!("Archive workspace changed after the first slice"));
                        }
                        workspace.create_file()?
                    }
                    PackageData::File(file) => file,
                };
                file.file.write_all(&data)?;
                self.data = PackageData::File(file);
                Ok(self)
            })
            .await?;
        }
        #[cfg(not(target_os = "linux"))]
        let _ = workspace;
        match &mut self.data {
            PackageData::Memory(bytes) => bytes.extend_from_slice(&data),
            #[cfg(target_os = "linux")]
            PackageData::File(_) => return Err(error!("Archive workspace lease is missing")),
        }
        Ok(self)
    }

    pub(crate) async fn reader(&mut self) -> Result<Box<dyn AsyncRead + Send + Unpin + '_>> {
        match &self.data {
            PackageData::Memory(data) => Ok(Box::new(data.as_slice())),
            #[cfg(target_os = "linux")]
            PackageData::File(file) => {
                use tokio::io::AsyncSeekExt;
                let mut reader = tokio::fs::File::from_std(file.file.try_clone()?);
                reader.rewind().await?;
                Ok(Box::new(reader))
            }
        }
    }
}
