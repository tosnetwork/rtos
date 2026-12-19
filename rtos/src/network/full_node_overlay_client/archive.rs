use super::*;

pub(super) const CHUNK_SIZE: i32 = 1 << 21;
const PROBE_TIMEOUT_MS: u64 = 3000;
const METADATA_WIRE_LIMIT: usize = (8 << 10) + adnl::QueryResponseLimits::ENVELOPE_ALLOWANCE;
const SLICE_TIMEOUT: Duration = Duration::from_secs(15);
const DEMAND_TIMEOUT: Duration = Duration::from_secs(3600);
const SPECULATIVE_LIMIT: usize = 64 << 20;

fn archive_slice_limits() -> adnl::QueryResponseLimits {
    adnl::QueryResponseLimits::from_payload_limit(CHUNK_SIZE as usize)
}

fn archive_slice_deadline(
    now: tokio::time::Instant,
    deadline: tokio::time::Instant,
) -> Result<tokio::time::Instant> {
    if now >= deadline {
        fail!("Archive request deadline expired");
    }
    Ok(deadline.min(now + SLICE_TIMEOUT))
}

struct ArchiveProvider<P> {
    peer: P,
    archive_id: i64,
}

fn select_providers<P>(
    (primary, backup): (Result<Option<ArchiveProvider<P>>>, Result<Option<ArchiveProvider<P>>>),
    allow_slice_fallback: bool,
) -> Result<Option<(ArchiveProvider<P>, Option<ArchiveProvider<P>>)>> {
    match (primary, backup) {
        (Ok(Some(primary)), Ok(backup)) if allow_slice_fallback => Ok(Some((primary, backup))),
        (Ok(Some(provider)), _) | (_, Ok(Some(provider))) => Ok(Some((provider, None))),
        (Ok(None), Ok(None)) => Ok(None),
        (Err(error), _) | (_, Err(error)) => Err(error),
    }
}

async fn download_from_providers<
    P: Clone + Send,
    Slice: std::future::Future<Output = Result<Vec<u8>>> + Send,
>(
    mut provider: ArchiveProvider<P>,
    mut backup: Option<ArchiveProvider<P>>,
    speculative: bool,
    workspace: Option<&Arc<ArchiveWorkspace>>,
    stopped: impl Fn() -> bool,
    mut read_slice: impl FnMut(P, i64, i64) -> Slice,
) -> Result<Option<ArchiveDownload>> {
    let mut bytes = ArchiveDownload::memory(Vec::new());
    loop {
        if stopped() {
            return Ok(None);
        }
        let offset = i64::try_from(bytes.len())?;
        let response = read_slice(provider.peer.clone(), provider.archive_id, offset).await;
        if stopped() {
            return Ok(None);
        }
        let slice = match response {
            Ok(slice) => slice,
            Err(error) => {
                if let Some(next) = backup.take() {
                    provider = next;
                    continue;
                }
                return Err(error);
            }
        };
        // A successful first response fixes the provider for the whole package.
        backup = None;
        let length = slice.len();
        if speculative && (length > CHUNK_SIZE as usize || length > SPECULATIVE_LIMIT - bytes.len())
        {
            fail!("Archive prefetch size limit exceeded");
        }
        bytes = bytes.append(slice, workspace).await?;
        if stopped() {
            return Ok(None);
        }
        if length < CHUNK_SIZE as usize {
            return Ok(Some(bytes));
        }
    }
}

impl FullNodeOverlayClient {
    pub(super) fn uses_native_archive_transport(&self) -> bool {
        self.client.network_context().stack.overlay.wire_profile() == rtos_api::WireProfile::T0
    }

    async fn query_archive_via_quic(
        &self,
        peer: &Neighbour,
        request: &adnl::common::TaggedTlObject,
        deadline: tokio::time::Instant,
        wire_limit: usize,
    ) -> Result<Option<Vec<u8>>> {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            fail!("Archive request deadline expired");
        }
        let timeout_ms = ((deadline - now).as_millis() as u64).max(1);
        let overlay = &self.client.network_context().stack.overlay;
        Ok(tokio::time::timeout_at(
            deadline,
            overlay.query_via_quic_bounded(
                peer.id(),
                request,
                &KeyId::from_data(*self.client.id().data()),
                Some(timeout_ms),
                wire_limit,
            ),
        )
        .await??)
    }

    async fn probe_archive_provider(
        &self,
        peer: Arc<Neighbour>,
        request: &adnl::common::TaggedTlObject,
        deadline: tokio::time::Instant,
    ) -> Result<Option<ArchiveProvider<Arc<Neighbour>>>> {
        let reply = if self.uses_native_archive_transport() {
            let probe_deadline =
                deadline.min(tokio::time::Instant::now() + Duration::from_millis(PROBE_TIMEOUT_MS));
            let raw = self
                .query_archive_via_quic(&peer, request, probe_deadline, METADATA_WIRE_LIMIT)
                .await?;
            let overlay = &self.client.network_context().stack.overlay;
            raw.map(|raw| overlay.wire_profile().deserialize_value(&raw)).transpose()?
        } else {
            self.client
                .send_adnl_query_to_peer::<ArchiveInfo>(&peer, request, Some(PROBE_TIMEOUT_MS))
                .await?
        };
        match reply {
            Some(ArchiveInfo::TonNode_ArchiveInfo(info)) => {
                Ok(Some(ArchiveProvider { peer, archive_id: info.id }))
            }
            Some(ArchiveInfo::TonNode_ArchiveNotFound) => Ok(None),
            None => Err(error!("No archive metadata from {peer}")),
        }
    }

    pub(super) async fn download_demand_archive(
        &self,
        request: &adnl::common::TaggedTlObject,
        (shard, mc_seq_no): (&ShardIdent, u32),
        workspace: Option<&Arc<ArchiveWorkspace>>,
        attempt_deadline: Option<tokio::time::Instant>,
    ) -> Result<Option<ArchiveDownload>> {
        if self.engine.check_stop() {
            return Ok(None);
        }
        let now = tokio::time::Instant::now();
        let deadline = attempt_deadline
            .map_or(now + DEMAND_TIMEOUT, |attempt| attempt.min(now + DEMAND_TIMEOUT));
        if deadline <= now {
            fail!("Archive request deadline expired");
        }
        let provider = if self.uses_native_archive_transport() {
            let peer = tokio::time::timeout_at(
                deadline,
                self.client.choose_archive_peer(shard, mc_seq_no),
            )
            .await??;
            let peer_id = peer.id().clone();
            let provider = self
                .probe_archive_provider(peer.clone(), request, deadline)
                .await
                .inspect_err(|_| {
                    self.active_peers.remove(&peer_id);
                })?;
            if provider.is_none() {
                // The reference steers the following archive requests for
                // this range to other peers for a while.
                peer.note_archive_miss(shard, mc_seq_no, std::time::Instant::now());
            }
            provider
        } else {
            let metadata = self.client.send_adnl_query(
                request,
                None,
                Some(PROBE_TIMEOUT_MS),
                Some(&self.active_peers),
            );
            let (info, peer) = if attempt_deadline.is_some() {
                tokio::time::timeout_at(deadline, metadata).await??
            } else {
                metadata.await?
            };
            match info {
                ArchiveInfo::TonNode_ArchiveInfo(info) => {
                    Some(ArchiveProvider { peer, archive_id: info.id })
                }
                ArchiveInfo::TonNode_ArchiveNotFound => None,
            }
        };
        let Some(provider) = provider else {
            return Ok(None);
        };
        let peer_id = provider.peer.id().clone();
        // The per-slice network wait is bounded inside this call. Await an
        // already started workspace append, including when its deadline passes.
        let result = self.download_archive_slices(provider, None, false, workspace, deadline).await;
        if matches!(&result, Ok(Some(_))) {
            self.active_peers.remove(&peer_id);
        }
        if attempt_deadline.is_some_and(|deadline| tokio::time::Instant::now() >= deadline) {
            fail!("Archive request deadline expired");
        }
        result
    }

    pub(super) async fn download_planned_archive(
        &self,
        request: &adnl::common::TaggedTlObject,
        window: usize,
        speculative: bool,
        masterchain: bool,
        workspace: Option<&Arc<ArchiveWorkspace>>,
    ) -> Result<Option<ArchiveDownload>> {
        if self.engine.check_stop() {
            return Ok(None);
        }
        let timeout = match (speculative, masterchain) {
            (true, true) => Duration::from_secs(30),
            (true, false) => SLICE_TIMEOUT,
            (false, _) => DEMAND_TIMEOUT,
        };
        let deadline = tokio::time::Instant::now() + timeout;
        let neighbours = self.client.neighbours();
        let (primary, _) = self.client.choose_peer(Some(&self.active_peers)).await?;
        if self.engine.check_stop() {
            return Ok(None);
        }
        let backup = if speculative && masterchain && window >= 3 && neighbours.count() >= 3 {
            None
        } else {
            neighbours.get_peers_iter().find(|peer| peer.id() != primary.id())
        };
        let probes =
            futures::join!(self.probe_archive_provider(primary, request, deadline), async {
                match backup {
                    Some(peer) => self.probe_archive_provider(peer, request, deadline).await,
                    None => Ok(None),
                }
            });
        if self.engine.check_stop() {
            return Ok(None);
        }
        let Some((provider, backup)) = select_providers(probes, speculative && masterchain)? else {
            return Ok(None);
        };
        self.download_archive_slices(provider, backup, speculative, workspace, deadline).await
    }

    async fn download_archive_slices(
        &self,
        provider: ArchiveProvider<Arc<Neighbour>>,
        backup: Option<ArchiveProvider<Arc<Neighbour>>>,
        speculative: bool,
        workspace: Option<&Arc<ArchiveWorkspace>>,
        deadline: tokio::time::Instant,
    ) -> Result<Option<ArchiveDownload>> {
        download_from_providers(
            provider,
            backup,
            speculative,
            workspace,
            || self.engine.check_stop(),
            |peer, archive_id, offset| async move {
                let slice_deadline = archive_slice_deadline(tokio::time::Instant::now(), deadline)?;
                let request = GetArchiveSlice { archive_id, offset, max_size: CHUNK_SIZE };
                let result = async {
                    let limits = archive_slice_limits();
                    if self.uses_native_archive_transport() {
                        crate::network::heavy_request_pacer::heavy_request_pacer()
                            .pace(peer.id())
                            .await;
                        let raw = self
                            .query_archive_via_quic(
                                &peer,
                                &request.into_tl_object().into(),
                                slice_deadline,
                                limits.wire_bytes,
                            )
                            .await?
                            .ok_or_else(|| {
                                error!("No archive slice from {peer} at offset {offset}")
                            })?;
                        NetworkDownloadLimits::check_bytes(raw.len(), limits.decoded_bytes)?;
                        return Ok(raw);
                    }
                    let request = TaggedObject {
                        object: request,
                        #[cfg(feature = "telemetry")]
                        tag: GetArchiveSlice::constructor_const(),
                    };
                    Ok(tokio::time::timeout_at(
                        slice_deadline,
                        self.client.send_rldp_query_raw_bounded(&request, &peer, 0, true, limits),
                    )
                    .await??)
                }
                .await;
                if result.is_err() {
                    self.active_peers.remove(peer.id());
                }
                result
            },
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn provider(peer: u8, archive_id: i64) -> ArchiveProvider<u8> {
        ArchiveProvider { peer, archive_id }
    }

    #[test]
    fn paired_metadata_distinguishes_absence_from_no_reply() {
        assert!(select_providers::<u8>((Ok(None), Ok(None)), true).unwrap().is_none());
        assert!(select_providers::<u8>((Ok(None), Err(error!("timeout"))), true).is_err());
        let (selected, backup) =
            select_providers((Ok(None), Ok(Some(provider(2, 912)))), false).unwrap().unwrap();
        assert_eq!((selected.peer, selected.archive_id), (2, 912));
        assert!(backup.is_none());
        let (selected, backup) =
            select_providers((Ok(Some(provider(1, 101))), Ok(Some(provider(2, 912)))), false)
                .unwrap()
                .unwrap();
        assert_eq!((selected.peer, selected.archive_id), (1, 101));
        assert!(backup.is_none());
    }

    #[test]
    fn slices_use_native_wire_and_deadline_bounds() -> Result<()> {
        let limits = archive_slice_limits();
        limits.validate()?;
        assert_eq!(limits.wire_bytes, (2 << 20) + 1024);
        assert_eq!(limits.decoded_bytes, 2 << 20);

        let now = tokio::time::Instant::now();
        assert!(archive_slice_deadline(now, now).is_err());
        assert_eq!(
            archive_slice_deadline(now, now + Duration::from_secs(1))?,
            now + Duration::from_secs(1)
        );
        assert_eq!(
            archive_slice_deadline(now, now + Duration::from_secs(30))?,
            now + Duration::from_secs(15)
        );
        Ok(())
    }

    #[tokio::test]
    async fn shutdown_discards_the_last_slice() {
        let stopped = std::cell::Cell::new(false);
        let package = download_from_providers(
            provider(1, 101),
            None,
            false,
            None,
            || stopped.get(),
            |_, _, _| {
                stopped.set(true);
                async { Ok(vec![42]) }
            },
        )
        .await
        .unwrap();
        assert!(package.is_none());
    }

    #[tokio::test]
    async fn speculative_first_slice_can_use_the_backups_own_id() {
        let mut requests = Vec::new();
        let result = download_from_providers(
            provider(1, 101),
            Some(provider(2, 912)),
            true,
            None,
            || false,
            |peer, id, offset| {
                requests.push((peer, id, offset));
                async move {
                    if peer == 1 {
                        fail!("primary unavailable");
                    }
                    Ok(vec![42])
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(requests, [(1, 101, 0), (2, 912, 0)]);
        assert_eq!(result.unwrap().into_memory().unwrap(), vec![42]);
    }

    #[tokio::test]
    async fn a_package_never_switches_peer_after_the_first_slice() {
        #[cfg(target_os = "linux")]
        let db = tempfile::tempdir().unwrap();
        #[cfg(target_os = "linux")]
        let workspace = ArchiveWorkspace::start(db.path(), true).unwrap();
        #[cfg(not(target_os = "linux"))]
        let workspace = None;
        let mut requests = Vec::new();
        let result = download_from_providers(
            provider(1, 101),
            Some(provider(2, 101)),
            true,
            workspace.as_ref(),
            || false,
            |peer, id, offset| {
                requests.push((peer, id, offset));
                async move {
                    if offset > 0 {
                        fail!("second slice unavailable");
                    }
                    Ok(vec![42; CHUNK_SIZE as usize])
                }
            },
        )
        .await;
        assert!(result.is_err());
        assert_eq!(requests, [(1, 101, 0), (1, 101, i64::from(CHUNK_SIZE))]);
        #[cfg(target_os = "linux")]
        assert_eq!(std::fs::read_dir(db.path().join("tmp/archive-download")).unwrap().count(), 0);
    }
}
