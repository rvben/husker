use super::*;
use sha2::{Digest, Sha256};

/// Catalog names share URL space with the worker image-store routes
/// (`/v1/images/catalog`, `/v1/images/ensure`, `/v1/images/prune` and the
/// existing `/v1/images/import-oci`), so they cannot be catalog image names.
fn validate_catalog_image_name(name: &str) -> Result<(), CoreError> {
    validate_resource_name("image", name)?;
    if matches!(name, "catalog" | "ensure" | "prune" | "import-oci") {
        return Err(CoreError::InvalidArgument(format!(
            "image name '{name}' is reserved for the worker image API"
        )));
    }
    Ok(())
}

impl<B: VmmBackend> HuskerCore<B> {
    /// Import an image into the managed image catalog.
    ///
    /// Runs on its own task (see [`Self::run_to_completion`]).
    pub async fn import_image(
        self: &Arc<Self>,
        req: ImportImageRequest,
    ) -> Result<ImageRecord, CoreError>
    where
        B: 'static,
    {
        let core = Arc::clone(self);
        let name = req.name.clone();
        self.run_to_completion("import image", &name, async move {
            core.import_image_inner(req).await
        })
        .await
    }

    async fn import_image_inner(&self, req: ImportImageRequest) -> Result<ImageRecord, CoreError> {
        validate_catalog_image_name(&req.name)?;
        let _image_guard = self.image_name_lock(&req.name).lock_owned().await;
        validate_host_path("import source", &req.source_path)?;
        let kind = validate_image_kind(req.kind.as_deref())?;
        match self.state.get_image_by_name(&req.name) {
            Ok(_) => return Err(CoreError::ImageAlreadyExists(req.name)),
            Err(husker_state::StateError::ImageNotFoundByName(_)) => {}
            Err(other) => return Err(CoreError::State(other)),
        }

        match kind {
            ImageKind::Rootfs => husker_storage::validate_rootfs(&req.source_path)?,
            ImageKind::CloudImage => husker_storage::validate_cloud_image(&req.source_path)?,
        }

        let catalog_dir = self.storage.images_dir().join("catalog");
        tokio::fs::create_dir_all(&catalog_dir)
            .await
            .map_err(husker_storage::StorageError::Io)?;

        let extension = req
            .source_path
            .extension()
            .and_then(|ext| ext.to_str())
            .unwrap_or("ext4");
        let id = Uuid::new_v4();
        let image_path = catalog_dir.join(record_file_name(&req.name, id, extension));
        self.storage_driver
            .clone_rootfs(&req.source_path, &image_path)
            .await?;

        let metadata = tokio::fs::metadata(&image_path)
            .await
            .map_err(husker_storage::StorageError::Io)?;
        let format = match (kind, req.format) {
            (ImageKind::CloudImage, None) => "qcow2".to_string(),
            (_, Some(format)) => format,
            (ImageKind::Rootfs, None) => infer_image_format(&req.source_path),
        };
        let content_digest = digest_new_artifact(&image_path).await?;
        let record = ImageRecord {
            id,
            name: req.name.clone(),
            source_path: req.source_path.to_string_lossy().into_owned(),
            file_path: image_path.to_string_lossy().into_owned(),
            format,
            kind,
            boot_init: None,
            content_digest: Some(content_digest),
            parent_image: None,
            size_bytes: metadata.len(),
            created_at: jiff::Timestamp::now(),
        };

        if let Err(err) = self.state.insert_image(&record).map_err(|e| match e {
            husker_state::StateError::ImageAlreadyExists(name) => {
                CoreError::ImageAlreadyExists(name)
            }
            other => CoreError::State(other),
        }) {
            let _ = tokio::fs::remove_file(&image_path).await;
            return Err(err);
        }

        Ok(record)
    }

    /// Build a husker rootfs image from an OCI/Docker image and register it.
    ///
    /// Pulls the image, flattens its layers, injects the husker agent + guest
    /// runtime so the rootfs boots into the agent, builds an ext4 image, and
    /// registers it in the catalog as a `rootfs` image runnable with `husker run`.
    /// v1 targets busybox-init images (e.g. alpine); the host must have
    /// `mkfs.ext4` and the daemon must embed the guest agent.
    ///
    /// Runs on its own task (see [`Self::run_to_completion`]).
    #[cfg(feature = "linux-net")]
    pub async fn import_oci_image(
        self: &Arc<Self>,
        name: &str,
        reference: &str,
    ) -> Result<ImageRecord, CoreError>
    where
        B: 'static,
    {
        let core = Arc::clone(self);
        let owned_name = name.to_owned();
        let owned_reference = reference.to_owned();
        self.run_to_completion("import OCI image", name, async move {
            core.import_oci_image_inner(&owned_name, &owned_reference)
                .await
        })
        .await
    }

    #[cfg(feature = "linux-net")]
    async fn import_oci_image_inner(
        &self,
        name: &str,
        reference: &str,
    ) -> Result<ImageRecord, CoreError> {
        validate_catalog_image_name(name)?;
        let _image_guard = self.image_name_lock(name).lock_owned().await;
        // Canonicalise before anything records or reports it: an image's
        // `source_path` is `oci://<reference>`, and re-importing that value must
        // not stack a second scheme onto the one already there.
        let reference = husker_oci::strip_oci_scheme(reference);
        if self.embedded_agent.is_empty() {
            return Err(CoreError::InvalidArgument(
                "OCI import needs the embedded guest agent; build the daemon with \
                 `make build-agent` (or set HUSKER_EMBED_AGENT_BIN) first"
                    .into(),
            ));
        }
        match self.state.get_image_by_name(name) {
            Ok(_) => return Err(CoreError::ImageAlreadyExists(name.into())),
            Err(husker_state::StateError::ImageNotFoundByName(_)) => {}
            Err(other) => return Err(CoreError::State(other)),
        }

        let catalog_dir = self.storage.images_dir().join("catalog");
        tokio::fs::create_dir_all(&catalog_dir)
            .await
            .map_err(husker_storage::StorageError::Io)?;
        let id = Uuid::new_v4();
        let image_path = catalog_dir.join(record_file_name(name, id, "ext4"));
        let artifact = self
            .oci_materializer
            .materialize(OciMaterializationRequest {
                reference,
                destination: &image_path,
                guest_agent: self.embedded_agent,
            })
            .await
            .map_err(map_oci_materialization_error)?;
        let content_digest = digest_new_artifact(&image_path).await?;
        let record = ImageRecord {
            id,
            name: name.into(),
            source_path: oci_source_path(reference),
            file_path: image_path.to_string_lossy().into_owned(),
            format: "ext4".into(),
            kind: ImageKind::Rootfs,
            // Boot imported OCI images via the guest agent as PID 1 (the agent
            // supervisor does mounts/network/reaping), since they carry no
            // busybox init. The injected agent lives at this path.
            boot_init: Some("/usr/local/bin/husker-agent".to_string()),
            content_digest: Some(content_digest),
            parent_image: None,
            size_bytes: artifact.size_bytes,
            created_at: jiff::Timestamp::now(),
        };
        if let Err(err) = self.state.insert_image(&record).map_err(|e| match e {
            husker_state::StateError::ImageAlreadyExists(n) => CoreError::ImageAlreadyExists(n),
            other => CoreError::State(other),
        }) {
            let _ = tokio::fs::remove_file(&image_path).await;
            return Err(err);
        }
        Ok(record)
    }

    /// Promote the prepared disk of a stopped direct-kernel VM into the image
    /// catalog. A repeated request with the same immutable name and bytes is a
    /// successful no-op; conflicting bytes fail closed.
    ///
    /// Runs on its own task (see [`Self::run_to_completion`]).
    pub async fn commit_vm_image(
        self: &Arc<Self>,
        vm_name: &str,
        req: CommitVmImageRequest,
    ) -> Result<ImageRecord, CoreError>
    where
        B: 'static,
    {
        let core = Arc::clone(self);
        let owned_vm_name = vm_name.to_owned();
        self.run_to_completion("commit image", vm_name, async move {
            core.commit_vm_image_inner(&owned_vm_name, req).await
        })
        .await
    }

    async fn commit_vm_image_inner(
        &self,
        vm_name: &str,
        req: CommitVmImageRequest,
    ) -> Result<ImageRecord, CoreError> {
        validate_catalog_image_name(&req.name)?;
        let _vm_guard = self.vm_name_lock(vm_name).lock_owned().await;
        let _image_guard = self.image_name_lock(&req.name).lock_owned().await;

        let vm = self.lookup_vm(vm_name)?;
        self.ensure_vm_is_not_pool_template(&vm)?;
        // A stranded fork source's rootfs path points at the fork's clone;
        // publishing through it would commit the wrong disk.
        self.require_reconciled_fork_source(&vm)?;
        if vm.state != VmLifecycleState::Stopped {
            return Err(CoreError::InvalidState {
                name: vm_name.into(),
                actual: vm.state.to_string(),
                expected: "stopped".into(),
            });
        }
        if vm.boot_mode != BootKind::DirectKernel {
            return Err(CoreError::InvalidArgument(
                "only direct-kernel VM root filesystems can be committed".into(),
            ));
        }

        let parent = self
            .state
            .list_images()?
            .into_iter()
            .find(|image| image.file_path == vm.rootfs_path)
            .ok_or_else(|| {
                CoreError::InvalidArgument(
                    "VM must be backed by a managed catalog image before it can be committed"
                        .into(),
                )
            })?;
        // Catalogs written by earlier versions hold files named after the image
        // alone, a path that a re-import could reuse, so the path does not
        // always identify the image the VM was cloned from. An image newer than
        // the VM cannot be it.
        if parent.created_at > vm.created_at {
            return Err(CoreError::InvalidArgument(format!(
                "catalog image '{}' was replaced after VM '{vm_name}' was created from it; \
                 its parent can no longer be identified",
                parent.name
            )));
        }
        let source = self.storage.vm_dir(vm_name).join("rootfs.ext4");
        husker_storage::validate_rootfs(&source)?;
        // A VM stopped without unmounting leaves its last transactions in the
        // journal. Published that way, every VM created from the image has the
        // kernel replay them at boot, undoing any offline edit made to its
        // clone before then, and the digest names bytes no guest ever runs.
        husker_storage::replay_ext4_journal(&source).await?;
        let content_digest = sha256_file(&source).await?;

        match self.state.get_image_by_name(&req.name) {
            Ok(existing)
                if existing.content_digest.as_deref() == Some(content_digest.as_str())
                    && existing.parent_image.as_deref() == Some(parent.name.as_str()) =>
            {
                // The record alone does not prove the catalog file still holds
                // these bytes; a no-op must never certify a missing or altered
                // artifact.
                verify_catalog_artifact(&existing, &content_digest).await?;
                return Ok(existing);
            }
            Ok(_) => return Err(CoreError::ImageAlreadyExists(req.name)),
            Err(husker_state::StateError::ImageNotFoundByName(_)) => {}
            Err(other) => return Err(CoreError::State(other)),
        }

        let catalog_dir = self.storage.images_dir().join("catalog");
        tokio::fs::create_dir_all(&catalog_dir)
            .await
            .map_err(husker_storage::StorageError::Io)?;
        let id = Uuid::new_v4();
        let image_path = catalog_dir.join(record_file_name(&req.name, id, "ext4"));
        self.storage_driver
            .clone_rootfs(&source, &image_path)
            .await?;

        let metadata = tokio::fs::metadata(&image_path)
            .await
            .map_err(husker_storage::StorageError::Io)?;
        let record = ImageRecord {
            id,
            name: req.name,
            source_path: format!("derived://{}/{}", parent.name, content_digest),
            file_path: image_path.to_string_lossy().into_owned(),
            format: "ext4".into(),
            kind: ImageKind::Rootfs,
            boot_init: parent.boot_init,
            content_digest: Some(content_digest),
            parent_image: Some(parent.name),
            size_bytes: metadata.len(),
            created_at: jiff::Timestamp::now(),
        };
        if let Err(error) = self.state.insert_image(&record) {
            let _ = tokio::fs::remove_file(&image_path).await;
            return Err(match error {
                husker_state::StateError::ImageAlreadyExists(name) => {
                    CoreError::ImageAlreadyExists(name)
                }
                other => CoreError::State(other),
            });
        }
        Ok(record)
    }

    /// OCI import is Linux-only (needs `mkfs.ext4`); the macOS build rejects it.
    #[cfg(not(feature = "linux-net"))]
    pub async fn import_oci_image(
        &self,
        _name: &str,
        _reference: &str,
    ) -> Result<ImageRecord, CoreError> {
        Err(CoreError::Vmm(husker_vmm::VmmError::Unsupported(
            "OCI image import is only supported on Linux".into(),
        )))
    }

    /// List all catalog images.
    pub fn list_images(&self) -> Result<Vec<ImageRecord>, CoreError> {
        Ok(self.state.list_images()?)
    }

    /// Get a catalog image by name.
    pub fn get_image(&self, name: &str) -> Result<ImageRecord, CoreError> {
        self.state.get_image_by_name(name).map_err(|e| match e {
            husker_state::StateError::ImageNotFoundByName(_) => {
                CoreError::ImageNotFound(name.into())
            }
            other => CoreError::State(other),
        })
    }

    /// Export a catalog image to a destination path.
    pub async fn export_image(
        &self,
        name: &str,
        req: ExportImageRequest,
    ) -> Result<ExportImageResult, CoreError> {
        validate_host_path("export destination", &req.destination_path)?;
        let image = self.get_image(name)?;
        self.storage_driver
            .clone_rootfs(Path::new(&image.file_path), &req.destination_path)
            .await?;
        let metadata = tokio::fs::metadata(&req.destination_path)
            .await
            .map_err(husker_storage::StorageError::Io)?;

        Ok(ExportImageResult {
            name: image.name,
            destination_path: req.destination_path,
            size_bytes: metadata.len(),
        })
    }

    /// Delete a catalog image by name.
    ///
    /// Runs on its own task (see [`Self::run_to_completion`]).
    pub async fn delete_image(self: &Arc<Self>, name: &str) -> Result<(), CoreError>
    where
        B: 'static,
    {
        let core = Arc::clone(self);
        let owned_name = name.to_owned();
        self.run_to_completion("delete image", name, async move {
            core.delete_image_inner(&owned_name).await
        })
        .await
    }

    async fn delete_image_inner(&self, name: &str) -> Result<(), CoreError> {
        let _image_guard = self.image_name_lock(name).lock_owned().await;
        let image = self.get_image(name)?;
        match tokio::fs::remove_file(&image.file_path).await {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(CoreError::Storage(husker_storage::StorageError::Io(e))),
        }

        self.state.delete_image(image.id).map_err(|e| match e {
            husker_state::StateError::ImageNotFound(_) => CoreError::ImageNotFound(name.into()),
            other => CoreError::State(other),
        })
    }
}

/// Digest a catalog file this request just wrote. On failure the file is
/// removed: no record points at it yet, so nothing else would ever delete it.
async fn digest_new_artifact(path: &Path) -> Result<String, CoreError> {
    match sha256_file(path).await {
        Ok(digest) => Ok(digest),
        Err(error) => {
            let _ = tokio::fs::remove_file(path).await;
            Err(error)
        }
    }
}

async fn verify_catalog_artifact(image: &ImageRecord, expected: &str) -> Result<(), CoreError> {
    let actual = match sha256_file(Path::new(&image.file_path)).await {
        Ok(digest) => digest,
        Err(error) => {
            return Err(CoreError::Io(format!(
                "catalog image '{}' artifact {} is unreadable: {error}",
                image.name, image.file_path
            )));
        }
    };
    if actual != expected {
        return Err(CoreError::Io(format!(
            "catalog image '{}' artifact {} holds {actual}, not its recorded {expected}",
            image.name, image.file_path
        )));
    }
    Ok(())
}

async fn sha256_file(path: &Path) -> Result<String, CoreError> {
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || {
        use std::io::Read;
        let mut file = std::fs::File::open(&path).map_err(husker_storage::StorageError::Io)?;
        let mut hasher = Sha256::new();
        let mut buffer = vec![0_u8; 1024 * 1024];
        loop {
            let read = file
                .read(&mut buffer)
                .map_err(husker_storage::StorageError::Io)?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
        }
        Ok(format!("sha256:{}", hex::encode(hasher.finalize())))
    })
    .await
    .map_err(|e| CoreError::Storage(husker_storage::StorageError::Io(std::io::Error::other(e))))?
}

#[cfg(feature = "linux-net")]
fn map_oci_materialization_error(error: OciMaterializationError) -> CoreError {
    match error {
        error @ (OciMaterializationError::Pull { .. }
        | OciMaterializationError::RootfsTooLarge { .. }
        | OciMaterializationError::MissingGuestAgent
        | OciMaterializationError::UnsupportedArchitecture(_)) => {
            CoreError::InvalidArgument(error.to_string())
        }
        error @ (OciMaterializationError::WorkDirectory(_)
        | OciMaterializationError::Runtime(_)
        | OciMaterializationError::SizeTask(_)) => CoreError::Io(error.to_string()),
        OciMaterializationError::Storage(error) => CoreError::Storage(error),
    }
}

/// The `source_path` recorded for an OCI-imported image, and the value
/// `image list` reports. Carries exactly one `oci://` scheme whatever form the
/// caller used, so the reported value can be fed straight back to `import-oci`.
///
/// The only caller is `import_oci_image`, which needs `linux-net`. The function
/// itself is pure string handling, so its test runs on every host.
#[cfg(any(feature = "linux-net", test))]
fn oci_source_path(reference: &str) -> String {
    format!("oci://{}", husker_oci::strip_oci_scheme(reference))
}

#[cfg(test)]
mod tests {
    use super::{digest_new_artifact, oci_source_path};

    #[tokio::test]
    async fn an_unreadable_new_artifact_is_removed_rather_than_left_behind() {
        use std::os::unix::fs::PermissionsExt;
        // Root reads a mode-000 file, so the failure cannot be provoked there.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("image.ext4");
        std::fs::write(&path, b"copied").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();

        assert!(digest_new_artifact(&path).await.is_err());
        assert!(
            !path.exists(),
            "a failed digest must not leave the copy behind"
        );

        std::fs::write(&path, b"copied").unwrap();
        assert!(
            digest_new_artifact(&path)
                .await
                .unwrap()
                .starts_with("sha256:")
        );
        assert!(path.exists());
    }

    #[test]
    fn reported_source_path_carries_exactly_one_scheme() {
        // The bug this guards: `image list` prints `oci://alpine:3.20`, and
        // re-importing that value used to record `oci://oci://alpine:3.20`, whose
        // scheme then parses as a registry host called `oci`.
        for reference in ["alpine:3.20", "ghcr.io/rvben/husker:v1"] {
            let reported = oci_source_path(reference);
            assert_eq!(reported, format!("oci://{reference}"));
            assert_eq!(
                oci_source_path(&reported),
                reported,
                "re-importing the reported source_path must not stack a second scheme"
            );
            let parsed = husker_oci::ImageReference::parse(&reported)
                .expect("the reported source_path must parse as a reference");
            assert_ne!(
                parsed.registry, "oci",
                "the scheme must not be read as a registry host"
            );
        }
    }
}

#[cfg(test)]
mod reserved_name_tests {
    use super::*;

    #[test]
    fn reserved_catalog_names_are_rejected() {
        for name in ["catalog", "ensure", "prune", "import-oci"] {
            assert!(
                validate_catalog_image_name(name).is_err(),
                "{name} must be reserved"
            );
        }
        assert!(validate_catalog_image_name("ubuntu-base").is_ok());
    }
}
