//! HTTP handlers for the digest-pinned worker boot-bundle image store.

use axum::Json;
use axum::extract::{FromRequest, Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::de::DeserializeOwned;

use husker_core::{CoreError, ImageEnsureOutcome, ImageErrorCode, ImageFailure, StoredImageRecord};
use husker_vmm::VmmBackend;

use crate::ErrorResponse;
use crate::SharedCore;
use crate::dto::*;
use crate::errors::map_error;
use crate::extract::{Path, Query};

fn image_error_response(
    status: StatusCode,
    failure: ImageFailure,
    state: Option<String>,
    image: Option<StoredImageRecord>,
) -> Response {
    let body = ImageErrorEnvelope {
        error: failure.body(),
        state,
        image,
    };
    (status, Json(body)).into_response()
}

/// JSON body extractor for image endpoints: malformed bodies also answer with
/// the application image envelope instead of the legacy `ErrorResponse`.
pub(crate) struct ImageJson<T>(pub T);

impl<S, T> FromRequest<S> for ImageJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = Response;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        match axum::Json::<T>::from_request(request, state).await {
            Ok(axum::Json(value)) => Ok(ImageJson(value)),
            Err(rejection) => {
                let status = match rejection.status() {
                    StatusCode::PAYLOAD_TOO_LARGE => StatusCode::PAYLOAD_TOO_LARGE,
                    StatusCode::UNSUPPORTED_MEDIA_TYPE => StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    _ => StatusCode::BAD_REQUEST,
                };
                Err(image_error_response(
                    status,
                    ImageFailure {
                        code: ImageErrorCode::InvalidRequest,
                        retryable: false,
                    },
                    None,
                    None,
                ))
            }
        }
    }
}

/// The error half of VM creation, boxed so the handler's `Result` stays small
/// while still answering image refusals with the application image envelope.
pub(crate) struct VmCreateError(Box<Response>);

impl VmCreateError {
    pub(crate) fn from_response(response: Response) -> Self {
        Self(Box::new(response))
    }
}

impl IntoResponse for VmCreateError {
    fn into_response(self) -> Response {
        *self.0
    }
}

/// Map a VM-create failure to its REST response. Image-related create errors
/// use the shared application image envelope; every other error keeps the
/// existing `ErrorResponse` shape.
pub(crate) fn map_vm_create_error(err: CoreError) -> VmCreateError {
    VmCreateError::from_response(match err {
        CoreError::ImageNotPresent(_) => image_error_response(
            StatusCode::CONFLICT,
            ImageFailure {
                code: ImageErrorCode::ImageNotPresent,
                retryable: false,
            },
            None,
            None,
        ),
        CoreError::ImagePolicyUnverified { .. } => image_error_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            ImageFailure {
                code: ImageErrorCode::ImagePolicyUnverified,
                retryable: false,
            },
            None,
            None,
        ),
        other => map_error(other).into_response(),
    })
}

#[utoipa::path(
    get,
    path = "/v1/images",
    tag = "images",
    params(ImageListQuery),
    responses(
        (
            status = 200,
            description = "Cached worker boot bundles in ascending digest order",
            body = ImageInventoryResponse
        ),
        (status = 500, description = "Internal error", body = ErrorResponse)
    )
)]
pub(crate) async fn list_stored_images<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Query(query): Query<ImageListQuery>,
) -> Json<ImageInventoryResponse> {
    let limit = query.limit.unwrap_or(1000).clamp(1, 1000) as usize;
    let page = core.list_stored_images(query.cursor.as_deref(), limit);
    Json(ImageInventoryResponse {
        images: page.images,
        next_cursor: page.next_cursor,
        total: page.total,
    })
}

#[utoipa::path(
    get,
    path = "/v1/image-policies",
    tag = "images",
    responses(
        (status = 200, description = "Configured trust policy names only", body = ImagePoliciesResponse)
    )
)]
pub(crate) async fn list_image_policies<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
) -> Json<ImagePoliciesResponse> {
    Json(ImagePoliciesResponse {
        policies: core.image_policy_names(),
    })
}

#[utoipa::path(
    post,
    path = "/v1/images/ensure",
    tag = "images",
    request_body = ImageEnsureRequest,
    responses(
        (status = 200, description = "Image present and requested policy satisfied", body = ImageEnsureResponse),
        (status = 202, description = "Pulling or verifying", body = ImageEnsureResponse),
        (status = 400, description = "Invalid reference", body = ImageErrorEnvelope),
        (status = 422, description = "Trust policy unavailable, trust denied, or content pull failed", body = ImageErrorEnvelope),
        (status = 429, description = "Retry rate limited", body = ImageErrorEnvelope),
        (status = 507, description = "Image store full", body = ImageErrorEnvelope)
    )
)]
pub(crate) async fn ensure_image<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    ImageJson(req): ImageJson<ImageEnsureRequest>,
) -> Response {
    let outcome = core
        .ensure_image(&req.reference, req.trust_policy.as_deref(), req.retry)
        .await;
    match outcome {
        ImageEnsureOutcome::Ready(image) => (
            StatusCode::OK,
            Json(ImageEnsureResponse {
                state: "present".into(),
                image,
            }),
        )
            .into_response(),
        ImageEnsureOutcome::Pending { state, record } => (
            StatusCode::ACCEPTED,
            Json(ImageEnsureResponse {
                state,
                image: record,
            }),
        )
            .into_response(),
        ImageEnsureOutcome::Failed { failure, record } => {
            let status = if failure.code == ImageErrorCode::StoreFull {
                StatusCode::INSUFFICIENT_STORAGE
            } else {
                StatusCode::UNPROCESSABLE_ENTITY
            };
            image_error_response(status, failure, Some("failed".into()), Some(record))
        }
        ImageEnsureOutcome::TrustDenied { record } => image_error_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            ImageFailure {
                code: ImageErrorCode::TrustDenied,
                retryable: false,
            },
            Some("present".into()),
            Some(record),
        ),
        ImageEnsureOutcome::Rejected { failure } => {
            let status = match failure.code {
                ImageErrorCode::InvalidReference => StatusCode::BAD_REQUEST,
                ImageErrorCode::TrustPolicyUnavailable => StatusCode::UNPROCESSABLE_ENTITY,
                ImageErrorCode::RetryRateLimited => StatusCode::TOO_MANY_REQUESTS,
                _ => StatusCode::UNPROCESSABLE_ENTITY,
            };
            image_error_response(status, failure, None, None)
        }
    }
}

#[utoipa::path(
    get,
    path = "/v1/images/{digest}",
    tag = "images",
    params(("digest" = String, Path, description = "Image identity digest (sha256:<64hex>); non-digest values return the legacy catalog image by name")),
    responses(
        (status = 200, description = "Image store record", body = StoredImageRecord),
        (status = 404, description = "Image record not found", body = ImageErrorEnvelope)
    )
)]
pub(crate) async fn get_stored_image<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Path(digest): Path<String>,
) -> Response {
    match core.get_stored_image(&digest) {
        Some(record) => (StatusCode::OK, Json(record)).into_response(),
        None => image_error_response(
            StatusCode::NOT_FOUND,
            ImageFailure {
                code: ImageErrorCode::ImageNotPresent,
                retryable: false,
            },
            None,
            None,
        ),
    }
}

/// The legacy catalog name lookup and the new digest record lookup share the
/// `/v1/images/{...}` route shape; a `sha256:` identifier is always a stored
/// image record, while any other value keeps the catalog-by-name behavior.
pub(crate) async fn get_image_or_stored<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    Path(name): Path<String>,
) -> Response {
    if name.starts_with("sha256:") {
        get_stored_image(State(core), Path(name)).await
    } else {
        crate::handlers::get_image(State(core), Path(name))
            .await
            .into_response()
    }
}

#[utoipa::path(
    post,
    path = "/v1/images/prune",
    tag = "images",
    request_body = ImagePruneRequest,
    responses(
        (status = 200, description = "Prune plan or removal result", body = husker_core::ImagePruneResult)
    )
)]
pub(crate) async fn prune_stored_images<B: VmmBackend + 'static>(
    State(core): State<SharedCore<B>>,
    ImageJson(req): ImageJson<ImagePruneRequest>,
) -> Json<husker_core::ImagePruneResult> {
    Json(
        core.prune_stored_images(&req.keep, req.min_age_secs, req.dry_run)
            .await,
    )
}
