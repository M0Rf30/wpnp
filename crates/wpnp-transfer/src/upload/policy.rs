//! The upload policy hook: the application's say in which requests are served.

use wpnp_proto::transfer::UploadRequest;
use wpnp_share::share::ShareFile;

/// What an [`UploadPolicy`] decides about a request for a file that is shared.
///
/// The protocol has two refusals only (05-transfer §5.2): `File not shared` and `Busy (N in
/// queue)`. It has no way to send a reason text and no "not allowed" status, so a policy rejects
/// with [`NotShared`](Admission::NotShared).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Admission {
    /// Serve it by the normal rules: a free slot starts it, otherwise it is queued if the
    /// downloader asked for that and the queue has room.
    #[default]
    Allow,
    /// Do not start it now even if a slot is free: queue it (when the downloader asked to be
    /// queued and the queue has room; otherwise answer busy). Once queued it is promoted by the
    /// normal rules, in queue order: when a slot is free, at the next housekeeping tick
    /// ([`TransferConfig::tick_interval`](crate::TransferConfig::tick_interval)); the policy is
    /// not asked again.
    Queue,
    /// Answer busy, with the current queue length.
    Busy,
    /// Reject the request: the downloader is told `File not shared`, as if the file did not
    /// exist. This is how a policy refuses ("not allowed" has no wire text of its own).
    NotShared,
}

/// Decides, for every request for a shared file, whether it may start, must wait or is refused.
/// Set it in [`UploadConfig::policy`](super::UploadConfig::policy) or with
/// [`TransferManager::set_upload_policy`](crate::TransferManager::set_upload_policy).
///
/// The call is made on the manager's own bookkeeping path: it must not block or take long. A
/// closure `Fn(&UploadRequest, &ShareFile) -> Admission` is a policy.
///
/// A request for a path that is not shared is refused before the policy is asked. The scheduler's
/// own limits (slots, per-user and per-node caps, the queue size) still apply to what the policy
/// allows.
pub trait UploadPolicy: Send + Sync + 'static {
    /// The decision about `request` for `file`.
    fn admit(&self, request: &UploadRequest, file: &ShareFile) -> Admission;
}

impl<F> UploadPolicy for F
where
    F: Fn(&UploadRequest, &ShareFile) -> Admission + Send + Sync + 'static,
{
    fn admit(&self, request: &UploadRequest, file: &ShareFile) -> Admission {
        self(request, file)
    }
}

impl std::fmt::Debug for dyn UploadPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("dyn UploadPolicy")
    }
}
