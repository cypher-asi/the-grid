use thiserror::Error;

/// Errors produced by the networking layer.
#[derive(Debug, Error)]
pub enum NetworkError {
    /// The z2z node could not start or a transport operation failed.
    #[error("transport error: {0}")]
    Transport(String),

    /// A dial could not be started.
    #[error("dial error: {0}")]
    Dial(String),

    /// The configuration is invalid.
    #[error("configuration error: {0}")]
    Config(String),

    /// Subscribing or unsubscribing a topic failed.
    #[error("topic subscription error: {0}")]
    Subscription(String),

    /// Publishing to a topic failed.
    #[error("publish error: {0}")]
    Publish(String),

    /// A response could not be encoded or queued.
    #[error("failed to send response on channel: {0}")]
    ResponseFailed(String),

    /// A Zode id string did not parse.
    #[error("invalid zode id: {0}")]
    InvalidZodeId(String),

    /// An address string did not parse.
    #[error("invalid address: {0}")]
    InvalidAddr(String),

    /// The node key could not be generated or could not sign.
    #[error("identity error: {0}")]
    Identity(String),

    /// The service was closed with [`crate::NetworkService::close`].
    #[error("network service is closed")]
    Closed,
}
