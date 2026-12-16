use crate::{application::realtime::RealtimeMessage, errors::AppError};
use std::{
    collections::HashMap,
    sync::{
        Arc, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};

const QUEUE_CAPACITY: usize = 64;

type Connections = HashMap<String, HashMap<u64, mpsc::Sender<RealtimeMessage>>>;

#[derive(Clone)]
pub struct RealtimeHub {
    inner: Arc<Inner>,
}

struct Inner {
    connections: RwLock<Connections>,
    next_id: AtomicU64,
    slots: Arc<Semaphore>,
    max_connections: usize,
    per_user: usize,
    shutdown: watch::Sender<bool>,
}

pub struct ConnectionGuard {
    hub: RealtimeHub,
    user_id: String,
    id: u64,
    _permit: OwnedSemaphorePermit,
}

impl ConnectionGuard {
    pub fn id(&self) -> u64 {
        self.id
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        let Ok(mut connections) = self.hub.inner.connections.write() else {
            return;
        };
        if let Some(user) = connections.get_mut(&self.user_id) {
            user.remove(&self.id);
            if user.is_empty() {
                connections.remove(&self.user_id);
            }
        }
    }
}

impl RealtimeHub {
    pub fn new(max_connections: usize, per_user: usize) -> Self {
        let (shutdown, _) = watch::channel(false);
        Self {
            inner: Arc::new(Inner {
                connections: RwLock::new(HashMap::new()),
                next_id: AtomicU64::new(1),
                slots: Arc::new(Semaphore::new(max_connections)),
                max_connections,
                per_user,
                shutdown,
            }),
        }
    }

    pub fn register(
        &self,
        user_id: &str,
    ) -> Result<(ConnectionGuard, mpsc::Receiver<RealtimeMessage>), AppError> {
        if self.is_shutting_down() {
            return Err(AppError::Unavailable("server shutting down".into()));
        }
        let permit = self
            .inner
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| AppError::Unavailable("connection capacity reached".into()))?;
        let mut connections = self.lock_write()?;
        let user = connections.entry(user_id.to_owned()).or_default();
        if user.len() >= self.inner.per_user {
            if user.is_empty() {
                connections.remove(user_id);
            }
            return Err(AppError::TooManyRequests(
                "too many realtime connections".into(),
            ));
        }
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        let (sender, receiver) = mpsc::channel(QUEUE_CAPACITY);
        user.insert(id, sender);
        drop(connections);
        Ok((
            ConnectionGuard {
                hub: self.clone(),
                user_id: user_id.to_owned(),
                id,
                _permit: permit,
            },
            receiver,
        ))
    }

    pub fn deliver_local(&self, user_id: &str, message: &RealtimeMessage) -> usize {
        let Ok(connections) = self.inner.connections.read() else {
            return 0;
        };
        let Some(user) = connections.get(user_id) else {
            return 0;
        };
        let mut delivered = 0;
        for (id, sender) in user {
            match sender.try_send(message.clone()) {
                Ok(()) => delivered += 1,
                Err(mpsc::error::TrySendError::Full(_)) => {
                    tracing::warn!(event = "realtime.queue_full", connection = id);
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {}
            }
        }
        delivered
    }

    pub fn active(&self) -> usize {
        self.inner.max_connections - self.inner.slots.available_permits()
    }

    pub fn shutdown(&self) {
        self.inner.shutdown.send_replace(true);
    }

    pub fn is_shutting_down(&self) -> bool {
        *self.inner.shutdown.borrow()
    }

    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.inner.shutdown.subscribe()
    }

    pub async fn stopped(receiver: &mut watch::Receiver<bool>) {
        if receiver.wait_for(|stopped| *stopped).await.is_err() {
            std::future::pending::<()>().await;
        }
    }

    pub async fn drain(&self, grace: Duration) {
        let _ = tokio::time::timeout(grace, async {
            while self.active() > 0 {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
    }

    fn lock_write(&self) -> Result<std::sync::RwLockWriteGuard<'_, Connections>, AppError> {
        self.inner
            .connections
            .write()
            .map_err(|_| AppError::Internal("realtime registry unavailable".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message() -> RealtimeMessage {
        RealtimeMessage::new("notice", serde_json::json!({"n": 1}))
    }

    #[tokio::test]
    async fn delivers_to_every_connection_of_the_user_only() {
        let hub = RealtimeHub::new(10, 3);
        let (_a, mut rx_a) = hub.register("user-a").unwrap();
        let (_b, mut rx_b) = hub.register("user-a").unwrap();
        let (_c, mut rx_c) = hub.register("user-c").unwrap();
        assert_eq!(hub.deliver_local("user-a", &message()), 2);
        assert_eq!(rx_a.recv().await.unwrap(), message());
        assert_eq!(rx_b.recv().await.unwrap(), message());
        assert!(rx_c.try_recv().is_err());
        assert_eq!(hub.deliver_local("nobody", &message()), 0);
    }

    #[test]
    fn enforces_global_and_per_user_limits_and_releases_on_drop() {
        let hub = RealtimeHub::new(2, 1);
        let first = hub.register("user-a").unwrap();
        assert!(matches!(
            hub.register("user-a"),
            Err(AppError::TooManyRequests(_))
        ));
        let _second = hub.register("user-b").unwrap();
        assert!(matches!(
            hub.register("user-c"),
            Err(AppError::Unavailable(_))
        ));
        assert_eq!(hub.active(), 2);
        drop(first);
        assert_eq!(hub.active(), 1);
        assert_eq!(hub.deliver_local("user-a", &message()), 0);
        assert!(hub.register("user-a").is_ok());
    }

    #[test]
    fn refuses_new_connections_after_shutdown() {
        let hub = RealtimeHub::new(2, 1);
        let receiver = hub.subscribe_shutdown();
        hub.shutdown();
        assert!(*receiver.borrow());
        assert!(hub.register("user-a").is_err());
    }
}
