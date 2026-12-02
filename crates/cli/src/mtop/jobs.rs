use std::{
    path::PathBuf,
    sync::mpsc::{self, Receiver, Sender, TryRecvError},
    thread,
    time::{Duration, Instant},
};

use macluster_core::storage::ReadOnlyJobStore;
use macluster_protocol::types::JobRecord;

pub struct JobUpdate {
    pub jobs: Vec<JobRecord>,
    pub error: Option<String>,
    pub sampled_at: Instant,
}

pub struct JobPoller {
    updates: Receiver<JobUpdate>,
    stop: Sender<()>,
}

const ACTIVE_JOB_POLL_INTERVAL: Duration = Duration::from_millis(500);
const IDLE_JOB_POLL_INTERVAL: Duration = Duration::from_secs(2);

impl JobPoller {
    pub fn spawn(state_dir: PathBuf) -> Self {
        let (updates_tx, updates) = mpsc::channel();
        let (stop, stop_rx) = mpsc::channel();
        thread::spawn(move || {
            let mut store = None;
            let mut next_open = Instant::now();
            let mut last_snapshot: Option<Result<Vec<JobRecord>, String>> = None;
            loop {
                let mut has_active_jobs = false;
                if store.is_none() && Instant::now() >= next_open {
                    match ReadOnlyJobStore::open(&state_dir) {
                        Ok(opened) => store = Some(opened),
                        Err(error) => {
                            let message = error.to_string();
                            let current = Err(message.clone());
                            if last_snapshot.as_ref() != Some(&current) {
                                let _ = updates_tx.send(JobUpdate {
                                    jobs: Vec::new(),
                                    error: Some(message),
                                    sampled_at: Instant::now(),
                                });
                                last_snapshot = Some(current);
                            }
                            next_open = Instant::now() + Duration::from_secs(2);
                        }
                    }
                }
                let mut reopen = false;
                if let Some(opened) = &store {
                    match opened.list_monitor_jobs() {
                        Ok(jobs) => {
                            has_active_jobs = !jobs.is_empty();
                            let current = Ok(jobs);
                            if last_snapshot.as_ref() != Some(&current) {
                                let jobs = match &current {
                                    Ok(jobs) => jobs.clone(),
                                    Err(_) => Vec::new(),
                                };
                                let _ = updates_tx.send(JobUpdate {
                                    jobs,
                                    error: None,
                                    sampled_at: Instant::now(),
                                });
                                last_snapshot = Some(current);
                            }
                        }
                        Err(error) => {
                            let message = error.to_string();
                            let current = Err(message.clone());
                            if last_snapshot.as_ref() != Some(&current) {
                                let _ = updates_tx.send(JobUpdate {
                                    jobs: Vec::new(),
                                    error: Some(message),
                                    sampled_at: Instant::now(),
                                });
                                last_snapshot = Some(current);
                            }
                            reopen = true;
                        }
                    }
                }
                if reopen {
                    store = None;
                    next_open = Instant::now() + Duration::from_secs(2);
                }
                let poll_interval = if has_active_jobs {
                    ACTIVE_JOB_POLL_INTERVAL
                } else {
                    IDLE_JOB_POLL_INTERVAL
                };
                if stop_rx.recv_timeout(poll_interval).is_ok() {
                    return;
                }
            }
        });
        Self { updates, stop }
    }

    pub fn poll(&self) -> Option<JobUpdate> {
        let mut latest = None;
        loop {
            match self.updates.try_recv() {
                Ok(update) => latest = Some(update),
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => return latest,
            }
        }
    }
}

impl Drop for JobPoller {
    fn drop(&mut self) {
        let _ = self.stop.send(());
    }
}
