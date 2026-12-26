// SPDX-FileCopyrightText: 2026 mxcat contributors
// SPDX-License-Identifier: MPL-2.0

mod common;

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use mxcat_runtime::{
    DaemonConfig, DaemonError, DaemonExitReason, EngineCommand, EngineContext, EngineFuture,
    EngineHandler, IpcClient, IpcError, IpcRequest, IpcResult, IpcServerError, JobContext,
    JobEventSender, JobInfo, JobRegistry, JobSpec, ProfileStateStore, StateStore, StopResolution,
    connect_or_start, resolve_stop_selector, try_connect,
};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

fn is_job_accepted(result: IpcResult) -> (String, String, String) {
    match result {
        IpcResult::JobAccepted { job, name, role } => (job, name, role),
        other => panic!("expected JobAccepted, got {other:?}"),
    }
}

async fn status_jobs(client: &mut IpcClient) -> Vec<JobInfo> {
    match client
        .call(IpcRequest::Status { job: None })
        .await
        .expect("status")
    {
        IpcResult::Status { jobs } => jobs,
        other => panic!("expected status, got {other:?}"),
    }
}

async fn job_names(client: &mut IpcClient) -> Vec<String> {
    status_jobs(client)
        .await
        .into_iter()
        .map(|job| job.name)
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t02_concurrent_clients_start_one_daemon_and_run_independent_jobs() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    let engine = Arc::new(MockEngine::new());
    let engine_trait: Arc<dyn mxcat_runtime::EngineHandler> = engine.clone();
    let store = env.store(&paths);
    let cancel = CancellationToken::new();
    type DaemonHandles =
        Arc<Mutex<Vec<JoinHandle<Result<mxcat_runtime::DaemonExitReport, DaemonError>>>>>;
    let handles: DaemonHandles = Arc::new(Mutex::new(Vec::new()));

    let launch = {
        let paths = paths.clone();
        let engine = engine_trait.clone();
        let store = store.clone();
        let cancel = cancel.clone();
        let handles = handles.clone();
        move || {
            let paths = paths.clone();
            let engine = engine.clone();
            let store = store.clone();
            let cancel = cancel.clone();
            let handles = handles.clone();
            async move {
                let config = DaemonConfig::new(paths).expect("config");
                let daemon = mxcat_runtime::Daemon::new(config, engine, store);
                let cancel = cancel.clone();
                let join = tokio::spawn(async move { daemon.run_until(cancel).await });
                handles.lock().unwrap().push(join);
                Ok(())
            }
        }
    };

    let client_task = |index: usize| {
        let paths = paths.clone();
        let launch = launch.clone();
        async move {
            let mut client = connect_or_start(&paths, Duration::from_secs(3), &launch)
                .await
                .expect("connect or start");
            let result = match index {
                0 => {
                    client
                        .call(IpcRequest::Listen {
                            job: listen_request("foo", "127.0.0.1:4096"),
                        })
                        .await
                }
                1 => {
                    client
                        .call(IpcRequest::Connect {
                            job: connect_request("bar", "127.0.0.1:8080"),
                        })
                        .await
                }
                _ => {
                    client
                        .call(IpcRequest::Listen {
                            job: listen_request("baz", "127.0.0.1:4097"),
                        })
                        .await
                }
            }
            .expect("job accepted");
            assert!(is_job_accepted(result).2.len() > 2);
            (client, index)
        }
    };

    let (a, b, c) = tokio::join!(client_task(0), client_task(1), client_task(2));
    let mut client_a = a.0;
    let _client_b = b.0;
    let _client_c = c.0;
    wait_until(|| engine.running_jobs() == 3).await;
    assert_eq!(
        engine.restore_calls(),
        1,
        "only one daemon owns the profile"
    );
    let names: BTreeSet<String> = job_names(&mut client_a).await.into_iter().collect();
    assert_eq!(
        names,
        BTreeSet::from(["foo".to_owned(), "bar".to_owned(), "baz".to_owned()])
    );

    cancel.cancel();
    let spawned: Vec<_> = std::mem::take(&mut *handles.lock().unwrap());
    assert!(!spawned.is_empty());
    let mut running = 0;
    let mut already_running = 0;
    for handle in spawned {
        match handle.await.expect("join") {
            Ok(report) => {
                running += 1;
                assert!(report.socket_removed);
                assert_eq!(report.remaining_tasks, 0);
            }
            Err(DaemonError::AlreadyRunning) => already_running += 1,
            Err(other) => panic!("unexpected daemon error {other:?}"),
        }
    }
    assert_eq!(running, 1);
    assert!(already_running <= 2);
    assert_eq!(engine.restore_calls(), 1);
    wait_until(|| engine.running_jobs() == 0).await;
}

#[tokio::test]
async fn client_disconnect_cancels_connect_job_but_keeps_listener() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    let engine = Arc::new(MockEngine::new());
    let config = DaemonConfig::new(paths.clone()).unwrap();
    let cancel = CancellationToken::new();
    let handle = spawn_daemon(config, engine.clone(), env.store(&paths), cancel.clone()).await;
    let mut owner = ready_client(&paths).await;

    let listen = owner
        .call(IpcRequest::Listen {
            job: listen_request("foo", "127.0.0.1:4096"),
        })
        .await
        .unwrap();
    let (listener_job, _, listener_role) = is_job_accepted(listen);
    assert_eq!(listener_role, "listener");
    let connect = owner
        .call(IpcRequest::Connect {
            job: connect_request("bar", "127.0.0.1:8080"),
        })
        .await
        .unwrap();
    let (_, _, connect_role) = is_job_accepted(connect);
    assert_eq!(connect_role, "connect");
    wait_until(|| engine.running_jobs() == 2).await;
    assert_eq!(job_names(&mut owner).await.len(), 2);

    // Both jobs are owned by the same connection. Dropping it must cancel the
    // connector while leaving the persistent listener alive in status/engine.
    let mut observer = ready_client(&paths).await;
    drop(owner);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let jobs = status_jobs(&mut observer).await;
        if jobs.len() == 1 {
            assert_eq!(jobs[0].job, listener_job);
            assert_eq!(jobs[0].name, "foo");
            assert_eq!(jobs[0].role, "listener");
            break;
        }
        let last_status: Vec<String> = jobs
            .iter()
            .map(|job| format!("{}:{}:{}", job.job, job.name, job.role))
            .collect();
        assert!(
            tokio::time::Instant::now() < deadline,
            "listener did not survive disconnect with connector cancelled: {last_status:?}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    wait_until(|| engine.running_jobs() == 1).await;

    // Attach/detach is available on the surviving listener.
    let attached = observer
        .call(IpcRequest::Attach {
            job: listener_job.clone(),
        })
        .await
        .unwrap();
    assert!(matches!(attached, IpcResult::Attached { .. }));
    let detached = observer
        .call(IpcRequest::Detach {
            job: listener_job.clone(),
        })
        .await
        .unwrap();
    assert!(matches!(detached, IpcResult::Detached { .. }));
    let missing = observer
        .call(IpcRequest::Attach {
            job: "missing".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(missing.code, "NOT_FOUND");

    assert_eq!(job_names(&mut observer).await, vec!["foo".to_owned()]);
    cancel.cancel();
    let report = handle.await.unwrap().unwrap();
    assert_eq!(report.reason, DaemonExitReason::ShutdownRequested);
    assert_eq!(report.stopped_jobs, 1);
    wait_until(|| engine.running_jobs() == 0).await;
}

#[tokio::test(start_paused = true)]
async fn idle_exit_after_60s_fake_clock() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    let engine = Arc::new(MockEngine::new());
    let config = DaemonConfig::new(paths.clone()).unwrap();
    assert_eq!(config.idle_timeout, Duration::from_secs(60));
    let cancel = CancellationToken::new();
    let handle = spawn_daemon(config, engine, env.store(&paths), cancel.clone()).await;

    let mut client = None;
    for _ in 0..1000 {
        assert!(!handle.is_finished(), "daemon exited before becoming ready");
        if let Ok(stream) = IpcClient::connect(&paths.socket_path).await {
            client = Some(stream);
            break;
        }
        tokio::task::yield_now().await;
    }
    let mut client = client.expect("daemon ready");
    let pong = client.call(IpcRequest::Ping).await.expect("ping");
    assert!(matches!(pong, IpcResult::Pong { .. }));
    drop(client);
    // Let the server observe EOF and release the active connection guard
    // before advancing the idle timer.
    for _ in 0..64 {
        tokio::task::yield_now().await;
    }

    tokio::time::advance(Duration::from_secs(60)).await;
    for _ in 0..200 {
        if handle.is_finished() {
            break;
        }
        tokio::task::yield_now().await;
    }
    if !handle.is_finished() {
        tokio::time::advance(Duration::from_secs(1)).await;
    }
    let report = handle.await.unwrap().unwrap();
    assert_eq!(report.reason, DaemonExitReason::IdleTimeout);
    assert_eq!(report.remaining_tasks, 0);
    assert!(!report.shutdown_timed_out);
    assert!(report.socket_removed);
    assert!(!paths.socket_path.exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn short_idle_timeout_keeps_daemon_alive_while_connection_active() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    let engine = Arc::new(MockEngine::new());
    let config = DaemonConfig::new(paths.clone())
        .unwrap()
        .with_idle_timeout(Duration::from_millis(400));
    let cancel = CancellationToken::new();
    let handle = spawn_daemon(config, engine.clone(), env.store(&paths), cancel.clone()).await;
    let mut client = ready_client(&paths).await;
    // Synchronize near the idle deadline, then hold the verified connection
    // well beyond several idle periods.
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(matches!(
        client.call(IpcRequest::Ping).await.expect("ping"),
        IpcResult::Pong { .. }
    ));
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(
        !handle.is_finished(),
        "daemon idle-exited while a verified connection was active"
    );
    assert!(matches!(
        client
            .call(IpcRequest::Status { job: None })
            .await
            .expect("status on active connection"),
        IpcResult::Status { .. }
    ));
    drop(client);
    let report = tokio::time::timeout(Duration::from_secs(3), handle)
        .await
        .expect("daemon did not idle-exit after disconnect")
        .expect("daemon join")
        .expect("daemon result");
    assert_eq!(report.reason, DaemonExitReason::IdleTimeout);
    assert_eq!(report.remaining_tasks, 0);
    assert!(report.socket_removed);
    assert!(!paths.socket_path.exists());
}

#[tokio::test(start_paused = true)]
async fn idle_shutdown_gate_does_not_race_queued_connection_acceptance() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    let engine = Arc::new(MockEngine::new());
    let config = DaemonConfig::new(paths.clone())
        .unwrap()
        .with_idle_timeout(Duration::from_millis(100));
    let cancel = CancellationToken::new();
    let handle = spawn_daemon(config, engine, env.store(&paths), cancel.clone()).await;
    let mut ready = false;
    for _ in 0..1000 {
        if paths.socket_path.exists() {
            ready = true;
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(ready, "daemon socket must become ready");
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    // Queue one accepted connection in the listener backlog without yielding
    // to the accept task, then advance to the idle deadline.
    let queued = std::os::unix::net::UnixStream::connect(&paths.socket_path)
        .expect("queue connection in listener backlog");
    tokio::time::advance(Duration::from_millis(100)).await;
    for _ in 0..64 {
        tokio::task::yield_now().await;
    }
    assert!(
        !handle.is_finished(),
        "idle shutdown must lose the race to an accepted queued connection"
    );
    drop(queued);
    for _ in 0..64 {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(Duration::from_millis(100)).await;
    for _ in 0..256 {
        if handle.is_finished() {
            break;
        }
        tokio::task::yield_now().await;
    }
    if !handle.is_finished() {
        tokio::time::advance(Duration::from_millis(100)).await;
    }
    let report = handle.await.unwrap().unwrap();
    assert_eq!(report.reason, DaemonExitReason::IdleTimeout);
    assert_eq!(report.remaining_tasks, 0);
}

#[tokio::test]
async fn restart_restores_approvals_and_credentials_but_not_sessions() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    {
        let store = ProfileStateStore::open(&paths, Arc::new(FastKeyProvider)).unwrap();
        store
            .save_credentials(&sample_credentials("FIRST-ACCESS-TOKEN"))
            .unwrap();
        store.save_service_policy(&sample_policy("foo")).unwrap();
    }

    let engine1 = Arc::new(MockEngine::new());
    let store1 = env.store(&paths);
    let cancel1 = CancellationToken::new();
    let handle1 = spawn_daemon(
        DaemonConfig::new(paths.clone()).unwrap(),
        engine1.clone(),
        store1,
        cancel1.clone(),
    )
    .await;
    let mut client1 = ready_client(&paths).await;
    assert_eq!(engine1.restore_calls(), 1);
    {
        let data = engine1.data();
        let restored = data.restored.as_ref().expect("restored state");
        assert!(restored.has_credentials());
        assert_eq!(restored.policies.policies.len(), 1);
        assert_eq!(restored.approved_device_count(), 0);
    }
    let trusted = client1
        .call(IpcRequest::Trust {
            device: "PEER1".into(),
        })
        .await
        .unwrap();
    assert!(matches!(trusted, IpcResult::Trusted { .. }));
    client1
        .call(IpcRequest::Listen {
            job: listen_request("foo", "127.0.0.1:4096"),
        })
        .await
        .unwrap();
    wait_until(|| engine1.running_jobs() == 1).await;
    cancel1.cancel();
    let report1 = handle1.await.unwrap().unwrap();
    assert_eq!(report1.remaining_tasks, 0);

    // Reopen from disk: credentials and approvals persist; no session files.
    let reopened = ProfileStateStore::open(&paths, Arc::new(FastKeyProvider)).unwrap();
    let credentials = reopened.load_credentials().unwrap().expect("credentials");
    assert_eq!(credentials.access_token.expose(), "FIRST-ACCESS-TOKEN");
    let approvals = reopened.load_approvals().unwrap();
    assert_eq!(approvals.approved_devices.len(), 1);
    assert_eq!(approvals.approved_devices[0].device_id, "PEER1");
    assert_eq!(reopened.load_service_policies().unwrap().policies.len(), 1);
    let mut files = Vec::new();
    for entry in std::fs::read_dir(&paths.profile_state_dir).unwrap() {
        files.push(entry.unwrap().file_name().to_string_lossy().into_owned());
    }
    files.sort();
    assert!(
        files
            .iter()
            .all(|name| !name.contains("session") && !name.contains("job"))
    );
    assert!(files.contains(&"credentials.enc".to_owned()));
    assert!(files.contains(&"approvals.json".to_owned()));

    let engine2 = Arc::new(MockEngine::new());
    let store2 = env.store(&paths);
    let cancel2 = CancellationToken::new();
    let handle2 = spawn_daemon(
        DaemonConfig::new(paths.clone()).unwrap(),
        engine2.clone(),
        store2,
        cancel2.clone(),
    )
    .await;
    let mut client2 = ready_client(&paths).await;
    assert_eq!(engine2.restore_calls(), 1);
    {
        let data = engine2.data();
        let restored = data.restored.as_ref().expect("restored state");
        assert!(restored.has_credentials());
        assert_eq!(restored.approved_device_count(), 1);
        assert_eq!(restored.policies.policies.len(), 1);
    }
    let status = client2
        .call(IpcRequest::Status { job: None })
        .await
        .unwrap();
    match status {
        IpcResult::Status { jobs } => assert!(jobs.is_empty(), "no stale jobs restored"),
        other => panic!("expected status, got {other:?}"),
    }
    cancel2.cancel();
    let report2 = handle2.await.unwrap().unwrap();
    assert_eq!(report2.remaining_tasks, 0);
}

#[tokio::test]
async fn profile_isolation_and_invalid_profile_names() {
    let env = TestEnv::new();
    for bad in ["", ".", "..", "../evil", "a/b", "has space", ".hidden", "x"] {
        if bad == "x" {
            assert!(env.env.resolve(bad).is_ok());
        } else {
            assert!(env.env.resolve(bad).is_err(), "profile {bad:?} must fail");
        }
    }
    let too_long = "a".repeat(64);
    assert!(env.env.resolve(&too_long).is_err());

    let paths_a = env.paths("alpha");
    let paths_b = env.paths("beta");
    assert_ne!(paths_a.socket_path, paths_b.socket_path);
    assert_ne!(paths_a.profile_state_dir, paths_b.profile_state_dir);

    let engine_a = Arc::new(MockEngine::new());
    let engine_b = Arc::new(MockEngine::new());
    let store_a = env.store(&paths_a);
    let store_b = env.store(&paths_b);
    let cancel_a = CancellationToken::new();
    let cancel_b = CancellationToken::new();
    let handle_a = spawn_daemon(
        DaemonConfig::new(paths_a.clone()).unwrap(),
        engine_a.clone(),
        store_a,
        cancel_a.clone(),
    )
    .await;
    let handle_b = spawn_daemon(
        DaemonConfig::new(paths_b.clone()).unwrap(),
        engine_b.clone(),
        store_b,
        cancel_b.clone(),
    )
    .await;
    let mut client_a = ready_client(&paths_a).await;
    let mut client_b = ready_client(&paths_b).await;
    client_a
        .call(IpcRequest::Listen {
            job: listen_request("foo", "127.0.0.1:4096"),
        })
        .await
        .unwrap();
    client_b
        .call(IpcRequest::Listen {
            job: listen_request("foo", "127.0.0.1:4096"),
        })
        .await
        .unwrap();
    wait_until(|| engine_a.running_jobs() == 1 && engine_b.running_jobs() == 1).await;
    assert_eq!(job_names(&mut client_a).await, vec!["foo".to_owned()]);
    assert_eq!(job_names(&mut client_b).await, vec!["foo".to_owned()]);

    let stopped = client_a
        .call(IpcRequest::Stop {
            selector: stop_by_name("foo"),
        })
        .await
        .unwrap();
    assert!(matches!(stopped, IpcResult::Stopped { .. }));
    assert!(job_names(&mut client_a).await.is_empty());
    assert_eq!(job_names(&mut client_b).await, vec!["foo".to_owned()]);
    wait_until(|| engine_a.running_jobs() == 0).await;
    assert_eq!(engine_a.running_jobs(), 0);
    wait_until(|| engine_b.running_jobs() == 1).await;
    assert_eq!(engine_b.running_jobs(), 1);

    cancel_a.cancel();
    cancel_b.cancel();
    assert_eq!(handle_a.await.unwrap().unwrap().remaining_tasks, 0);
    assert_eq!(handle_b.await.unwrap().unwrap().remaining_tasks, 0);
}

#[tokio::test]
async fn stop_selector_ambiguity_hook_and_exact_semantics() {
    let jobs = [("l1", "foo"), ("c2", "foo"), ("l3", "bar")];
    assert_eq!(
        resolve_stop_selector(jobs, &stop_by_name("foo")),
        StopResolution::Ambiguous(vec!["c2".into(), "l1".into()])
    );
    assert_eq!(
        resolve_stop_selector(jobs, &stop_by_name("bar")),
        StopResolution::Unique("l3".into())
    );
    assert_eq!(
        resolve_stop_selector(jobs, &stop_by_name("missing")),
        StopResolution::NotFound
    );
    assert_eq!(
        resolve_stop_selector(jobs, &stop_by_job("c2")),
        StopResolution::Unique("c2".into())
    );
    assert_eq!(
        resolve_stop_selector(jobs, &stop_by_job("nope")),
        StopResolution::NotFound
    );

    let mut registry = JobRegistry::new_allow_duplicate_names_for_test();
    let l1 = registry
        .register_for_test(&JobSpec::Listen(listen_request("foo", "127.0.0.1:4096")), 1)
        .unwrap();
    let c2 = registry
        .register_for_test(
            &JobSpec::Connect(connect_request("foo", "127.0.0.1:8080")),
            2,
        )
        .unwrap();
    let error = registry.stop_by_selector(&stop_by_name("foo")).unwrap_err();
    assert_eq!(error.code, "AMBIGUOUS_JOB");
    assert_eq!(error.exit_code(), 5);
    assert!(error.message.contains(&l1) && error.message.contains(&c2));
    assert_eq!(registry.len(), 2);
    assert_eq!(registry.stop_by_selector(&stop_by_job(&c2)).unwrap(), c2);
    assert_eq!(registry.stop_by_selector(&stop_by_name("foo")).unwrap(), l1);
    assert!(registry.is_empty());
    assert_eq!(
        registry
            .stop_by_selector(&stop_by_name("foo"))
            .unwrap_err()
            .code,
        "NOT_FOUND"
    );

    // Daemon rejects duplicate names normally and maps missing selectors.
    let env = TestEnv::new();
    let paths = env.paths("default");
    let engine = Arc::new(MockEngine::new());
    let cancel = CancellationToken::new();
    let handle = spawn_daemon(
        DaemonConfig::new(paths.clone()).unwrap(),
        engine.clone(),
        env.store(&paths),
        cancel.clone(),
    )
    .await;
    let mut client = ready_client(&paths).await;
    client
        .call(IpcRequest::Listen {
            job: listen_request("foo", "127.0.0.1:4096"),
        })
        .await
        .unwrap();
    let duplicate = client
        .call(IpcRequest::Listen {
            job: listen_request("foo", "127.0.0.1:4096"),
        })
        .await
        .unwrap_err();
    assert_eq!(duplicate.code, "INVALID_REQUEST");
    let missing = client
        .call(IpcRequest::Stop {
            selector: stop_by_name("nope"),
        })
        .await
        .unwrap_err();
    assert_eq!(missing.code, "NOT_FOUND");
    let stopped = client
        .call(IpcRequest::Stop {
            selector: stop_by_job("l1"),
        })
        .await
        .unwrap();
    assert!(matches!(stopped, IpcResult::Stopped { .. }));
    let second = client
        .call(IpcRequest::Stop {
            selector: stop_by_job("l1"),
        })
        .await
        .unwrap_err();
    assert_eq!(second.code, "NOT_FOUND");
    cancel.cancel();
    assert_eq!(handle.await.unwrap().unwrap().remaining_tasks, 0);
}

struct PendingShutdownEngine {
    entered: Arc<tokio::sync::Semaphore>,
}

impl EngineHandler for PendingShutdownEngine {
    fn handle_command<'a>(
        &'a self,
        _ctx: &'a EngineContext,
        _command: EngineCommand,
    ) -> EngineFuture<'a, Result<IpcResult, IpcError>> {
        Box::pin(async { Err(IpcError::invalid_request("unused")) })
    }

    fn start_job<'a>(
        &'a self,
        _ctx: &'a EngineContext,
        _job: JobContext,
        _spec: JobSpec,
        _cancel: CancellationToken,
        _events: JobEventSender,
    ) -> EngineFuture<'a, Result<(), IpcError>> {
        Box::pin(async { Ok(()) })
    }

    fn shutdown<'a>(&'a self) -> EngineFuture<'a, ()> {
        Box::pin(async move {
            self.entered.add_permits(1);
            std::future::pending::<()>().await;
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_engine_shutdown_is_bounded_and_cleans_up() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    let entered = Arc::new(tokio::sync::Semaphore::new(0));
    let engine: Arc<dyn EngineHandler> = Arc::new(PendingShutdownEngine {
        entered: entered.clone(),
    });
    let mut config = DaemonConfig::new(paths.clone()).unwrap();
    config.shutdown_timeout = Duration::from_millis(150);
    let cancel = CancellationToken::new();
    let handle = spawn_daemon(config, engine, env.store(&paths), cancel.clone()).await;
    let client = ready_client(&paths).await;
    drop(client);
    tokio::task::yield_now().await;
    let started = tokio::time::Instant::now();
    cancel.cancel();
    let report = tokio::time::timeout(Duration::from_secs(1), handle)
        .await
        .expect("daemon shutdown must be bounded by shutdown_timeout")
        .expect("daemon join")
        .expect("daemon result");
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(
        report.shutdown_timed_out,
        "pending engine shutdown must be reported as timed out"
    );
    assert!(report.socket_removed);
    assert!(!paths.socket_path.exists());
    assert_eq!(report.remaining_tasks, 0);
    assert!(
        entered.try_acquire().is_ok(),
        "engine shutdown must have been polled"
    );
}

#[tokio::test]
async fn shutdown_cleanup_has_no_leaked_tasks_or_socket() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    let engine = Arc::new(MockEngine::new());
    let cancel = CancellationToken::new();
    let handle = spawn_daemon(
        DaemonConfig::new(paths.clone()).unwrap(),
        engine.clone(),
        env.store(&paths),
        cancel.clone(),
    )
    .await;
    let mut client_listen = ready_client(&paths).await;
    let listen = client_listen
        .call(IpcRequest::Listen {
            job: listen_request("foo", "127.0.0.1:4096"),
        })
        .await
        .unwrap();
    let (listener_job, _, _) = is_job_accepted(listen);
    let mut client_connect = ready_client(&paths).await;
    client_connect
        .call(IpcRequest::Connect {
            job: connect_request("bar", "127.0.0.1:8080"),
        })
        .await
        .unwrap();
    let mut observer = ready_client(&paths).await;
    observer
        .call(IpcRequest::Attach { job: listener_job })
        .await
        .unwrap();
    wait_until(|| engine.running_jobs() == 2).await;

    cancel.cancel();
    let report = tokio::time::timeout(Duration::from_secs(3), handle)
        .await
        .expect("daemon shutdown timeout")
        .unwrap()
        .unwrap();
    assert_eq!(report.remaining_tasks, 0);
    assert!(!report.shutdown_timed_out);
    assert!(report.socket_removed);
    assert_eq!(
        report.stopped_jobs, 2,
        "both registered jobs must be cancelled by daemon shutdown"
    );
    assert_ne!(report.reason, DaemonExitReason::IdleTimeout);
    assert!(!paths.socket_path.exists());
    assert_eq!(engine.data().shutdown_calls, 1);
    wait_until(|| engine.running_jobs() == 0).await;
    assert!(try_connect(&paths).await.is_err());
}

#[tokio::test]
async fn daemon_replaces_stale_socket_on_start() {
    use std::os::unix::fs::FileTypeExt;
    use std::os::unix::net::UnixListener as StdUnixListener;

    let env = TestEnv::new();
    let paths = env.paths("default");
    paths.prepare_runtime().unwrap();
    {
        let stale = StdUnixListener::bind(&paths.socket_path).unwrap();
        set_mode(&paths.socket_path, 0o666);
        drop(stale);
    }
    assert!(
        std::fs::symlink_metadata(&paths.socket_path)
            .unwrap()
            .file_type()
            .is_socket()
    );
    let engine = Arc::new(MockEngine::new());
    let cancel = CancellationToken::new();
    let handle = spawn_daemon(
        DaemonConfig::new(paths.clone()).unwrap(),
        engine,
        env.store(&paths),
        cancel.clone(),
    )
    .await;
    let mut client = ready_client(&paths).await;
    let pong = client.call(IpcRequest::Ping).await.unwrap();
    assert!(matches!(pong, IpcResult::Pong { .. }));
    assert_eq!(file_mode(&paths.socket_path), 0o600);
    cancel.cancel();
    let report = handle.await.unwrap().unwrap();
    assert_eq!(report.remaining_tasks, 0);
    assert!(report.socket_removed);
    assert!(!paths.socket_path.exists());
}

#[tokio::test]
async fn daemon_cleanup_does_not_unlink_regular_file_at_socket_path() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    let engine = Arc::new(MockEngine::new());
    let cancel = CancellationToken::new();
    let handle = spawn_daemon(
        DaemonConfig::new(paths.clone()).unwrap(),
        engine,
        env.store(&paths),
        cancel.clone(),
    )
    .await;
    let mut client = ready_client(&paths).await;
    let pong = client.call(IpcRequest::Ping).await.unwrap();
    assert!(matches!(pong, IpcResult::Pong { .. }));
    drop(client);
    std::fs::remove_file(&paths.socket_path).unwrap();
    std::fs::write(&paths.socket_path, b"not a socket").unwrap();
    cancel.cancel();
    let report = handle.await.unwrap().unwrap();
    assert!(!report.socket_removed);
    assert_eq!(std::fs::read(&paths.socket_path).unwrap(), b"not a socket");
}

#[tokio::test]
async fn account_binding_and_logout_keep_policy_and_approvals() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    {
        let store = ProfileStateStore::open(&paths, Arc::new(FastKeyProvider)).unwrap();
        store
            .save_credentials(&sample_credentials("LOGOUT-TOKEN"))
            .unwrap();
        store.save_approvals(&sample_approvals()).unwrap();
        store.save_service_policy(&sample_policy("foo")).unwrap();
    }
    let engine = Arc::new(MockEngine::new());
    let cancel = CancellationToken::new();
    let handle = spawn_daemon(
        DaemonConfig::new(paths.clone()).unwrap(),
        engine.clone(),
        env.store(&paths),
        cancel.clone(),
    )
    .await;
    let mut client_a = ready_client(&paths).await;
    let mismatch = client_a
        .call(IpcRequest::Login {
            user: "@other:example.org".into(),
            homeserver: None,
            passphrase: None,
            strict_isolation: false,
            device_name: None,
        })
        .await
        .unwrap_err();
    assert_eq!(mismatch.code, "ACCOUNT_MISMATCH");
    assert_eq!(mismatch.exit_code(), 2);
    let same = client_a
        .call(IpcRequest::Login {
            user: "@test:example.org".into(),
            homeserver: None,
            passphrase: None,
            strict_isolation: false,
            device_name: None,
        })
        .await
        .unwrap();
    assert!(matches!(same, IpcResult::LoginStarted { .. }));
    client_a
        .call(IpcRequest::Listen {
            job: listen_request("foo", "127.0.0.1:4096"),
        })
        .await
        .unwrap();
    client_a
        .call(IpcRequest::Connect {
            job: connect_request("bar", "127.0.0.1:8080"),
        })
        .await
        .unwrap();
    wait_until(|| engine.running_jobs() == 2).await;

    // Logout from a different connection must cancel jobs owned by client A.
    let mut client_b = ready_client(&paths).await;
    let logout = client_b.call(IpcRequest::Logout).await.unwrap();
    match logout {
        IpcResult::LoggedOut {
            remote_invalidation_incomplete,
        } => assert!(remote_invalidation_incomplete),
        other => panic!("expected LoggedOut, got {other:?}"),
    }
    wait_until(|| engine.running_jobs() == 0).await;
    assert!(job_names(&mut client_a).await.is_empty());
    assert!(job_names(&mut client_b).await.is_empty());

    let reopened = ProfileStateStore::open(&paths, Arc::new(FastKeyProvider)).unwrap();
    assert!(reopened.load_credentials().unwrap().is_none());
    assert_eq!(reopened.load_approvals().unwrap().approved_devices.len(), 1);
    assert_eq!(reopened.load_service_policies().unwrap().policies.len(), 1);
    cancel.cancel();
    assert_eq!(handle.await.unwrap().unwrap().remaining_tasks, 0);
}

#[tokio::test]
async fn logout_does_not_delete_credentials_saved_after_engine_logout() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    {
        let store = ProfileStateStore::open(&paths, Arc::new(FastKeyProvider)).unwrap();
        store
            .save_credentials(&sample_credentials("OLD-LOGOUT-TOKEN"))
            .unwrap();
    }
    let base = env.store(&paths);
    let engine = Arc::new(MockEngine::new());
    engine.set_logout_replacement(sample_credentials("NEW-FRESH-TOKEN"));
    let cancel = CancellationToken::new();
    let handle = spawn_daemon(
        DaemonConfig::new(paths.clone()).unwrap(),
        engine.clone(),
        base.clone(),
        cancel.clone(),
    )
    .await;
    let mut client = ready_client(&paths).await;
    let logout = client
        .call(IpcRequest::Logout)
        .await
        .expect("logout with fresh login replacement");
    assert!(matches!(logout, IpcResult::LoggedOut { .. }));
    let stored = base
        .load_credentials()
        .unwrap()
        .expect("fresh credentials saved after engine logout must survive");
    assert_eq!(stored.access_token.expose(), "NEW-FRESH-TOKEN");
    assert!(
        base.credentials_revoked_reason().unwrap().is_none(),
        "daemon must not run a second delete or write a revocation marker"
    );
    assert!(base.approval_poison_reason().unwrap().is_none());
    assert!(!paths.profile_state_dir.join("credentials.revoked").exists());
    cancel.cancel();
    let report = handle.await.unwrap().unwrap();
    assert_eq!(report.remaining_tasks, 0);
    let _ = (engine, env);
}

#[tokio::test]
async fn connect_helpers_propagate_permanent_socket_errors_without_retrying() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    paths.prepare_runtime().unwrap();
    std::fs::write(&paths.socket_path, b"not a socket").unwrap();

    let started = std::time::Instant::now();
    let error = mxcat_runtime::wait_for_ready(&paths, Duration::from_secs(2))
        .await
        .expect_err("non-socket path must fail immediately");
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "permanent socket error was retried until timeout"
    );
    match &error {
        DaemonError::Ipc(ipc) => {
            assert_eq!(ipc.code, "IPC_FAILURE");
            assert!(!ipc.retryable);
            assert!(ipc.message.contains("not a socket"), "{ipc:?}");
        }
        other => panic!("expected propagated IPC error, got {other:?}"),
    }

    let called = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let called_in = called.clone();
    let error = connect_or_start(&paths, Duration::from_secs(2), || {
        let called_in = called_in.clone();
        async move {
            called_in.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
    })
    .await
    .expect_err("non-socket path must fail before starting a daemon");
    assert!(
        !called.load(std::sync::atomic::Ordering::SeqCst),
        "permanent socket error must not invoke start"
    );
    assert!(matches!(error, DaemonError::Ipc(_)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_cancellation_wins_while_connections_are_continuously_acceptable() {
    let env = TestEnv::new();
    let paths = env.paths("default");
    let engine = Arc::new(MockEngine::new());
    let cancel = CancellationToken::new();
    let handle = spawn_daemon(
        DaemonConfig::new(paths.clone()).unwrap(),
        engine.clone(),
        env.store(&paths),
        cancel.clone(),
    )
    .await;
    drop(ready_client(&paths).await);
    tokio::task::yield_now().await;
    let stop = Arc::new(AtomicBool::new(false));
    let socket_path = paths.socket_path.clone();
    let flood_stop = stop.clone();
    let flood = std::thread::spawn(move || {
        let mut held = Vec::new();
        while !flood_stop.load(Ordering::Relaxed) {
            match std::os::unix::net::UnixStream::connect(&socket_path) {
                Ok(stream) => {
                    held.push(stream);
                    if held.len() > 64 {
                        held.remove(0);
                    }
                }
                Err(_) => std::thread::yield_now(),
            }
        }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    cancel.cancel();
    let result = tokio::time::timeout(Duration::from_secs(1), handle).await;
    stop.store(true, Ordering::Relaxed);
    flood.join().expect("flood thread join");
    let report = result
        .expect("cancellation must win while connections keep arriving")
        .expect("daemon join")
        .expect("daemon result");
    assert!(report.socket_removed);
    assert!(!paths.socket_path.exists());
    assert_eq!(report.remaining_tasks, 0);
}

#[tokio::test]
async fn daemon_shuts_down_engine_when_socket_bind_fails_after_restore() {
    use std::os::unix::net::UnixListener as StdUnixListener;

    let env = TestEnv::new();
    let paths = env.paths("default");
    paths.prepare_runtime().unwrap();
    let prebound = StdUnixListener::bind(&paths.socket_path).unwrap();
    set_mode(&paths.socket_path, 0o600);
    let engine = Arc::new(MockEngine::new());
    let engine_trait: Arc<dyn EngineHandler> = engine.clone();
    let daemon = mxcat_runtime::Daemon::new(
        DaemonConfig::new(paths.clone()).unwrap(),
        engine_trait,
        env.store(&paths),
    );
    let error = daemon
        .run_until(CancellationToken::new())
        .await
        .expect_err("prebound live socket must fail bind");
    assert!(matches!(
        error,
        DaemonError::Socket(IpcServerError::ExistingPath)
    ));
    assert_eq!(engine.restore_calls(), 1);
    assert_eq!(engine.data().shutdown_calls, 1);
    drop(prebound);
}
