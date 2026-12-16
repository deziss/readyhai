#[cfg(test)]
mod tests {
    use crate::serve::queue::{
        ActorKind, EnqueueTaskInput, QueueError, ReorderDirection, ReorderRequest, SectionId,
        SectionQueueManager, TaskStatus,
    };
    use serde_json::json;
    use std::path::PathBuf;

    fn temp_data(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "readyhai-queue-test-{}-{}-{}",
            name,
            std::process::id(),
            rand::random::<u32>()
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn enqueue_multiple_and_reorder_persists_sequence() {
        let dir = temp_data("reorder");
        let qm = SectionQueueManager::new(dir.clone());

        let t1 = qm
            .enqueue(
                SectionId::UiUx,
                EnqueueTaskInput {
                    title: Some("Task 1".into()),
                    target: "https://a.example".into(),
                    kind: None,
                    payload: json!({}),
                    simultaneous: false,
                    actor: None,
                },
                ActorKind::User,
            )
            .unwrap();
        let t2 = qm
            .enqueue(
                SectionId::UiUx,
                EnqueueTaskInput {
                    title: Some("Task 2".into()),
                    target: "https://b.example".into(),
                    kind: None,
                    payload: json!({}),
                    simultaneous: false,
                    actor: None,
                },
                ActorKind::User,
            )
            .unwrap();
        let t3 = qm
            .enqueue(
                SectionId::UiUx,
                EnqueueTaskInput {
                    title: Some("Task 3".into()),
                    target: "https://c.example".into(),
                    kind: None,
                    payload: json!({}),
                    simultaneous: false,
                    actor: None,
                },
                ActorKind::User,
            )
            .unwrap();

        assert_eq!(t1.sequence, 1);
        assert_eq!(t2.sequence, 2);
        assert_eq!(t3.sequence, 3);

        // Move T3 to top -> [T3, T1, T2]
        let reordered = qm
            .reorder(
                SectionId::UiUx,
                ReorderRequest::Move {
                    task_id: t3.id.clone(),
                    direction: ReorderDirection::Top,
                },
            )
            .unwrap();
        assert_eq!(
            reordered.iter().map(|t| t.id.as_str()).collect::<Vec<_>>(),
            vec![t3.id.as_str(), t1.id.as_str(), t2.id.as_str()]
        );
        assert_eq!(
            reordered.iter().map(|t| t.sequence).collect::<Vec<_>>(),
            vec![1, 2, 3]
        );

        // Move T2 up -> [T3, T2, T1]
        let reordered2 = qm
            .reorder(
                SectionId::UiUx,
                ReorderRequest::Move {
                    task_id: t2.id.clone(),
                    direction: ReorderDirection::Up,
                },
            )
            .unwrap();
        assert_eq!(
            reordered2.iter().map(|t| t.id.as_str()).collect::<Vec<_>>(),
            vec![t3.id.as_str(), t2.id.as_str(), t1.id.as_str()]
        );

        // Reload from disk verifies persistence.
        let reloaded = SectionQueueManager::new(dir);
        let snap = reloaded.snapshot(SectionId::UiUx);
        assert_eq!(
            snap.queue.iter().map(|t| t.id.as_str()).collect::<Vec<_>>(),
            vec![t3.id.as_str(), t2.id.as_str(), t1.id.as_str()]
        );
    }

    #[test]
    fn section_history_and_reports_are_isolated() {
        let dir = temp_data("reports");
        let qm = SectionQueueManager::new(dir);

        let net = qm
            .enqueue(
                SectionId::NetworkLab,
                EnqueueTaskInput {
                    title: Some("Regress probe".into()),
                    target: "https://api.example".into(),
                    kind: Some("network_regress".into()),
                    payload: json!({}),
                    simultaneous: false,
                    actor: None,
                },
                ActorKind::User,
            )
            .unwrap();
        let claimed = qm
            .claim_next_queued(ActorKind::User, Some(SectionId::NetworkLab))
            .unwrap();
        assert_eq!(claimed.id, net.id);

        qm.finish_task(
            SectionId::NetworkLab,
            &net.id,
            TaskStatus::Done,
            None,
            Some("PASS".into()),
            Some("10/10 passed".into()),
            None,
            Some(json!({"p95_ms": 42})),
        );

        assert_eq!(qm.snapshot(SectionId::NetworkLab).history.len(), 1);
        assert!(qm.snapshot(SectionId::Vulns).history.is_empty());

        let (ct_json, bytes_json) = qm
            .render_report(SectionId::NetworkLab, &net.id, "json")
            .unwrap();
        assert_eq!(ct_json, "application/json");
        assert!(String::from_utf8_lossy(&bytes_json).contains("\"p95_ms\": 42"));

        let (ct_html, bytes_html) = qm
            .render_report(SectionId::NetworkLab, &net.id, "html")
            .unwrap();
        assert!(ct_html.starts_with("text/html"));
        assert!(String::from_utf8_lossy(&bytes_html).contains("Network lab Task Report"));

        let (ct_md, bytes_md) = qm
            .render_report(SectionId::NetworkLab, &net.id, "md")
            .unwrap();
        assert!(ct_md.starts_with("text/markdown"));
        assert!(String::from_utf8_lossy(&bytes_md).contains("10/10 passed"));

        assert!(matches!(
            qm.render_report(SectionId::Vulns, &net.id, "json"),
            Err(QueueError::NotFound(_))
        ));
    }

    #[test]
    fn only_agents_can_access_all_sections_simultaneously() {
        let dir = temp_data("policy");
        let qm = SectionQueueManager::new(dir);

        // User attempting simultaneous execution -> 403 Forbidden.
        let err = qm
            .enqueue(
                SectionId::Scans,
                EnqueueTaskInput {
                    title: None,
                    target: "https://a.example".into(),
                    kind: None,
                    payload: json!({}),
                    simultaneous: true,
                    actor: None,
                },
                ActorKind::User,
            )
            .unwrap_err();
        assert!(matches!(err, QueueError::Forbidden(_)));

        // User attempting to spoof actor=Agent -> 403 Forbidden.
        let err2 = qm
            .enqueue(
                SectionId::Scans,
                EnqueueTaskInput {
                    title: None,
                    target: "https://a.example".into(),
                    kind: None,
                    payload: json!({}),
                    simultaneous: false,
                    actor: Some(ActorKind::Agent),
                },
                ActorKind::User,
            )
            .unwrap_err();
        assert!(matches!(err2, QueueError::Forbidden(_)));

        // Agent can enqueue & run across multiple sections simultaneously.
        let a1 = qm
            .enqueue(
                SectionId::UiUx,
                EnqueueTaskInput {
                    title: None,
                    target: "https://a.example".into(),
                    kind: None,
                    payload: json!({}),
                    simultaneous: true,
                    actor: Some(ActorKind::Agent),
                },
                ActorKind::Agent,
            )
            .unwrap();
        let a2 = qm
            .enqueue(
                SectionId::NetworkLab,
                EnqueueTaskInput {
                    title: None,
                    target: "https://a.example".into(),
                    kind: None,
                    payload: json!({}),
                    simultaneous: true,
                    actor: Some(ActorKind::Agent),
                },
                ActorKind::Agent,
            )
            .unwrap();

        let c1 = qm
            .claim_next_queued(ActorKind::Agent, Some(SectionId::UiUx))
            .unwrap();
        let c2 = qm
            .claim_next_queued(ActorKind::Agent, Some(SectionId::NetworkLab))
            .unwrap();
        assert_eq!(c1.id, a1.id);
        assert_eq!(c2.id, a2.id);

        let policy = qm.policy_status();
        assert_eq!(
            policy.active_agent_sections,
            vec![SectionId::NetworkLab, SectionId::UiUx]
        );
    }

    #[test]
    fn paused_section_skips_claiming_and_set_position_moves_task() {
        let dir = temp_data("pause-pos");
        let qm = SectionQueueManager::new(dir);

        let t1 = qm
            .enqueue(
                SectionId::Scans,
                EnqueueTaskInput {
                    title: Some("S1".into()),
                    target: "https://s1.example".into(),
                    kind: None,
                    payload: json!({}),
                    simultaneous: false,
                    actor: None,
                },
                ActorKind::User,
            )
            .unwrap();
        let t2 = qm
            .enqueue(
                SectionId::Scans,
                EnqueueTaskInput {
                    title: Some("S2".into()),
                    target: "https://s2.example".into(),
                    kind: None,
                    payload: json!({}),
                    simultaneous: false,
                    actor: None,
                },
                ActorKind::User,
            )
            .unwrap();
        let t3 = qm
            .enqueue(
                SectionId::Scans,
                EnqueueTaskInput {
                    title: Some("S3".into()),
                    target: "https://s3.example".into(),
                    kind: None,
                    payload: json!({}),
                    simultaneous: false,
                    actor: None,
                },
                ActorKind::User,
            )
            .unwrap();

        let moved = qm
            .reorder(
                SectionId::Scans,
                ReorderRequest::SetPosition {
                    task_id: t1.id.clone(),
                    position: 3,
                },
            )
            .unwrap();
        assert_eq!(
            moved.iter().map(|t| t.id.as_str()).collect::<Vec<_>>(),
            vec![t2.id.as_str(), t3.id.as_str(), t1.id.as_str()]
        );

        qm.set_paused(SectionId::Scans, true);
        assert!(qm.snapshot(SectionId::Scans).paused);
        assert!(
            qm.claim_next_queued(ActorKind::User, Some(SectionId::Scans))
                .is_none()
        );

        qm.set_paused(SectionId::Scans, false);
        let claimed = qm
            .claim_next_queued(ActorKind::User, Some(SectionId::Scans))
            .unwrap();
        assert_eq!(claimed.id, t2.id);
    }

    #[test]
    fn http_enforces_user_section_isolation_and_agent_master_control() {
        use axum::http::Method;
        use sha2::{Digest, Sha256};
        use std::collections::HashSet;
        use std::sync::{Arc, Mutex};
        use tokio::sync::{Semaphore, mpsc};

        let dir = temp_data("http-policy");
        let qm = SectionQueueManager::new(dir);
        let (tx, _rx) = mpsc::channel(4);
        let token = "test-token-0123456789abcdef";
        let app = Arc::new(crate::serve::types::App {
            token_digest: Sha256::digest(token.as_bytes()).into(),
            principal: "qa-lead".into(),
            rbac: crate::serve::rbac::Rbac {
                enabled: false,
                keys: vec![],
            },
            tx,
            allowed_roots: vec![],
            scope: None,
            plugins: None,
            active: Mutex::new(HashSet::new()),
            probes: Arc::new(Semaphore::new(4)),
            section_queue: qm,
            toolbox: crate::toolbox::TaskQueue::new(
                std::env::temp_dir().join("rh-queue-tests-toolbox"),
            ),
            governor: crate::engine::governor::shared(),
            jobs: crate::serve::hub::JobStore::new(
                std::env::temp_dir().join(format!("rh-hub-{:08x}", rand::random::<u32>())),
            ),
        });

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let listener = rt
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let router = crate::serve::router::build_router(app);
        rt.spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        let base = format!("http://{addr}");
        let c = reqwest::blocking::Client::builder()
            .no_proxy()
            .build()
            .unwrap();
        let auth = format!("Bearer {token}");

        // 1. User cannot inspect global /api/sections/queues -> 403
        let r_user_overview = c
            .get(format!("{base}/api/sections/queues"))
            .header("authorization", &auth)
            .send()
            .unwrap();
        assert_eq!(r_user_overview.status().as_u16(), 403);

        // 2. User with mismatched X-ReadyHai-Section header -> 403
        let r_mismatch = c
            .request(Method::POST, format!("{base}/api/sections/scans/tasks"))
            .header("authorization", &auth)
            .header("x-readyhai-section", "ui_ux")
            .json(&json!({"target": "https://a.example"}))
            .send()
            .unwrap();
        assert_eq!(r_mismatch.status().as_u16(), 403);

        // 3. Agent master control can inspect all 5 sections and enqueue/pause in any section
        let r_agent_ov = c
            .get(format!("{base}/api/agent/sections/overview"))
            .header("authorization", &auth)
            .send()
            .unwrap();
        assert_eq!(r_agent_ov.status().as_u16(), 200);
        let ov_json: serde_json::Value = r_agent_ov.json().unwrap();
        assert_eq!(ov_json["sections"].as_array().unwrap().len(), 5);

        let r_ctrl = c
            .post(format!("{base}/api/agent/sections/control"))
            .header("authorization", &auth)
            .json(&json!({
                "action": "pause",
                "section": "vulns"
            }))
            .send()
            .unwrap();
        assert_eq!(r_ctrl.status().as_u16(), 200);
        assert_eq!(r_ctrl.json::<serde_json::Value>().unwrap()["paused"], true);

        // 4. Every section supports enqueue -> stop running / cancel queued / cancel-all
        for sec in ["agent_studio", "ui_ux", "scans", "network_lab", "vulns"] {
            let r_enq = c
                .post(format!("{base}/api/sections/{sec}/tasks"))
                .header("authorization", &auth)
                .header("x-readyhai-section", sec)
                .json(&json!({
                    "tasks": [
                        {"target": format!("https://{sec}-1.example")},
                        {"target": format!("https://{sec}-2.example")}
                    ]
                }))
                .send()
                .unwrap();
            assert_eq!(r_enq.status().as_u16(), 202);
            let tasks = r_enq.json::<serde_json::Value>().unwrap()["enqueued"]
                .as_array()
                .unwrap()
                .clone();
            let first_id = tasks[0]["id"].as_str().unwrap().to_string();

            let r_stop = c
                .post(format!("{base}/api/sections/{sec}/tasks/{first_id}/stop"))
                .header("authorization", &auth)
                .header("x-readyhai-section", sec)
                .send()
                .unwrap();
            assert_eq!(r_stop.status().as_u16(), 200);
            assert_eq!(
                r_stop.json::<serde_json::Value>().unwrap()["status"],
                "cancelled"
            );

            let r_cancel_all = c
                .post(format!("{base}/api/sections/{sec}/cancel-all"))
                .header("authorization", &auth)
                .header("x-readyhai-section", sec)
                .json(&json!({"include_running": true}))
                .send()
                .unwrap();
            assert_eq!(r_cancel_all.status().as_u16(), 200);
        }
    }

    #[test]
    fn stop_or_cancel_aborts_running_task_and_frees_worker() {
        let dir = temp_data("stop-cancel");
        let qm = SectionQueueManager::new(dir.clone());
        let t1 = qm
            .enqueue(
                SectionId::Scans,
                EnqueueTaskInput {
                    title: Some("Running scan".into()),
                    target: "https://running.example".into(),
                    kind: None,
                    payload: serde_json::Value::Null,
                    actor: None,
                    simultaneous: false,
                },
                ActorKind::User,
            )
            .unwrap();
        let claimed = qm.claim_next_queued(ActorKind::User, None).unwrap();
        assert_eq!(claimed.id, t1.id);
        let rx = qm.register_running_cancel(&t1.id);
        assert!(!*rx.borrow());

        let status = qm.stop_or_cancel(SectionId::Scans, &t1.id).unwrap();
        assert_eq!(status, TaskStatus::Cancelled);
        assert!(
            *rx.borrow(),
            "stop_or_cancel must trigger running cancel signal"
        );

        let snap = qm.snapshot(SectionId::Scans);
        assert!(snap.running.is_empty());
        assert_eq!(snap.history[0].status, TaskStatus::Cancelled);
        assert!(snap.policy.active_user_task_id.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
