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
}
