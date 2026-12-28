use std::sync::atomic::{AtomicBool, Ordering};

use crate::engine::AppMoveEngine;
use crate::models::{BatchItemStatus, BatchMoveItem, MoveProgress};

#[derive(Debug, Clone, Default)]
pub struct BatchRunSummary {
    pub total: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub skipped: usize,
    pub was_cancelled: bool,
}

pub struct BatchQueueRunner<'a> {
    engine: &'a AppMoveEngine,
}

impl<'a> BatchQueueRunner<'a> {
    pub fn new(engine: &'a AppMoveEngine) -> Self {
        Self { engine }
    }

    pub fn run(
        &self,
        items: &mut [BatchMoveItem],
        dry_run: bool,
        verify_hashes: bool,
        continue_on_error: bool,
        cancel: Option<&AtomicBool>,
        _on_item_progress: Option<&mut dyn FnMut(&BatchMoveItem, &MoveProgress)>,
        mut on_item_state: Option<&mut dyn FnMut(&BatchMoveItem)>,
    ) -> BatchRunSummary {
        let mut summary = BatchRunSummary {
            total: items.len(),
            ..Default::default()
        };

        for item in items.iter_mut() {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                summary.was_cancelled = true;
                if item.status == BatchItemStatus::Pending {
                    item.status = BatchItemStatus::Cancelled;
                    item.status_message = "Cancelled".to_string();
                    if let Some(cb) = on_item_state.as_deref_mut() {
                        cb(item);
                    }
                }
                continue;
            }

            if matches!(
                item.status,
                BatchItemStatus::Completed | BatchItemStatus::Skipped
            ) {
                summary.skipped += 1;
                continue;
            }

            item.status = BatchItemStatus::Moving;
            item.status_message = if dry_run {
                "Running dry-run check...".to_string()
            } else {
                "Moving...".to_string()
            };
            item.progress_percent = 0.0;
            if let Some(cb) = on_item_state.as_deref_mut() {
                cb(item);
            }

            let result = self.engine.move_folder(
                &item.source_path,
                &item.destination_path,
                if item.display_name.is_empty() {
                    None
                } else {
                    Some(&item.display_name)
                },
                dry_run,
                verify_hashes,
                cancel,
                None,
            );

            if result.success {
                item.status = if dry_run {
                    BatchItemStatus::DryRunPassed
                } else {
                    BatchItemStatus::Completed
                };
                item.progress_percent = 100.0;
                item.status_message = result.message;
                summary.succeeded += 1;
                if let Some(cb) = on_item_state.as_deref_mut() {
                    cb(item);
                }
            } else if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                item.status = BatchItemStatus::Cancelled;
                item.status_message = result.message;
                summary.was_cancelled = true;
                if let Some(cb) = on_item_state.as_deref_mut() {
                    cb(item);
                }
            } else {
                item.status = BatchItemStatus::Failed;
                item.status_message = result.message;
                summary.failed += 1;
                if let Some(cb) = on_item_state.as_deref_mut() {
                    cb(item);
                }
                if !continue_on_error {
                    break;
                }
            }
        }

        summary
    }
}
