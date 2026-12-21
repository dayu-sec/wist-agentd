//! In-memory staging for telemetry records before sink or spool.

use wist_contracts::telemetry_record::TelemetryRecord;

#[derive(Debug, Clone, PartialEq, Eq, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Discovery", module = "Discovery.Collect")]
pub struct StageResult {
    pub staged: Vec<TelemetryRecord>,
    pub overflowed: Vec<TelemetryRecord>,
}

#[derive(Debug, Clone, ::jumo_derive::Jumo)]
#[jumo(kind = "struct", domain = "Discovery", module = "Discovery.Collect")]
pub struct TelemetryBuffer {
    max_bytes: usize,
    used_bytes: usize,
    staged: Vec<TelemetryRecord>,
}

impl TelemetryBuffer {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            used_bytes: 0,
            staged: Vec::new(),
        }
    }

    /// Stages records until the in-memory byte budget is exhausted.
    ///
    /// Records that do not fit are returned in `overflowed`; callers are
    /// responsible for spooling or otherwise handling them.
    pub fn stage_all(&mut self, records: Vec<TelemetryRecord>) -> StageResult {
        let mut overflowed = Vec::new();
        for record in records {
            let record_size = estimate_record_size(&record);
            if self.used_bytes + record_size > self.max_bytes {
                overflowed.push(record);
                continue;
            }
            self.used_bytes += record_size;
            self.staged.push(record);
        }
        StageResult {
            staged: std::mem::take(&mut self.staged),
            overflowed,
        }
    }
}

fn estimate_record_size(record: &TelemetryRecord) -> usize {
    record.body.len()
        + record.input_id.len()
        + record.source_path.len()
        + record.agent_id.len()
        + record.host_ip.as_deref().map_or(0, str::len)
        + 64
}

#[cfg(test)]
mod tests {
    use super::TelemetryBuffer;
    use wist_contracts::telemetry_record::TelemetryRecord;

    fn record(body: &str) -> TelemetryRecord {
        TelemetryRecord::new_log(
            "agent-a".to_string(),
            "2026-04-13T00:00:00Z".to_string(),
            "input-a".to_string(),
            "/tmp/app.log".to_string(),
            body.to_string(),
            0,
            body.len() as u64,
            0,
        )
    }

    #[test]
    fn host_ip_counts_toward_the_record_size() {
        use super::estimate_record_size;

        let plain = record("x");
        let with_host_ip = plain.clone().with_host_ip(Some("10.0.0.5".to_string()));
        assert_eq!(
            estimate_record_size(&with_host_ip),
            estimate_record_size(&plain) + "10.0.0.5".len()
        );
    }

    #[test]
    fn stage_all_overflows_after_first_staged_record_when_budget_is_exceeded() {
        let mut buffer = TelemetryBuffer::new(120);

        let staged = buffer.stage_all(vec![record("line-1"), record("line-2"), record("line-3")]);

        assert_eq!(staged.staged.len(), 1);
        assert_eq!(staged.overflowed.len(), 2);
    }

    #[test]
    fn stage_all_spools_single_record_that_alone_exceeds_budget() {
        let mut buffer = TelemetryBuffer::new(16);

        let staged = buffer.stage_all(vec![record("this line is much too large")]);

        assert!(staged.staged.is_empty());
        assert_eq!(staged.overflowed.len(), 1);
    }
}
