//! Join the native SIGHUP's peer-manager acknowledgements to its old RIB payloads.
use super::*;
use std::collections::BTreeSet;

#[derive(Default)]
struct Batch {
    source_count: Option<usize>,
    sources: BTreeMap<u64, bool>,
    released: BTreeSet<u64>,
}

impl Batch {
    fn complete(&self) -> Result<bool, String> {
        let Some(expected) = self.source_count else {
            return Ok(false);
        };
        if self.sources.len() > expected {
            return Err("extra RIB source disposition".into());
        }
        for source in &self.released {
            if self.sources.get(source) != Some(&true) {
                return Err("release without paged source disposition".into());
            }
        }
        Ok(self.sources.len() == expected
            && self
                .sources
                .iter()
                .all(|(source, paged)| !paged || self.released.contains(source)))
    }
}

#[derive(Default)]
struct Retirement {
    operation: Option<u64>,
    settled: bool,
    expected: Option<usize>,
    acknowledged: BTreeSet<u64>,
    ordinals: BTreeSet<u64>,
    batches: BTreeMap<u64, Batch>,
}

impl Retirement {
    fn consume(&mut self, line: &str) -> Result<(), String> {
        let field =
            |key| json_raw_field(line, key).ok_or_else(|| format!("missing lifecycle field {key}"));
        let number = |key| -> Result<u64, String> {
            field(key)?
                .parse()
                .map_err(|_| format!("invalid lifecycle field {key}"))
        };
        let count = |key| -> Result<usize, String> {
            usize::try_from(number(key)?).map_err(|_| format!("invalid count {key}"))
        };
        let check_operation = |operation: Option<u64>| -> Result<(), String> {
            if operation == Some(number("operation_id")?) {
                Ok(())
            } else {
                Err("mismatched native SIGHUP operation".into())
            }
        };
        match json_raw_field(line, "message") {
            Some(r#""runtime config settlement ownership registered""#)
                if field("kind")? == r#""sighup""# =>
            {
                let id = number("operation_id")?;
                if id == 0 || self.operation.replace(id).is_some() {
                    return Err("invalid or duplicate native SIGHUP".into());
                }
            }
            Some(r#""runtime config settlement settled""#) if field("kind")? == r#""sighup""# => {
                check_operation(self.operation)?;
                if std::mem::replace(&mut self.settled, true) {
                    return Err("duplicate native SIGHUP settlement".into());
                }
            }
            Some(r#""reload policy batch acknowledged""#) => {
                check_operation(self.operation)?;
                let batch = number("batch_id")?;
                let ordinal = number("ordinal")?;
                if !matches!(
                    field("kind")?,
                    r#""clean""# | r#""authoritative""# | r#""restore""#
                ) || number("before")?.checked_add(1) != Some(batch)
                    || ordinal == 0
                    || !self.ordinals.insert(ordinal)
                    || !self.acknowledged.insert(batch)
                {
                    return Err("ambiguous or duplicate reload batch acknowledgment".into());
                }
            }
            Some(r#""reload policy batches complete""#) => {
                check_operation(self.operation)?;
                if self.expected.replace(count("batches")?).is_some() {
                    return Err("duplicate policy batch roster".into());
                }
            }
            Some(r#""policy source disposition""#) => {
                let paged = match field("mode")? {
                    r#""paged""# => true,
                    r#""synchronous""# | r#""retained""# => false,
                    _ => return Err("unknown source disposition".into()),
                };
                if self
                    .batches
                    .entry(number("batch_id")?)
                    .or_default()
                    .sources
                    .insert(number("source_group")?, paged)
                    .is_some()
                {
                    return Err("duplicate source disposition".into());
                }
            }
            Some(r#""policy source batch complete""#) => {
                let batch = self.batches.entry(number("batch_id")?).or_default();
                if !matches!(
                    field("outcome")?,
                    r#""committed""# | r#""handoff""# | r#""empty""#
                ) || batch.source_count.replace(count("groups")?).is_some()
                {
                    return Err("unsettled or duplicate policy source batch terminal".into());
                }
            }
            Some(r#""policy source retirement complete""#) => {
                let batch = self.batches.entry(number("batch_id")?).or_default();
                if !batch.released.insert(number("source_group")?) {
                    return Err("duplicate source payload release".into());
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn complete(&self) -> Result<bool, String> {
        let (Some(_), Some(expected)) = (self.operation, self.expected) else {
            return Ok(false);
        };
        if !self.settled {
            return Ok(false);
        }
        if expected == 0 || self.acknowledged.len() > expected || self.batches.len() > expected {
            return Err("unexpected native reload batch count".into());
        }
        if self.acknowledged.len() < expected || self.batches.len() < expected {
            return Ok(false);
        }
        if self.ordinals.iter().copied().ne(1..=expected as u64) {
            return Err("noncontiguous reload batch ordinals".into());
        }
        for (id, batch) in &self.batches {
            if !self.acknowledged.contains(id) {
                return Err("unexpected RIB batch for native reload".into());
            }
            if !batch.complete()? {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

fn retirement_line(
    label: &str,
    phase: &str,
    id: u64,
    before: ClockAnchor,
    after: ClockAnchor,
) -> String {
    let at = after.hi;
    format!("{label}_retirement {{\"phase\":\"{phase}\",\"operation_id\":{id},\"before\":{},\"after\":{},\"observed_us\":{at}}}",before.json(),after.json())
}

impl TerminalLog {
    pub(super) async fn reload(mut self, ctx: &Ctx, phase: &str) -> Result<u64, String> {
        let mut retirement = Retirement::default();
        let mut bytes = Vec::new();
        let deadline = Instant::now() + FIRST_OUTPUT_WINDOW;
        while !retirement.complete()? {
            retirement.consume(self.line(&mut bytes, phase, deadline).await?)?;
        }
        let after = ClockAnchor::read(ctx);
        clock_offsets(self.before, after)?;
        let id = retirement.operation.expect("matched SIGHUP");
        let at = after.hi;
        let label = ctx.pacing.as_ref().unwrap().label();
        println!("{}", retirement_line(label, phase, id, self.before, after));
        Ok(at)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REGISTER: &str = r#"{"fields":{"message":"runtime config settlement ownership registered","operation_id":7,"kind":"sighup"}}"#;
    const DISPOSITION: &str = r#"{"fields":{"message":"policy source disposition","batch_id":4,"source_group":5,"destination_group":6,"members":8,"source_remaining":0,"mode":"paged"}}"#;
    const TERMINAL: &str = r#"{"fields":{"message":"policy source batch complete","batch_id":4,"groups":1,"outcome":"committed"}}"#;
    const ACK: &str = r#"{"fields":{"message":"reload policy batch acknowledged","operation_id":7,"ordinal":1,"kind":"clean","before":3,"batch_id":4}}"#;
    const COUNT: &str =
        r#"{"fields":{"message":"reload policy batches complete","operation_id":7,"batches":1}}"#;
    const SETTLED: &str = r#"{"fields":{"message":"runtime config settlement settled","operation_id":7,"kind":"sighup"}}"#;
    const RELEASE: &str = r#"{"fields":{"message":"policy source retirement complete","batch_id":4,"source_group":5}}"#;

    #[test]
    fn retirement_line_keeps_its_exact_text() {
        let anchor = |at| ClockAnchor {
            lo: at,
            epoch: at + 1_000,
            hi: at + 2,
        };
        assert_eq!(
            retirement_line("pacing", "reload_b", 7, anchor(10), anchor(90)),
            r#"pacing_retirement {"phase":"reload_b","operation_id":7,"before":[10,1010,12],"after":[90,1090,92],"observed_us":92}"#
        );
    }

    fn feed(lines: &[&str]) -> Result<Retirement, String> {
        let mut r = Retirement::default();
        for line in lines {
            r.consume(line)?;
        }
        Ok(r)
    }

    #[test]
    fn paged_source_release_can_precede_or_follow_sighup_settlement() {
        for lines in [
            [
                REGISTER,
                DISPOSITION,
                TERMINAL,
                ACK,
                COUNT,
                SETTLED,
                RELEASE,
            ],
            [
                REGISTER,
                DISPOSITION,
                TERMINAL,
                RELEASE,
                ACK,
                COUNT,
                SETTLED,
            ],
        ] {
            let mut r = Retirement::default();
            for line in lines {
                assert!(!r.complete().unwrap());
                r.consume(line).unwrap();
            }
            assert!(r.complete().unwrap());
        }
        let sync = DISPOSITION.replace("paged", "synchronous");
        assert!(feed(&[REGISTER, &sync, TERMINAL, ACK, COUNT, SETTLED])
            .unwrap()
            .complete()
            .unwrap());
    }

    #[test]
    fn native_reload_requires_exact_operation_batch_and_source() {
        assert!(feed(&[
            REGISTER,
            &ACK.replace("operation_id\":7", "operation_id\":8")
        ])
        .is_err());
        assert!(feed(&[REGISTER, &ACK.replace("before\":3", "before\":2")]).is_err());
        let extra = feed(&[
            REGISTER,
            DISPOSITION,
            TERMINAL,
            ACK,
            COUNT,
            SETTLED,
            &RELEASE.replace("source_group\":5", "source_group\":6"),
        ])
        .unwrap();
        assert!(extra.complete().is_err());
        let hole = feed(&[
            REGISTER,
            DISPOSITION,
            TERMINAL,
            &ACK.replace("ordinal\":1", "ordinal\":2"),
            COUNT,
            SETTLED,
            RELEASE,
        ])
        .unwrap();
        assert!(hole.complete().is_err());
        assert!(feed(&[DISPOSITION, DISPOSITION]).is_err());
    }
}
