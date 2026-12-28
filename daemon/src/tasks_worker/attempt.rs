//! A lease redelivery is one attempt. A new claim is a different observation.
use sha2::{Digest, Sha256};

pub(crate) fn receipt_id(workflow: &str, run: &str, attempt: u32) -> String {
    // Preserve existing short first-attempt IDs. Use a distinct namespace for
    // subsequent attempts and for workflows with independently named runs.
    if attempt.max(1) == 1 && workflow == run && workflow.len() <= 123 {
        return format!("task_{workflow}");
    }
    let digest = Sha256::digest(format!("{workflow}\0{run}"));
    format!("attempt_{digest:x}_{}", attempt.max(1))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retries_have_distinct_bounded_ids_and_redelivery_is_stable() {
        let wf = "gpu-1797622611691-1";
        assert_eq!(receipt_id(wf, wf, 1), format!("task_{wf}"));
        let second = receipt_id(wf, wf, 2);
        assert_eq!(second, receipt_id(wf, wf, 2));
        assert_ne!(second, receipt_id(wf, wf, 1));
        assert_ne!(second, receipt_id(wf, "another", 2));
        assert_ne!(second, receipt_id(wf, wf, 3));
        assert_ne!(second, receipt_id(&second, &second, 1));
        let long = "x".repeat(128);
        assert!(receipt_id(&long, &long, 1).len() <= 128);
    }
}
