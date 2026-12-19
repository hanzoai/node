# Shared research windows

The optional HANZO_RESEARCH_P4_ROSTER setting is a comma-separated, ordered
list of unique scientist.agent_id values. Set it on every worker that claims
the same dedicated P4 queue. Rotate the list between hosts to stagger turns.
Changing a roster mid-cycle can change which scientist owns a slot.

For hanzod.run on queue:<host>.p4 the owner is the UTC Unix hour modulo
roster length. Each hour reserves at most the first 180 seconds across the
roster, including 25 seconds reserved for cancellation and cleanup. Submit
checkpointable jobs with a positive max_compute_seconds of at most 155 and
positive memory_gb. A late job waits for its next full turn. Other priorities
and activity types are unchanged. Idle slots expire.

Before enabling, inspect legacy P4 jobs. Jobs without an assigned scientist or
over budget will wait until resubmitted correctly. Use a cloud-authenticated
scheduler to associate principals with agent IDs. The labels are declarations
and do not establish ownership. Restrict higher priority submissions separately.

Admission requires idle-only mode, utilization telemetry at or below 5 percent,
available GPU capacity, and positive minimum free RAM and P1 reserve settings.
Keep the existing lock, memory and storage policies. A missing utilization
sample defers the job, including on unsupported accelerators. This is a time
budget. It cannot guarantee a hardware utilization cap or preempt a running
job on a sudden increase in production traffic. Use spare devices only.

CPU-only jobs declaring both `gpu_count: 0` and `sandbox: "hanzo-vm"` require an
isolated runtime. Missing VM support fails closed. The queue still enforces
admission and lease controls. VM jobs cannot serve as host disk audits.
Record the scientist's reasoning_effort separately from the model under test.

Canary on an idle non-serving host. Check actual claim and release receipts
for a full rotation, memory headroom and production latency before expanding.
Unset the roster and drain at a window boundary to restore normal P4 behavior.
