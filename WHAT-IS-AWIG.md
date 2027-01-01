# Awig ties permissions to a job and its inputs

**Concept** A program preparing a summary may need the source document and a helper may need only the summary. They can run under the same Windows account. Awig lets the application check what each program has authority to use, for which job, and until when.

## See a grant and withdrawal in the preview

**Example**

> 1. The host initially denies access to the synthetic `document1`. It records one limited grant for a fixed parent program and verifies the reopened record.
> 2. The parent gets the permitted decision. Its helper cannot inherit the parent's authority by claiming its role. The host also refuses an out-of-sequence request.
> 3. The host withdraws the grant, verifies the reopened record and retires the job. The next request in the test receives an expired-job refusal.

**Structure**

| Component | Role |
|---|---|
| [Awig Seed](awig-seed/README.md) | Supplies the x64 native decision core. The Win64 build adapts its calls for the Windows host. |
| Awig-MXC host | Checks the fixed decisions and manages the trial's journal, process identities, requests, and replies. |
| Test programs | Make synthetic requests and authenticate the replies. |
| Microsoft MXC and Windows | MXC launches the contained workload, and Windows enforces the supplied access policy. |

**Concept** In the separate continuity trial, the host checks the sources of a synthetic report before delivering it and checks what happens when a reply expires. [Trial commands](TRIALS.md) · [Preview scope](LIMITATIONS.md)
