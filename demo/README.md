# Bundled synthetic inputs for the Windows trials

**Fact** `inputs.zip` contains exactly eight files. They are the N03 and N05 DLLs, N05 metadata, four synthetic comparison cases, and the parent-and-helper executable. The host verifies the ZIP and the separate [packed native frames](native-frames.json) against the [dependency lock](../dependencies.lock.json) before staging fixed members.

**Structure** The [Win64 build guide](../WIN64-BUILD.md) identifies the corresponding source and verification commands. The included [public Seed](../awig-seed/README.md) supplies the pinned core assembly. The Windows adapters and C client live in the release alongside the host and tests.
